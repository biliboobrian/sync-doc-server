package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"image"
	_ "image/gif"
	"image/jpeg"
	_ "image/png"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/image/draw"
	_ "golang.org/x/image/webp"
)

// Thumbnails of photos for the web gallery. They are cached in data/thumbs,
// keyed by content hash, so renames and moves keep them.

var thumbSizes = []int{160, 320, 640, 1280}

const maxThumbPixels = 100_000_000 // refuse to decode bigger images (memory)

func thumbable(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".jpg", ".jpeg", ".png", ".gif", ".webp":
		return true
	}
	return false
}

func (s *Server) handleThumb(w http.ResponseWriter, r *http.Request, u *User) {
	p, err := cleanPath(r.PathValue("path"))
	if err != nil || p == "" {
		writeErr(w, 400, "invalid path")
		return
	}
	perms := s.permsOf(w, u)
	if perms == nil {
		return
	}
	e, err := getEntry(s.db, p)
	if err != nil {
		internal(w, err)
		return
	}
	if e == nil || e.Deleted || e.Dir || !perms.CanRead(p) {
		writeErr(w, 404, "not found")
		return
	}
	if !thumbable(p) {
		writeErr(w, 415, "no preview for this type")
		return
	}
	want, _ := strconv.Atoi(r.URL.Query().Get("s"))
	size := thumbSizes[len(thumbSizes)-1]
	for _, ts := range thumbSizes {
		if want <= ts {
			size = ts
			break
		}
	}
	etag := `"` + e.Hash + "-" + strconv.Itoa(size) + `"`
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	cache := filepath.Join(s.cfg.DataDir, "thumbs", e.Hash[:2], e.Hash+"-"+strconv.Itoa(size)+".jpg")
	if _, err := os.Stat(cache); err != nil {
		s.thumbSem <- struct{}{}
		err := makeThumb(s.abs(p), cache, size)
		<-s.thumbSem
		if err != nil {
			writeErr(w, 415, "preview unavailable: "+err.Error())
			return
		}
	}
	f, err := os.Open(cache)
	if err != nil {
		internal(w, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("ETag", etag)
	// The URL carries the content hash (?h=...) in the web UI: safe to cache.
	w.Header().Set("Cache-Control", "private, max-age=604800")
	_, _ = io.Copy(w, f)
}

func makeThumb(src, dst string, size int) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	cfg, _, err := image.DecodeConfig(bufio.NewReader(f))
	if err != nil {
		return err
	}
	if cfg.Width*cfg.Height > maxThumbPixels {
		return errors.New("image too large")
	}
	orientation := 1
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if o, err := jpegOrientation(f); err == nil {
		orientation = o
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	img, _, err := image.Decode(bufio.NewReaderSize(f, 1<<16))
	if err != nil {
		return err
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w > size || h > size {
		if w >= h {
			w, h = size, max(1, h*size/w)
		} else {
			w, h = max(1, w*size/h), size
		}
	}
	out := image.NewRGBA(image.Rect(0, 0, w, h))
	// BiLinear widens its kernel when shrinking: no aliasing on big reductions.
	draw.BiLinear.Scale(out, out.Bounds(), img, b, draw.Src, nil)
	final := orient(out, orientation)

	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	o, err := os.Create(tmp)
	if err != nil {
		return err
	}
	err = jpeg.Encode(o, final, &jpeg.Options{Quality: 82})
	if cerr := o.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// jpegOrientation reads the EXIF orientation tag (1..8) of a JPEG file.
func jpegOrientation(r io.Reader) (int, error) {
	br := bufio.NewReader(r)
	var soi [2]byte
	if _, err := io.ReadFull(br, soi[:]); err != nil || soi != [2]byte{0xFF, 0xD8} {
		return 0, errors.New("not a jpeg")
	}
	for {
		var m [4]byte
		if _, err := io.ReadFull(br, m[:]); err != nil {
			return 0, err
		}
		if m[0] != 0xFF {
			return 0, errors.New("bad marker")
		}
		n := int(binary.BigEndian.Uint16(m[2:])) - 2
		if n < 0 {
			return 0, errors.New("bad segment")
		}
		if m[1] == 0xDA || m[1] == 0xD9 { // image data: no EXIF before it
			return 0, errors.New("no exif")
		}
		if m[1] != 0xE1 || n < 14 {
			if _, err := br.Discard(n); err != nil {
				return 0, err
			}
			continue
		}
		seg := make([]byte, n)
		if _, err := io.ReadFull(br, seg); err != nil {
			return 0, err
		}
		if string(seg[:6]) != "Exif\x00\x00" {
			continue
		}
		return tiffOrientation(seg[6:])
	}
}

func tiffOrientation(t []byte) (int, error) {
	if len(t) < 8 {
		return 0, errors.New("short tiff")
	}
	var bo binary.ByteOrder
	switch string(t[:2]) {
	case "II":
		bo = binary.LittleEndian
	case "MM":
		bo = binary.BigEndian
	default:
		return 0, errors.New("bad tiff")
	}
	off := int(bo.Uint32(t[4:]))
	if off+2 > len(t) {
		return 0, errors.New("bad ifd")
	}
	count := int(bo.Uint16(t[off:]))
	for i := 0; i < count; i++ {
		e := off + 2 + i*12
		if e+12 > len(t) {
			break
		}
		if bo.Uint16(t[e:]) == 0x0112 {
			v := int(bo.Uint16(t[e+8:]))
			if v >= 1 && v <= 8 {
				return v, nil
			}
		}
	}
	return 0, errors.New("no orientation")
}

// orient applies an EXIF orientation so the thumbnail is upright.
func orient(src *image.RGBA, o int) image.Image {
	if o <= 1 || o > 8 {
		return src
	}
	w, h := src.Bounds().Dx(), src.Bounds().Dy()
	dw, dh := w, h
	if o >= 5 {
		dw, dh = h, w
	}
	dst := image.NewRGBA(image.Rect(0, 0, dw, dh))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			var nx, ny int
			switch o {
			case 2:
				nx, ny = w-1-x, y
			case 3:
				nx, ny = w-1-x, h-1-y
			case 4:
				nx, ny = x, h-1-y
			case 5:
				nx, ny = y, x
			case 6:
				nx, ny = h-1-y, x
			case 7:
				nx, ny = h-1-y, w-1-x
			case 8:
				nx, ny = y, w-1-x
			}
			i := src.PixOffset(x, y)
			j := dst.PixOffset(nx, ny)
			copy(dst.Pix[j:j+4], src.Pix[i:i+4])
		}
	}
	return dst
}
