package main

import (
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/text/unicode/norm"
)

//go:embed web/index.html
var indexHTML []byte

const cookieName = "syncdoc_token"

var errConflict = errors.New("conflict")

type Server struct {
	cfg Config
	db  *DB
	mux *http.ServeMux
	hub *Hub

	mu  sync.Mutex // serialises every write to files/ and the files table
	seq int64      // last sequence number handed out, guarded by mu
}

func NewServer(cfg Config) (*Server, error) {
	for _, d := range []string{"files", "tmp", "trash"} {
		if err := os.MkdirAll(filepath.Join(cfg.DataDir, d), 0o750); err != nil {
			return nil, err
		}
	}
	// leftovers of interrupted uploads
	if ents, err := os.ReadDir(filepath.Join(cfg.DataDir, "tmp")); err == nil {
		for _, e := range ents {
			_ = os.RemoveAll(filepath.Join(cfg.DataDir, "tmp", e.Name()))
		}
	}
	db, err := openDB(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, db: db, mux: http.NewServeMux(), hub: newHub()}
	if err := db.QueryRow(`SELECT COALESCE(MAX(seq),0) FROM files`).Scan(&s.seq); err != nil {
		return nil, err
	}
	if s.seq == 0 {
		// Never hand out cursor 0 after a sync: since=0 must only ever mean "I know
		// nothing", which the root-change detection relies on.
		s.seq = 1
	}
	if n, err := db.countUsers(); err == nil && n == 0 {
		if cfg.AdminUser != "" && cfg.AdminPassword != "" {
			if err := db.createUser(cfg.AdminUser, cfg.AdminPassword, true, ""); err != nil {
				return nil, fmt.Errorf("create admin user: %w", err)
			}
			log.Printf("created admin user %q", cfg.AdminUser)
		} else {
			log.Print("no user yet: set SYNCDOC_ADMIN_USER / SYNCDOC_ADMIN_PASSWORD or run `syncdoc-server user add <name>`")
		}
	}
	s.routes()
	go s.trashPurgeLoop()
	go s.indexAllRoots()
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	m := s.mux
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	m.HandleFunc("GET /{$}", s.handleIndex)
	m.HandleFunc("POST /api/login", s.handleLogin)
	m.HandleFunc("POST /api/logout", s.auth(s.handleLogout))
	m.HandleFunc("GET /api/me", s.auth(s.handleMe))
	m.HandleFunc("GET /api/changes", s.auth(s.handleChanges))
	m.HandleFunc("GET /api/list", s.auth(s.handleList))
	m.HandleFunc("GET /api/files/{path...}", s.auth(s.handleGet))
	m.HandleFunc("PUT /api/files/{path...}", s.auth(s.handlePut))
	m.HandleFunc("DELETE /api/files/{path...}", s.auth(s.handleDelete))
	m.HandleFunc("POST /api/mkdir", s.auth(s.handleMkdir))
	m.HandleFunc("POST /api/move", s.auth(s.handleMove))
	m.HandleFunc("GET /api/shares", s.auth(s.handleListShares))
	m.HandleFunc("POST /api/shares", s.auth(s.handleCreateShare))
	m.HandleFunc("DELETE /api/shares/{token}", s.auth(s.handleDeleteShare))
	m.HandleFunc("GET /s/{token}", s.handlePublicShare)
	s.adminRoutes()
}

// ---------- helpers ----------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func internal(w http.ResponseWriter, err error) {
	log.Print("internal error: ", err)
	writeErr(w, 500, "internal error")
}

func readJSON(r *http.Request, v any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v)
}

// cleanPath validates a client path and returns it in canonical form:
// NFC, forward slashes, no leading/trailing slash, no "." or ".." segment.
func cleanPath(p string) (string, error) {
	p = norm.NFC.String(strings.ReplaceAll(p, "\\", "/"))
	p = strings.Trim(p, "/")
	if p == "" {
		return "", nil
	}
	if len(p) > 4096 {
		return "", errors.New("path too long")
	}
	for _, seg := range strings.Split(p, "/") {
		switch {
		case seg == "", seg == ".", seg == "..":
			return "", errors.New("invalid path")
		case strings.ContainsAny(seg, "\x00"), len(seg) > 255:
			return "", errors.New("invalid file name")
		}
	}
	return p, nil
}

func (s *Server) userRoot(u *User) string { return s.rootDir(u.Root) }

func (s *Server) rootDir(root string) string { return filepath.Join(s.cfg.DataDir, "files", root) }

func (s *Server) abs(u *User, p string) string {
	return filepath.Join(s.userRoot(u), filepath.FromSlash(p))
}

func (s *Server) nextSeq() int64 { s.seq++; return s.seq }

func (s *Server) baseURL(r *http.Request) string {
	if s.cfg.BaseURL != "" {
		return s.cfg.BaseURL
	}
	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	host := r.Host
	if h := r.Header.Get("X-Forwarded-Host"); h != "" {
		host = h
	}
	return scheme + "://" + host
}

// ---------- auth ----------

type authed func(w http.ResponseWriter, r *http.Request, u *User)

func (s *Server) auth(h authed) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := ""
		if a := r.Header.Get("Authorization"); strings.HasPrefix(a, "Bearer ") {
			tok = strings.TrimSpace(a[7:])
		} else if c, err := r.Cookie(cookieName); err == nil {
			tok = c.Value
			// Cookie auth is for the web UI: require a custom header on writes (CSRF guard).
			if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-SyncDoc-Web") != "1" {
				writeErr(w, 403, "missing X-SyncDoc-Web header")
				return
			}
		}
		u, err := s.db.userByToken(tok)
		if err != nil {
			internal(w, err)
			return
		}
		if u == nil {
			writeErr(w, 401, "not authenticated")
			return
		}
		h(w, r, u)
	}
}

var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("dummy-password"), bcrypt.DefaultCost)

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Device   string `json:"device"`
		Web      bool   `json:"web"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	u, err := s.db.userByName(strings.TrimSpace(req.Username))
	if err != nil {
		internal(w, err)
		return
	}
	hash := dummyHash
	if u != nil {
		hash = []byte(u.PassHash)
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(req.Password)) != nil || u == nil {
		time.Sleep(700 * time.Millisecond) // slow down guessing
		writeErr(w, 401, "invalid username or password")
		return
	}
	device := req.Device
	if len(device) > 100 {
		device = device[:100]
	}
	tok, err := s.db.createToken(u, device)
	if err != nil {
		internal(w, err)
		return
	}
	if req.Web {
		http.SetCookie(w, &http.Cookie{
			Name: cookieName, Value: tok, Path: "/", HttpOnly: true,
			SameSite: http.SameSiteStrictMode, MaxAge: 90 * 24 * 3600,
			Secure: r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
		})
		tok = "" // the web UI only relies on the cookie
	}
	writeJSON(w, 200, map[string]any{"token": tok, "username": u.Name})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, u *User) {
	tok := ""
	if a := r.Header.Get("Authorization"); strings.HasPrefix(a, "Bearer ") {
		tok = strings.TrimSpace(a[7:])
	} else if c, err := r.Cookie(cookieName); err == nil {
		tok = c.Value
	}
	_ = s.db.deleteToken(tok)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request, u *User) {
	files, bytes, err := s.db.usage(u.Root)
	if err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"username": u.Name, "admin": u.Admin, "root": u.Root, "files": files, "bytes": bytes, "version": version})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data: blob:")
	w.Write(indexHTML)
}

// ---------- read ----------

func (s *Server) handleChanges(w http.ResponseWriter, r *http.Request, u *User) {
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
	if wait > 120 {
		wait = 120
	}
	const limit = 1000

	s.mu.Lock()
	cur := s.seq
	s.mu.Unlock()
	if since > cur {
		// The client knows a future the server never had (database restored/reset).
		writeJSON(w, 200, map[string]any{"cursor": 0, "reset": true, "more": false, "changes": []Entry{}})
		return
	}
	if u.tokenHash != "" && u.tokenRoot != u.Root {
		// An admin moved the user to another root folder: the device's cursor and
		// local state describe the old one. Ask for a full resync until the device
		// starts over from 0, then remember that it follows the new root.
		if since > 0 {
			writeJSON(w, 200, map[string]any{"cursor": 0, "reset": true, "rootChanged": true, "root": u.Root, "more": false, "changes": []Entry{}})
			return
		}
		if err := s.db.setTokenRoot(u.tokenHash, u.Root); err != nil {
			internal(w, err)
			return
		}
	}

	notified := s.hub.wait(u.Root)
	list, err := s.db.changes(u.Root, since, limit)
	if err != nil {
		internal(w, err)
		return
	}
	if len(list) == 0 && wait > 0 {
		t := time.NewTimer(time.Duration(wait) * time.Second)
		defer t.Stop()
		select {
		case <-notified:
			time.Sleep(150 * time.Millisecond) // let bursts settle
			if list, err = s.db.changes(u.Root, since, limit); err != nil {
				internal(w, err)
				return
			}
		case <-t.C:
		case <-r.Context().Done():
			return
		}
	}
	cursor := since
	if len(list) > 0 {
		cursor = list[len(list)-1].Seq
	} else if since == 0 {
		cursor = cur
	}
	writeJSON(w, 200, map[string]any{"cursor": cursor, "more": len(list) == limit, "changes": list})
}

func (s *Server) handleList(w http.ResponseWriter, r *http.Request, u *User) {
	p, err := cleanPath(r.URL.Query().Get("path"))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if p != "" {
		e, err := getEntry(s.db, u.Root, p)
		if err != nil {
			internal(w, err)
			return
		}
		if e == nil || e.Deleted || !e.Dir {
			writeErr(w, 404, "no such folder")
			return
		}
	}
	list, err := s.db.children(u.Root, p)
	if err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"path": p, "entries": list})
}

func (s *Server) handleGet(w http.ResponseWriter, r *http.Request, u *User) {
	p, err := cleanPath(r.PathValue("path"))
	if err != nil || p == "" {
		writeErr(w, 400, "invalid path")
		return
	}
	e, err := getEntry(s.db, u.Root, p)
	if err != nil {
		internal(w, err)
		return
	}
	if e == nil || e.Deleted || e.Dir {
		writeErr(w, 404, "not found")
		return
	}
	s.serveFile(w, r, s.abs(u, p), e, r.URL.Query().Get("dl") == "1")
}

func (s *Server) serveFile(w http.ResponseWriter, r *http.Request, abs string, e *Entry, attachment bool) {
	f, err := os.Open(abs)
	if err != nil {
		internal(w, err)
		return
	}
	defer f.Close()
	name := path.Base(e.Path)
	w.Header().Set("ETag", `"`+e.Hash+`"`)
	w.Header().Set("X-Content-Hash", e.Hash)
	w.Header().Set("Cache-Control", "private, no-cache")
	if attachment {
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	}
	http.ServeContent(w, r, name, time.UnixMilli(e.Mtime), f)
}

// ---------- write ----------

// ensureParents creates the missing ancestor directories of p (on disk and in the index).
func (s *Server) ensureParents(tx *sql.Tx, u *User, p string) error {
	parts := strings.Split(p, "/")
	for i := 1; i < len(parts); i++ {
		anc := strings.Join(parts[:i], "/")
		e, err := getEntry(tx, u.Root, anc)
		if err != nil {
			return err
		}
		if e != nil && !e.Deleted {
			if !e.Dir {
				return errConflict
			}
			continue
		}
		if err := os.MkdirAll(s.abs(u, anc), 0o750); err != nil {
			return err
		}
		if err := putEntry(tx, u.Root, &Entry{Path: anc, Dir: true, Mtime: nowMs(), Seq: s.nextSeq()}); err != nil {
			return err
		}
	}
	return os.MkdirAll(filepath.Dir(s.abs(u, p)), 0o750)
}

// toTrash moves a file or folder into the trash (or deletes it when the trash is disabled).
func (s *Server) toTrash(u *User, p string) error {
	src := s.abs(u, p)
	if s.cfg.TrashDays <= 0 {
		return os.RemoveAll(src)
	}
	dst := filepath.Join(s.cfg.DataDir, "trash", u.Root, time.Now().UTC().Format("20060102-150405.000"), filepath.FromSlash(p))
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return err
	}
	err := os.Rename(src, dst)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (s *Server) handlePut(w http.ResponseWriter, r *http.Request, u *User) {
	p, err := cleanPath(r.PathValue("path"))
	if err != nil || p == "" {
		writeErr(w, 400, "invalid path")
		return
	}
	q := r.URL.Query()
	mtime, _ := strconv.ParseInt(q.Get("mtime"), 10, 64)
	if mtime <= 0 {
		mtime = nowMs()
	}
	base, hasBase := q["base"]

	body := r.Body
	if s.cfg.MaxUpload > 0 {
		body = http.MaxBytesReader(w, r.Body, s.cfg.MaxUpload)
	}
	tmp, err := os.CreateTemp(filepath.Join(s.cfg.DataDir, "tmp"), "up-*")
	if err != nil {
		internal(w, err)
		return
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op once renamed
	h := sha256.New()
	size, err := io.Copy(io.MultiWriter(tmp, h), body)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeErr(w, 413, "file too large")
		} else {
			writeErr(w, 400, "upload interrupted")
		}
		return
	}
	hash := hex.EncodeToString(h.Sum(nil))
	if want := r.Header.Get("X-Content-Hash"); want != "" && !strings.EqualFold(want, hash) {
		writeErr(w, 400, "content hash mismatch")
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := getEntry(s.db, u.Root, p)
	if err != nil {
		internal(w, err)
		return
	}
	live := cur != nil && !cur.Deleted
	if live && cur.Dir {
		writeJSON(w, 409, map[string]any{"error": "a folder exists at this path", "current": cur})
		return
	}
	if live && cur.Hash == hash {
		writeJSON(w, 200, cur) // identical content: nothing to do
		return
	}
	if hasBase {
		curHash := ""
		if live {
			curHash = cur.Hash
		}
		if base[0] != curHash {
			writeJSON(w, 409, map[string]any{"error": "file changed on the server", "current": cur})
			return
		}
	}

	tx, err := s.db.Begin()
	if err != nil {
		internal(w, err)
		return
	}
	defer tx.Rollback()
	if err := s.ensureParents(tx, u, p); err != nil {
		if errors.Is(err, errConflict) {
			writeErr(w, 409, "a parent of this path is a file")
		} else {
			internal(w, err)
		}
		return
	}
	dst := s.abs(u, p)
	if live {
		if err := s.toTrash(u, p); err != nil {
			internal(w, err)
			return
		}
	}
	if err := os.Rename(tmpName, dst); err != nil {
		internal(w, err)
		return
	}
	mt := time.UnixMilli(mtime)
	_ = os.Chtimes(dst, mt, mt)
	e := &Entry{Path: p, Size: size, Mtime: mtime, Hash: hash, Seq: s.nextSeq()}
	if err := putEntry(tx, u.Root, e); err != nil {
		internal(w, err)
		return
	}
	if err := tx.Commit(); err != nil {
		internal(w, err)
		return
	}
	s.hub.notify(u.Root)
	code := 200
	if !live {
		code = 201
	}
	writeJSON(w, code, e)
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request, u *User) {
	p, err := cleanPath(r.PathValue("path"))
	if err != nil || p == "" {
		writeErr(w, 400, "invalid path")
		return
	}
	base, hasBase := r.URL.Query()["base"]

	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := getEntry(s.db, u.Root, p)
	if err != nil {
		internal(w, err)
		return
	}
	if cur == nil || cur.Deleted {
		writeErr(w, 404, "not found")
		return
	}
	if hasBase && !cur.Dir && base[0] != cur.Hash {
		writeJSON(w, 409, map[string]any{"error": "file changed on the server", "current": cur})
		return
	}
	tx, err := s.db.Begin()
	if err != nil {
		internal(w, err)
		return
	}
	defer tx.Rollback()
	if cur.Dir {
		desc, err := descendants(tx, u.Root, p)
		if err != nil {
			internal(w, err)
			return
		}
		for i := len(desc) - 1; i >= 0; i-- { // children before parents
			d := desc[i]
			d.Deleted, d.Seq = true, s.nextSeq()
			if err := putEntry(tx, u.Root, &d); err != nil {
				internal(w, err)
				return
			}
		}
	}
	cur.Deleted, cur.Seq = true, s.nextSeq()
	if err := putEntry(tx, u.Root, cur); err != nil {
		internal(w, err)
		return
	}
	if err := s.toTrash(u, p); err != nil {
		internal(w, err)
		return
	}
	if err := tx.Commit(); err != nil {
		internal(w, err)
		return
	}
	s.hub.notify(u.Root)
	writeJSON(w, 200, cur)
}

func (s *Server) handleMkdir(w http.ResponseWriter, r *http.Request, u *User) {
	var req struct {
		Path string `json:"path"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	p, err := cleanPath(req.Path)
	if err != nil || p == "" {
		writeErr(w, 400, "invalid path")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := getEntry(s.db, u.Root, p)
	if err != nil {
		internal(w, err)
		return
	}
	if cur != nil && !cur.Deleted {
		if cur.Dir {
			writeJSON(w, 200, cur)
		} else {
			writeJSON(w, 409, map[string]any{"error": "a file exists at this path", "current": cur})
		}
		return
	}
	tx, err := s.db.Begin()
	if err != nil {
		internal(w, err)
		return
	}
	defer tx.Rollback()
	if err := s.ensureParents(tx, u, p); err != nil {
		if errors.Is(err, errConflict) {
			writeErr(w, 409, "a parent of this path is a file")
		} else {
			internal(w, err)
		}
		return
	}
	if err := os.MkdirAll(s.abs(u, p), 0o750); err != nil {
		internal(w, err)
		return
	}
	e := &Entry{Path: p, Dir: true, Mtime: nowMs(), Seq: s.nextSeq()}
	if err := putEntry(tx, u.Root, e); err != nil {
		internal(w, err)
		return
	}
	if err := tx.Commit(); err != nil {
		internal(w, err)
		return
	}
	s.hub.notify(u.Root)
	writeJSON(w, 201, e)
}

func (s *Server) handleMove(w http.ResponseWriter, r *http.Request, u *User) {
	var req struct {
		From string `json:"from"`
		To   string `json:"to"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	from, err1 := cleanPath(req.From)
	to, err2 := cleanPath(req.To)
	if err1 != nil || err2 != nil || from == "" || to == "" || from == to || strings.HasPrefix(to, from+"/") {
		writeErr(w, 400, "invalid path")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	src, err := getEntry(s.db, u.Root, from)
	if err != nil {
		internal(w, err)
		return
	}
	if src == nil || src.Deleted {
		writeErr(w, 404, "not found")
		return
	}
	dst, err := getEntry(s.db, u.Root, to)
	if err != nil {
		internal(w, err)
		return
	}
	if dst != nil && !dst.Deleted {
		writeJSON(w, 409, map[string]any{"error": "destination exists", "current": dst})
		return
	}
	tx, err := s.db.Begin()
	if err != nil {
		internal(w, err)
		return
	}
	defer tx.Rollback()
	if err := s.ensureParents(tx, u, to); err != nil {
		if errors.Is(err, errConflict) {
			writeErr(w, 409, "a parent of the destination is a file")
		} else {
			internal(w, err)
		}
		return
	}
	var desc []Entry
	if src.Dir {
		if desc, err = descendants(tx, u.Root, from); err != nil {
			internal(w, err)
			return
		}
	}
	// Order matters for clients: creations first (parents first), then deletions
	// (children first), so a client can copy the still-present local file instead
	// of downloading it again.
	ne := *src
	ne.Path, ne.Seq = to, s.nextSeq()
	if err := putEntry(tx, u.Root, &ne); err != nil {
		internal(w, err)
		return
	}
	for _, d := range desc {
		n := d
		n.Path, n.Seq = to+d.Path[len(from):], s.nextSeq()
		if err := putEntry(tx, u.Root, &n); err != nil {
			internal(w, err)
			return
		}
	}
	for i := len(desc) - 1; i >= 0; i-- {
		d := desc[i]
		d.Deleted, d.Seq = true, s.nextSeq()
		if err := putEntry(tx, u.Root, &d); err != nil {
			internal(w, err)
			return
		}
	}
	src.Deleted, src.Seq = true, s.nextSeq()
	if err := putEntry(tx, u.Root, src); err != nil {
		internal(w, err)
		return
	}
	if err := os.Rename(s.abs(u, from), s.abs(u, to)); err != nil {
		internal(w, err)
		return
	}
	if err := tx.Commit(); err != nil {
		_ = os.Rename(s.abs(u, to), s.abs(u, from))
		internal(w, err)
		return
	}
	s.hub.notify(u.Root)
	writeJSON(w, 200, ne)
}

// ---------- shares ----------

func (s *Server) handleListShares(w http.ResponseWriter, r *http.Request, u *User) {
	list, err := s.db.listShares(u.ID)
	if err != nil {
		internal(w, err)
		return
	}
	base := s.baseURL(r)
	for i := range list {
		list[i].URL = base + "/s/" + list[i].Token
	}
	writeJSON(w, 200, list)
}

func (s *Server) handleCreateShare(w http.ResponseWriter, r *http.Request, u *User) {
	var req struct {
		Path string `json:"path"`
		Days int    `json:"days"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	p, err := cleanPath(req.Path)
	if err != nil || p == "" {
		writeErr(w, 400, "invalid path")
		return
	}
	e, err := getEntry(s.db, u.Root, p)
	if err != nil {
		internal(w, err)
		return
	}
	if e == nil || e.Deleted || e.Dir {
		writeErr(w, 404, "only existing files can be shared")
		return
	}
	var exp int64
	if req.Days > 0 {
		exp = time.Now().Add(time.Duration(req.Days) * 24 * time.Hour).UnixMilli()
	}
	sh, err := s.db.createShare(u.ID, p, exp)
	if err != nil {
		internal(w, err)
		return
	}
	sh.URL = s.baseURL(r) + "/s/" + sh.Token
	writeJSON(w, 201, sh)
}

func (s *Server) handleDeleteShare(w http.ResponseWriter, r *http.Request, u *User) {
	if err := s.db.deleteShare(u.ID, r.PathValue("token")); err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handlePublicShare(w http.ResponseWriter, r *http.Request) {
	u, sh, err := s.db.shareByToken(r.PathValue("token"))
	if err != nil {
		internal(w, err)
		return
	}
	if sh == nil {
		http.Error(w, "Lien invalide ou expiré", 404)
		return
	}
	e, err := getEntry(s.db, u.Root, sh.Path)
	if err != nil {
		internal(w, err)
		return
	}
	if e == nil || e.Deleted || e.Dir {
		http.Error(w, "Ce fichier n'existe plus", 404)
		return
	}
	s.serveFile(w, r, s.abs(u, sh.Path), e, r.URL.Query().Get("inline") != "1")
}

// ---------- trash ----------

func (s *Server) trashPurgeLoop() {
	if s.cfg.TrashDays <= 0 {
		return
	}
	for {
		s.purgeTrash()
		time.Sleep(6 * time.Hour)
	}
}

func (s *Server) purgeTrash() {
	root := filepath.Join(s.cfg.DataDir, "trash")
	limit := time.Now().UTC().Add(-time.Duration(s.cfg.TrashDays) * 24 * time.Hour)
	users, _ := os.ReadDir(root)
	for _, ud := range users {
		batches, _ := os.ReadDir(filepath.Join(root, ud.Name()))
		for _, b := range batches {
			t, err := time.Parse("20060102-150405.000", b.Name())
			if err == nil && t.Before(limit) {
				_ = os.RemoveAll(filepath.Join(root, ud.Name(), b.Name()))
			}
		}
	}
}

// ---------- long-poll hub ----------

type Hub struct {
	mu sync.Mutex
	ch map[string]chan struct{}
}

func newHub() *Hub { return &Hub{ch: map[string]chan struct{}{}} }

// wait returns a channel closed at the next change in a root folder.
func (h *Hub) wait(uid string) <-chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	c, ok := h.ch[uid]
	if !ok {
		c = make(chan struct{})
		h.ch[uid] = c
	}
	return c
}

func (h *Hub) notify(uid string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if c, ok := h.ch[uid]; ok {
		close(c)
		delete(h.ch, uid)
	}
}
