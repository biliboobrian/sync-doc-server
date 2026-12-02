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

// errForbidden aborts a write the user is not allowed to make.
var errForbidden = errors.New("accès refusé : dossier en lecture seule")

type Server struct {
	cfg Config
	db  *DB
	mux *http.ServeMux
	hub *Hub

	mu     sync.Mutex // serialises every write to files/, the files table and the rules
	seq    int64      // last sequence number handed out, guarded by mu
	aclSeq int64      // seq at the last change of rights: older cursors get a full snapshot

	thumbSem chan struct{}
}

func NewServer(cfg Config) (*Server, error) {
	for _, d := range []string{"files", "tmp", "trash", "thumbs"} {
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
	s := &Server{cfg: cfg, db: db, mux: http.NewServeMux(), hub: newHub(), thumbSem: make(chan struct{}, 2)}
	if err := db.QueryRow(`SELECT COALESCE(MAX(seq),0) FROM files`).Scan(&s.seq); err != nil {
		return nil, err
	}
	s.aclSeq = db.metaGet("acl_seq")
	if s.aclSeq > s.seq {
		s.seq = s.aclSeq
	}
	if db.migrated {
		log.Print("migrated to the shared tree: each user's files are now in their home folder")
		if err := s.rightsChanged(db); err != nil {
			return nil, err
		}
	}
	if n, err := db.countUsers(); err == nil && n == 0 {
		if cfg.AdminUser != "" && cfg.AdminPassword != "" {
			if err := db.createUser(cfg.AdminUser, cfg.AdminPassword, true); err != nil {
				return nil, fmt.Errorf("create admin user: %w", err)
			}
			log.Printf("created admin user %q", cfg.AdminUser)
		} else {
			log.Print("no user yet: set SYNCDOC_ADMIN_USER / SYNCDOC_ADMIN_PASSWORD or run `syncdoc-server user add <name> --admin`")
		}
	}
	if err := s.ensureHomes(); err != nil {
		return nil, err
	}
	s.routes()
	go s.trashPurgeLoop()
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
	m.HandleFunc("POST /api/password", s.auth(s.handlePassword))
	m.HandleFunc("GET /api/changes", s.auth(s.handleChanges))
	m.HandleFunc("GET /api/list", s.auth(s.handleList))
	m.HandleFunc("GET /api/files/{path...}", s.auth(s.handleGet))
	m.HandleFunc("PUT /api/files/{path...}", s.auth(s.handlePut))
	m.HandleFunc("DELETE /api/files/{path...}", s.auth(s.handleDelete))
	m.HandleFunc("GET /api/thumb/{path...}", s.auth(s.handleThumb))
	m.HandleFunc("POST /api/mkdir", s.auth(s.handleMkdir))
	m.HandleFunc("POST /api/move", s.auth(s.handleMove))
	m.HandleFunc("GET /api/shares", s.auth(s.handleListShares))
	m.HandleFunc("POST /api/shares", s.auth(s.handleCreateShare))
	m.HandleFunc("DELETE /api/shares/{token}", s.auth(s.handleDeleteShare))
	m.HandleFunc("GET /s/{token}", s.handlePublicShare)

	// rights
	m.HandleFunc("GET /api/principals", s.auth(s.handlePrincipals))
	m.HandleFunc("GET /api/acl", s.auth(s.handleGetACL))
	m.HandleFunc("PUT /api/acl", s.auth(s.handlePutACL))

	// administration
	m.HandleFunc("GET /api/admin/users", s.admin(s.handleAdminUsers))
	m.HandleFunc("POST /api/admin/users", s.admin(s.handleAdminCreateUser))
	m.HandleFunc("PATCH /api/admin/users/{name}", s.admin(s.handleAdminUpdateUser))
	m.HandleFunc("DELETE /api/admin/users/{name}", s.admin(s.handleAdminDeleteUser))
	m.HandleFunc("GET /api/admin/groups", s.admin(s.handleAdminGroups))
	m.HandleFunc("POST /api/admin/groups", s.admin(s.handleAdminCreateGroup))
	m.HandleFunc("DELETE /api/admin/groups/{name}", s.admin(s.handleAdminDeleteGroup))
	m.HandleFunc("GET /api/admin/rules", s.admin(s.handleAdminRules))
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

func forbidden(w http.ResponseWriter) { writeErr(w, 403, errForbidden.Error()) }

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

func (s *Server) abs(p string) string {
	return filepath.Join(s.cfg.DataDir, "files", filepath.FromSlash(p))
}

func (s *Server) nextSeq() int64 { s.seq++; return s.seq }

// rightsChanged must be called (under s.mu, or at startup) after any change
// to rules, groups or users: clients with an older cursor get a full snapshot.
func (s *Server) rightsChanged(q querier) error {
	s.aclSeq = s.nextSeq()
	if err := metaSet(q, "acl_seq", s.aclSeq); err != nil {
		return err
	}
	s.hub.notify()
	return nil
}

// ensureHomes creates the home folder of every user.
func (s *Server) ensureHomes() error {
	users, err := s.db.listUsers()
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range users {
		if err := s.ensureHome(u.Name); err != nil {
			return err
		}
	}
	return nil
}

// ensureHome creates a user's home folder (caller holds s.mu).
func (s *Server) ensureHome(name string) error {
	e, err := getEntry(s.db, name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.abs(name), 0o750); err != nil {
		return err
	}
	if e != nil && !e.Deleted && e.Dir {
		return nil
	}
	if e != nil && !e.Deleted { // a file named like the user: keep it aside
		log.Printf("a file is in the way of the home folder of %s", name)
		return nil
	}
	if err := putEntry(s.db, &Entry{Path: name, Dir: true, Mtime: nowMs(), Seq: s.nextSeq()}); err != nil {
		return err
	}
	s.hub.notify()
	return nil
}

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

func (s *Server) admin(h authed) http.HandlerFunc {
	return s.auth(func(w http.ResponseWriter, r *http.Request, u *User) {
		if !u.Admin {
			writeErr(w, 403, "réservé aux administrateurs")
			return
		}
		h(w, r, u)
	})
}

// permsOf loads the rights of u, answering 500 itself on error.
func (s *Server) permsOf(w http.ResponseWriter, u *User) *Perms {
	p, err := s.perms(u)
	if err != nil {
		internal(w, err)
		return nil
	}
	return p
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
	// users created with the CLI while the server runs get their home folder here
	s.mu.Lock()
	err = s.ensureHome(u.Name)
	s.mu.Unlock()
	if err != nil {
		internal(w, err)
		return
	}
	device := req.Device
	if len(device) > 100 {
		device = device[:100]
	}
	tok, err := s.db.createToken(u.ID, device)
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
	writeJSON(w, 200, map[string]any{"token": tok, "username": u.Name, "admin": u.Admin})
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
	p := s.permsOf(w, u)
	if p == nil {
		return
	}
	files, bytes, err := s.db.usage(u.Name)
	if err != nil {
		internal(w, err)
		return
	}
	groups, err := s.db.userGroups(u.ID)
	if err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"username": u.Name, "admin": u.Admin, "home": u.Name, "groups": groups,
		"files": files, "bytes": bytes, "version": version, "perms": p.List()})
}

func (s *Server) handlePassword(w http.ResponseWriter, r *http.Request, u *User) {
	var req struct {
		Old string `json:"old"`
		New string `json:"new"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	full, err := s.db.userByName(u.Name)
	if err != nil || full == nil {
		internal(w, fmt.Errorf("user %s vanished: %v", u.Name, err))
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(full.PassHash), []byte(req.Old)) != nil {
		time.Sleep(700 * time.Millisecond)
		writeErr(w, 400, "mot de passe actuel incorrect")
		return
	}
	// setPassword revokes every device, including this session: the web UI logs in again.
	if err := s.db.setPassword(u.Name, req.New); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:")
	w.Write(indexHTML)
}

// ---------- read ----------

// visibleChanges pages through the change feed and keeps what the user can see.
// The returned cursor also moves past entries that were filtered out.
func (s *Server) visibleChanges(p *Perms, since int64, limit int) (list []Entry, cursor int64, more bool, err error) {
	list = []Entry{}
	cursor = since
	for {
		page, err := s.db.changes(cursor, limit)
		if err != nil {
			return nil, 0, false, err
		}
		for _, e := range page {
			cursor = e.Seq
			if p.Visible(e.Path) {
				list = append(list, e)
			}
		}
		if len(page) < limit {
			return list, cursor, false, nil
		}
		if len(list) > 0 {
			return list, cursor, true, nil
		}
	}
}

func (s *Server) handleChanges(w http.ResponseWriter, r *http.Request, u *User) {
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
	if wait > 120 {
		wait = 120
	}
	const limit = 1000
	deadline := time.Now().Add(time.Duration(wait) * time.Second)
	cursor := since

	for {
		notified := s.hub.wait()
		s.mu.Lock()
		cur, aclSeq := s.seq, s.aclSeq
		s.mu.Unlock()
		p := s.permsOf(w, u)
		if p == nil {
			return
		}
		resp := map[string]any{"admin": u.Admin, "perms": p.List()}

		// Full snapshot: the server went back in time (restored database), or the
		// rights changed since the client's cursor (files appeared or vanished).
		restore := since > cur
		if since > 0 && (restore || since < aclSeq) {
			snap, err := s.db.snapshot(since)
			if err != nil {
				internal(w, err)
				return
			}
			list := []Entry{}
			for _, e := range snap {
				if p.Visible(e.Path) {
					list = append(list, e)
				}
			}
			resp["cursor"], resp["reset"], resp["restore"], resp["more"], resp["changes"] = cur, true, restore, false, list
			writeJSON(w, 200, resp)
			return
		}

		list, next, more, err := s.visibleChanges(p, cursor, limit)
		if err != nil {
			internal(w, err)
			return
		}
		cursor = next
		if len(list) == 0 && since == 0 && cursor < cur {
			cursor = cur
		}
		remaining := time.Until(deadline)
		if len(list) > 0 || remaining <= 0 {
			resp["cursor"], resp["more"], resp["changes"] = cursor, more, list
			writeJSON(w, 200, resp)
			return
		}
		t := time.NewTimer(remaining)
		select {
		case <-notified:
			t.Stop()
			time.Sleep(150 * time.Millisecond) // let bursts settle
		case <-t.C:
		case <-r.Context().Done():
			t.Stop()
			return
		}
	}
}

// listEntry is an Entry with the caller's rights, for the web UI.
type listEntry struct {
	Entry
	Access Level `json:"access"`
	Manage bool  `json:"manage,omitempty"`
}

func (s *Server) handleList(w http.ResponseWriter, r *http.Request, u *User) {
	p, err := cleanPath(r.URL.Query().Get("path"))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	perms := s.permsOf(w, u)
	if perms == nil {
		return
	}
	if p != "" {
		e, err := getEntry(s.db, p)
		if err != nil {
			internal(w, err)
			return
		}
		if e == nil || e.Deleted || !e.Dir || !perms.Visible(p) {
			writeErr(w, 404, "no such folder")
			return
		}
	}
	all, err := s.db.children(p)
	if err != nil {
		internal(w, err)
		return
	}
	list := []listEntry{}
	for _, e := range all {
		if perms.Visible(e.Path) {
			list = append(list, listEntry{Entry: e, Access: perms.Level(e.Path), Manage: e.Dir && canManage(u, e.Path)})
		}
	}
	writeJSON(w, 200, map[string]any{"path": p, "entries": list, "access": perms.Level(p),
		"manage": canManage(u, p)})
}

func (s *Server) handleGet(w http.ResponseWriter, r *http.Request, u *User) {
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
	s.serveFile(w, r, s.abs(p), e, r.URL.Query().Get("dl") == "1")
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
// Each folder created must be writable by the user.
func (s *Server) ensureParents(tx *sql.Tx, perms *Perms, p string) error {
	parts := strings.Split(p, "/")
	for i := 1; i < len(parts); i++ {
		anc := strings.Join(parts[:i], "/")
		e, err := getEntry(tx, anc)
		if err != nil {
			return err
		}
		if e != nil && !e.Deleted {
			if !e.Dir {
				return errConflict
			}
			continue
		}
		if !perms.CanWrite(anc) {
			return errForbidden
		}
		if err := os.MkdirAll(s.abs(anc), 0o750); err != nil {
			return err
		}
		if err := putEntry(tx, &Entry{Path: anc, Dir: true, Mtime: nowMs(), Seq: s.nextSeq()}); err != nil {
			return err
		}
	}
	return os.MkdirAll(filepath.Dir(s.abs(p)), 0o750)
}

func parentsErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errConflict):
		writeErr(w, 409, "a parent of this path is a file")
	case errors.Is(err, errForbidden):
		forbidden(w)
	default:
		internal(w, err)
	}
}

// toTrash moves a file or folder into the trash (or deletes it when the trash is disabled).
func (s *Server) toTrash(p string) error {
	src := s.abs(p)
	if s.cfg.TrashDays <= 0 {
		return os.RemoveAll(src)
	}
	dst := filepath.Join(s.cfg.DataDir, "trash", time.Now().UTC().Format("20060102-150405.000"), filepath.FromSlash(p))
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return err
	}
	err := os.Rename(src, dst)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// isHome reports whether p is the home folder of an existing user.
func (s *Server) isHome(p string) bool {
	if !isTopLevel(p) {
		return false
	}
	u, err := s.db.userByName(p)
	return err == nil && u != nil
}

func (s *Server) handlePut(w http.ResponseWriter, r *http.Request, u *User) {
	p, err := cleanPath(r.PathValue("path"))
	if err != nil || p == "" {
		writeErr(w, 400, "invalid path")
		return
	}
	perms := s.permsOf(w, u)
	if perms == nil {
		return
	}
	if !perms.CanWrite(p) {
		forbidden(w)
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
	cur, err := getEntry(s.db, p)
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
	if err := s.ensureParents(tx, perms, p); err != nil {
		parentsErr(w, err)
		return
	}
	dst := s.abs(p)
	if live {
		if err := s.toTrash(p); err != nil {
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
	if err := putEntry(tx, e); err != nil {
		internal(w, err)
		return
	}
	if err := tx.Commit(); err != nil {
		internal(w, err)
		return
	}
	s.hub.notify()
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
	perms := s.permsOf(w, u)
	if perms == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := getEntry(s.db, p)
	if err != nil {
		internal(w, err)
		return
	}
	if cur == nil || cur.Deleted || !perms.Visible(p) {
		writeErr(w, 404, "not found")
		return
	}
	// Removing an item changes its parent folder: both must be writable.
	if !perms.CanWriteTree(p) || !perms.CanWrite(parent(p)) || (!u.Admin && s.isHome(p)) {
		forbidden(w)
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
	rules := false
	if cur.Dir {
		desc, err := descendants(tx, p)
		if err != nil {
			internal(w, err)
			return
		}
		for i := len(desc) - 1; i >= 0; i-- { // children before parents
			d := desc[i]
			d.Deleted, d.Seq = true, s.nextSeq()
			if err := putEntry(tx, &d); err != nil {
				internal(w, err)
				return
			}
		}
		if rs, err := rulesTree(tx, p); err == nil && len(rs) > 0 {
			rules = true
			if err := deleteRulesTree(tx, p); err != nil {
				internal(w, err)
				return
			}
		}
	}
	cur.Deleted, cur.Seq = true, s.nextSeq()
	if err := putEntry(tx, cur); err != nil {
		internal(w, err)
		return
	}
	if rules {
		if err := s.rightsChanged(tx); err != nil {
			internal(w, err)
			return
		}
	}
	if err := s.toTrash(p); err != nil {
		internal(w, err)
		return
	}
	if err := tx.Commit(); err != nil {
		internal(w, err)
		return
	}
	s.hub.notify()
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
	perms := s.permsOf(w, u)
	if perms == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := getEntry(s.db, p)
	if err != nil {
		internal(w, err)
		return
	}
	if cur != nil && !cur.Deleted && perms.Visible(p) {
		if cur.Dir {
			writeJSON(w, 200, cur)
		} else {
			writeJSON(w, 409, map[string]any{"error": "a file exists at this path", "current": cur})
		}
		return
	}
	if !perms.CanWrite(p) {
		forbidden(w)
		return
	}
	tx, err := s.db.Begin()
	if err != nil {
		internal(w, err)
		return
	}
	defer tx.Rollback()
	if err := s.ensureParents(tx, perms, p); err != nil {
		parentsErr(w, err)
		return
	}
	if err := os.MkdirAll(s.abs(p), 0o750); err != nil {
		internal(w, err)
		return
	}
	e := &Entry{Path: p, Dir: true, Mtime: nowMs(), Seq: s.nextSeq()}
	if err := putEntry(tx, e); err != nil {
		internal(w, err)
		return
	}
	if err := tx.Commit(); err != nil {
		internal(w, err)
		return
	}
	s.hub.notify()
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
	perms := s.permsOf(w, u)
	if perms == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	src, err := getEntry(s.db, from)
	if err != nil {
		internal(w, err)
		return
	}
	if src == nil || src.Deleted || !perms.Visible(from) {
		writeErr(w, 404, "not found")
		return
	}
	if !perms.CanWriteTree(from) || !perms.CanWrite(parent(from)) || !perms.CanWrite(to) || (!u.Admin && s.isHome(from)) {
		forbidden(w)
		return
	}
	dst, err := getEntry(s.db, to)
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
	if err := s.ensureParents(tx, perms, to); err != nil {
		parentsErr(w, err)
		return
	}
	var desc []Entry
	if src.Dir {
		if desc, err = descendants(tx, from); err != nil {
			internal(w, err)
			return
		}
	}
	// Order matters for clients: creations first (parents first), then deletions
	// (children first), so a client can copy the still-present local file instead
	// of downloading it again.
	ne := *src
	ne.Path, ne.Seq = to, s.nextSeq()
	if err := putEntry(tx, &ne); err != nil {
		internal(w, err)
		return
	}
	for _, d := range desc {
		n := d
		n.Path, n.Seq = to+d.Path[len(from):], s.nextSeq()
		if err := putEntry(tx, &n); err != nil {
			internal(w, err)
			return
		}
	}
	for i := len(desc) - 1; i >= 0; i-- {
		d := desc[i]
		d.Deleted, d.Seq = true, s.nextSeq()
		if err := putEntry(tx, &d); err != nil {
			internal(w, err)
			return
		}
	}
	src.Deleted, src.Seq = true, s.nextSeq()
	if err := putEntry(tx, src); err != nil {
		internal(w, err)
		return
	}
	// The rules follow the folder when the user may manage the destination;
	// otherwise they are dropped (nobody can place rules where they have no say).
	var rulesMoved bool
	if src.Dir {
		if canManage(u, to) {
			rulesMoved, err = moveRulesTree(tx, from, to)
		} else {
			var rs []Rule
			if rs, err = rulesTree(tx, from); err == nil && len(rs) > 0 {
				rulesMoved, err = true, deleteRulesTree(tx, from)
			}
		}
		if err != nil {
			internal(w, err)
			return
		}
	}
	if rulesMoved {
		if err := s.rightsChanged(tx); err != nil {
			internal(w, err)
			return
		}
	}
	if err := os.Rename(s.abs(from), s.abs(to)); err != nil {
		internal(w, err)
		return
	}
	if err := tx.Commit(); err != nil {
		_ = os.Rename(s.abs(to), s.abs(from))
		internal(w, err)
		return
	}
	s.hub.notify()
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
	// The link only works while its creator can still read the file.
	perms, err := s.perms(u)
	if err != nil {
		internal(w, err)
		return
	}
	e, err := getEntry(s.db, sh.Path)
	if err != nil {
		internal(w, err)
		return
	}
	if e == nil || e.Deleted || e.Dir || !perms.CanRead(sh.Path) {
		http.Error(w, "Ce fichier n'existe plus", 404)
		return
	}
	s.serveFile(w, r, s.abs(sh.Path), e, r.URL.Query().Get("inline") != "1")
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

// purgeTrash removes old batches: trash/<batch>/..., and trash/<user>/<batch>/... (v0.1 layout).
func (s *Server) purgeTrash() {
	root := filepath.Join(s.cfg.DataDir, "trash")
	limit := time.Now().UTC().Add(-time.Duration(s.cfg.TrashDays) * 24 * time.Hour)
	var purge func(dir string, depth int)
	purge = func(dir string, depth int) {
		ents, _ := os.ReadDir(dir)
		for _, b := range ents {
			t, err := time.Parse("20060102-150405.000", b.Name())
			switch {
			case err == nil && t.Before(limit):
				_ = os.RemoveAll(filepath.Join(dir, b.Name()))
			case err != nil && depth == 0 && b.IsDir():
				purge(filepath.Join(dir, b.Name()), 1)
			}
		}
	}
	purge(root, 0)
}

// ---------- long-poll hub ----------

// Hub wakes up long-polls when anything changes; each one then filters what its user may see.
type Hub struct {
	mu sync.Mutex
	ch chan struct{}
}

func newHub() *Hub { return &Hub{ch: make(chan struct{})} }

// wait returns a channel closed at the next change.
func (h *Hub) wait() <-chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ch
}

func (h *Hub) notify() {
	h.mu.Lock()
	defer h.mu.Unlock()
	close(h.ch)
	h.ch = make(chan struct{})
}
