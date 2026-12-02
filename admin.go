package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/text/unicode/norm"
)

// ---------- admin: users and root folders ----------
//
// Every user has a root folder: a top-level folder of data/files. By default it
// is named after the user, but an admin can pick another one, and several users
// can share the same root (a family folder, a team folder...).

func (s *Server) adminRoutes() {
	m := s.mux
	m.HandleFunc("GET /api/admin/users", s.admin(s.handleAdminUsers))
	m.HandleFunc("POST /api/admin/users", s.admin(s.handleAdminCreateUser))
	m.HandleFunc("PATCH /api/admin/users/{name}", s.admin(s.handleAdminUpdateUser))
	m.HandleFunc("DELETE /api/admin/users/{name}", s.admin(s.handleAdminDeleteUser))
	m.HandleFunc("GET /api/admin/folders", s.admin(s.handleAdminFolders))
}

func (s *Server) admin(h authed) http.HandlerFunc {
	return s.auth(func(w http.ResponseWriter, r *http.Request, u *User) {
		if !u.Admin {
			writeErr(w, 403, "admin only")
			return
		}
		h(w, r, u)
	})
}

func (s *Server) handleAdminUsers(w http.ResponseWriter, r *http.Request, _ *User) {
	list, err := s.db.userInfos()
	if err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, 200, list)
}

func (s *Server) handleAdminCreateUser(w http.ResponseWriter, r *http.Request, _ *User) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Admin    bool   `json:"admin"`
		Root     string `json:"root"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	name := strings.TrimSpace(req.Username)
	if err := validUsername(name); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	root := strings.TrimSpace(req.Root)
	if root == "" {
		root = name
	}
	root, err := validRoot(root)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.db.createUser(name, req.Password, req.Admin, root); err != nil {
		code := 400
		if errors.Is(err, errUserExists) {
			code = 409
		}
		writeErr(w, code, err.Error())
		return
	}
	if err := s.prepareRoot(root); err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, 201, map[string]any{"username": name, "root": root, "admin": req.Admin})
}

func (s *Server) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request, me *User) {
	var req struct {
		Password *string `json:"password"`
		Admin    *bool   `json:"admin"`
		Root     *string `json:"root"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	u, err := s.db.userByName(r.PathValue("name"))
	if err != nil {
		internal(w, err)
		return
	}
	if u == nil {
		writeErr(w, 404, "no such user")
		return
	}
	var root string
	if req.Root != nil {
		if root, err = validRoot(strings.TrimSpace(*req.Root)); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.Admin != nil && !*req.Admin && u.Admin && u.ID == me.ID {
		writeErr(w, 400, "you cannot remove your own admin rights")
		return
	}
	if req.Password != nil {
		if err := s.db.setPassword(u.Name, *req.Password); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.Admin != nil && *req.Admin != u.Admin {
		if err := s.db.setAdmin(u.Name, *req.Admin); err != nil {
			internal(w, err)
			return
		}
	}
	if req.Root != nil && root != u.Root {
		if err := s.prepareRoot(root); err != nil {
			internal(w, err)
			return
		}
		if err := s.db.setRoot(u.Name, root); err != nil {
			internal(w, err)
			return
		}
		// wake the user's long-polling devices so they notice the move right away
		s.hub.notify(u.Root)
		log.Printf("user %q moved from root %q to %q", u.Name, u.Root, root)
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request, me *User) {
	name := r.PathValue("name")
	if name == me.Name {
		writeErr(w, 400, "you cannot delete your own account")
		return
	}
	if err := s.db.deleteUser(name); err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// FolderInfo is a root folder candidate shown by the folder picker.
type FolderInfo struct {
	Name  string   `json:"name"`
	Users []string `json:"users"`
	Files int64    `json:"files"`
	Bytes int64    `json:"bytes"`
}

// handleAdminFolders lists the top-level folders of data/files, plus roots
// assigned to users that do not exist on disk yet.
func (s *Server) handleAdminFolders(w http.ResponseWriter, r *http.Request, _ *User) {
	byName := map[string]*FolderInfo{}
	get := func(n string) *FolderInfo {
		f := byName[n]
		if f == nil {
			f = &FolderInfo{Name: n, Users: []string{}}
			byName[n] = f
		}
		return f
	}
	ents, err := os.ReadDir(filepath.Join(s.cfg.DataDir, "files"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		internal(w, err)
		return
	}
	for _, e := range ents {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			get(norm.NFC.String(e.Name()))
		}
	}
	users, err := s.db.listUsers()
	if err != nil {
		internal(w, err)
		return
	}
	for _, u := range users {
		f := get(u.Root)
		f.Users = append(f.Users, u.Name)
	}
	usage, err := s.db.rootUsage()
	if err != nil {
		internal(w, err)
		return
	}
	out := make([]FolderInfo, 0, len(byName))
	for n, f := range byName {
		if u, ok := usage[n]; ok {
			f.Files, f.Bytes = u[0], u[1]
		}
		out = append(out, *f)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	writeJSON(w, 200, out)
}

// prepareRoot creates a root folder if needed and, in the background, indexes
// files that were put there by hand (copied onto the server, restored from a
// backup...) so that they show up and get synchronised.
func (s *Server) prepareRoot(root string) error {
	dir := s.rootDir(root)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	go func() {
		n, err := s.indexRoot(root)
		if err != nil {
			log.Printf("indexing root %q: %v", root, err)
		} else if n > 0 {
			log.Printf("indexed %d new item(s) found in root %q", n, root)
		}
	}()
	return nil
}

// indexRoot adds to the index every file or folder present on disk under the
// root but unknown to the index. Files are hashed without holding the write
// lock; each insert re-checks that nobody indexed the path in the meantime.
func (s *Server) indexRoot(root string) (int, error) {
	base := s.rootDir(root)
	type found struct {
		path string
		dir  bool
		size int64
		mt   int64
		abs  string
	}
	var todo []found
	err := filepath.WalkDir(base, func(abs string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entry: skip it
		}
		if abs == base {
			return nil
		}
		rel, err := filepath.Rel(base, abs)
		if err != nil {
			return nil
		}
		p, err := cleanPath(filepath.ToSlash(rel))
		if err != nil || p == "" || p != filepath.ToSlash(rel) {
			// not representable as a client path (or not NFC): leave it alone
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return nil
		}
		e, err := getEntry(s.db, root, p)
		if err != nil {
			return err
		}
		if e != nil && !e.Deleted {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		todo = append(todo, found{path: p, dir: d.IsDir(), size: fi.Size(), mt: fi.ModTime().UnixMilli(), abs: abs})
		return nil
	})
	if err != nil {
		return 0, err
	}
	added := 0
	for _, f := range todo {
		e := &Entry{Path: f.path, Dir: f.dir, Mtime: f.mt}
		if !f.dir {
			h, size, err := hashFile(f.abs)
			if err != nil {
				continue // vanished or unreadable
			}
			e.Hash, e.Size = h, size
		}
		s.mu.Lock()
		cur, err := getEntry(s.db, root, f.path)
		if err == nil && (cur == nil || cur.Deleted) {
			e.Seq = s.nextSeq()
			err = putEntry(s.db, root, e)
			if err == nil {
				added++
			}
		}
		s.mu.Unlock()
		if err != nil {
			return added, err
		}
	}
	if added > 0 {
		s.hub.notify(root)
	}
	return added, nil
}

// indexAllRoots runs at startup: it picks up files placed by hand in the users'
// root folders while the server was stopped (or through the CLI).
func (s *Server) indexAllRoots() {
	users, err := s.db.listUsers()
	if err != nil {
		log.Print("indexing roots: ", err)
		return
	}
	done := map[string]bool{}
	for _, u := range users {
		if done[u.Root] {
			continue
		}
		done[u.Root] = true
		if n, err := s.indexRoot(u.Root); err != nil {
			log.Printf("indexing root %q: %v", u.Root, err)
		} else if n > 0 {
			log.Printf("indexed %d new item(s) found in root %q", n, u.Root)
		}
	}
}

func hashFile(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
