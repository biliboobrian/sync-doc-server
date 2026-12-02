package main

import (
	"net/http"
	"sort"
	"strings"
)

// ---------- rights on folders ----------

// handlePrincipals lists who a folder can be shared with.
func (s *Server) handlePrincipals(w http.ResponseWriter, r *http.Request, u *User) {
	users, err := s.db.listUsers()
	if err != nil {
		internal(w, err)
		return
	}
	groups, err := s.db.groups()
	if err != nil {
		internal(w, err)
		return
	}
	un := []string{}
	for _, x := range users {
		un = append(un, x.Name)
	}
	gn := []string{}
	for g := range groups {
		gn = append(gn, g)
	}
	sort.Slice(gn, func(i, j int) bool { return strings.ToLower(gn[i]) < strings.ToLower(gn[j]) })
	writeJSON(w, 200, map[string]any{"users": un, "groups": gn})
}

func (s *Server) handleGetACL(w http.ResponseWriter, r *http.Request, u *User) {
	p, err := cleanPath(r.URL.Query().Get("path"))
	if err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	if !canManage(u, p) {
		writeErr(w, 403, "vous ne pouvez pas gérer les droits de ce dossier")
		return
	}
	rules, err := s.db.rulesAt(p)
	if err != nil {
		internal(w, err)
		return
	}
	// rules set on the parents, which apply here unless overridden
	inherited := []Rule{}
	if p != "" {
		for q := parent(p); ; q = parent(q) {
			rs, err := s.db.rulesAt(q)
			if err != nil {
				internal(w, err)
				return
			}
			for _, r := range rs {
				r.Path = q
				inherited = append(inherited, r)
			}
			if q == "" {
				break
			}
		}
	}
	for i := range rules {
		rules[i].Path = ""
	}
	owner := ""
	if first, _, _ := strings.Cut(p, "/"); s.isHome(first) {
		owner = first
	}
	writeJSON(w, 200, map[string]any{"path": p, "rules": rules, "inherited": inherited, "owner": owner})
}

func (s *Server) handlePutACL(w http.ResponseWriter, r *http.Request, u *User) {
	var req struct {
		Path  string `json:"path"`
		Rules []Rule `json:"rules"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "requête invalide")
		return
	}
	p, err := cleanPath(req.Path)
	if err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	if !canManage(u, p) {
		writeErr(w, 403, "vous ne pouvez pas gérer les droits de ce dossier")
		return
	}
	users, err := s.db.listUsers()
	if err != nil {
		internal(w, err)
		return
	}
	groups, err := s.db.groups()
	if err != nil {
		internal(w, err)
		return
	}
	known := map[string]bool{"*": true}
	for _, x := range users {
		known["u:"+x.Name] = true
	}
	for g := range groups {
		known["g:"+g] = true
	}
	seen := map[string]bool{}
	for _, rule := range req.Rules {
		if !known[rule.Subject] {
			writeErr(w, 400, "utilisateur ou groupe inconnu : "+strings.TrimPrefix(strings.TrimPrefix(rule.Subject, "u:"), "g:"))
			return
		}
		if seen[rule.Subject] {
			writeErr(w, 400, "règle en double")
			return
		}
		seen[rule.Subject] = true
		if rule.Level < None || rule.Level > Write {
			writeErr(w, 400, "niveau invalide")
			return
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if p != "" {
		e, err := getEntry(s.db, p)
		if err != nil {
			internal(w, err)
			return
		}
		if e == nil || e.Deleted || !e.Dir {
			writeErr(w, 404, "no such folder")
			return
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		internal(w, err)
		return
	}
	defer tx.Rollback()
	if err := setRules(tx, p, req.Rules); err != nil {
		internal(w, err)
		return
	}
	if err := s.rightsChanged(tx); err != nil {
		internal(w, err)
		return
	}
	if err := tx.Commit(); err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- administration ----------

type adminUser struct {
	Name   string   `json:"name"`
	Admin  bool     `json:"admin"`
	Groups []string `json:"groups"`
	Files  int64    `json:"files"`
	Bytes  int64    `json:"bytes"`
}

func (s *Server) handleAdminUsers(w http.ResponseWriter, r *http.Request, u *User) {
	users, err := s.db.listUsers()
	if err != nil {
		internal(w, err)
		return
	}
	out := []adminUser{}
	for _, x := range users {
		g, err := s.db.userGroups(x.ID)
		if err != nil {
			internal(w, err)
			return
		}
		files, bytes, err := s.db.usage(x.Name)
		if err != nil {
			internal(w, err)
			return
		}
		out = append(out, adminUser{Name: x.Name, Admin: x.Admin, Groups: g, Files: files, Bytes: bytes})
	}
	files, bytes, err := s.db.usage("")
	if err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"users": out, "files": files, "bytes": bytes})
}

func (s *Server) handleAdminCreateUser(w http.ResponseWriter, r *http.Request, u *User) {
	var req struct {
		Name     string   `json:"name"`
		Password string   `json:"password"`
		Admin    bool     `json:"admin"`
		Groups   []string `json:"groups"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "requête invalide")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, err := getEntry(s.db, req.Name); err == nil && e != nil && !e.Deleted && !e.Dir {
		writeErr(w, 409, "un fichier porte déjà ce nom à la racine")
		return
	}
	if err := s.db.createUser(req.Name, req.Password, req.Admin); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	nu, err := s.db.userByName(req.Name)
	if err != nil || nu == nil {
		internal(w, err)
		return
	}
	if len(req.Groups) > 0 {
		if err := s.db.setUserGroups(nu.ID, req.Groups); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if err := s.ensureHome(nu.Name); err != nil {
		internal(w, err)
		return
	}
	if err := s.rightsChanged(s.db); err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, 201, map[string]bool{"ok": true})
}

func (s *Server) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request, u *User) {
	var req struct {
		Password *string   `json:"password"`
		Admin    *bool     `json:"admin"`
		Groups   *[]string `json:"groups"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "requête invalide")
		return
	}
	target, err := s.db.userByName(r.PathValue("name"))
	if err != nil {
		internal(w, err)
		return
	}
	if target == nil {
		writeErr(w, 404, "utilisateur inconnu")
		return
	}
	if req.Admin != nil && !*req.Admin && target.ID == u.ID {
		writeErr(w, 400, "vous ne pouvez pas retirer vos propres droits d'administrateur")
		return
	}
	if req.Password != nil {
		if err := s.db.setPassword(target.Name, *req.Password); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if req.Admin != nil {
		if err := s.db.setAdmin(target.Name, *req.Admin); err != nil {
			internal(w, err)
			return
		}
	}
	if req.Groups != nil {
		if err := s.db.setUserGroups(target.ID, *req.Groups); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.Admin != nil || req.Groups != nil {
		if err := s.rightsChanged(s.db); err != nil {
			internal(w, err)
			return
		}
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request, u *User) {
	name := r.PathValue("name")
	if name == u.Name {
		writeErr(w, 400, "vous ne pouvez pas supprimer votre propre compte")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.db.deleteUser(name); err != nil {
		writeErr(w, 404, "utilisateur inconnu")
		return
	}
	// The home folder is kept (visible to admins): delete it from the files if wanted.
	if err := s.rightsChanged(s.db); err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleAdminGroups(w http.ResponseWriter, r *http.Request, u *User) {
	groups, err := s.db.groups()
	if err != nil {
		internal(w, err)
		return
	}
	type group struct {
		Name    string   `json:"name"`
		Members []string `json:"members"`
	}
	out := []group{}
	for n, m := range groups {
		out = append(out, group{n, m})
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	writeJSON(w, 200, out)
}

func (s *Server) handleAdminCreateGroup(w http.ResponseWriter, r *http.Request, u *User) {
	var req struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "requête invalide")
		return
	}
	if err := s.db.createGroup(strings.TrimSpace(req.Name)); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, map[string]bool{"ok": true})
}

func (s *Server) handleAdminDeleteGroup(w http.ResponseWriter, r *http.Request, u *User) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.db.deleteGroup(r.PathValue("name")); err != nil {
		internal(w, err)
		return
	}
	if err := s.rightsChanged(s.db); err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// handleAdminRules lists every rule, for an overview of who can see what.
func (s *Server) handleAdminRules(w http.ResponseWriter, r *http.Request, u *User) {
	rules, err := s.db.allRules()
	if err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, 200, rules)
}
