package main

import (
	"encoding/json"
	"errors"
	"strings"
)

// Level is an access level on a folder (and everything below it).
type Level int

const (
	None  Level = 0
	Read  Level = 1
	Write Level = 2
)

var levelNames = []string{"none", "read", "write"}

func (l Level) MarshalJSON() ([]byte, error) {
	if l < None || l > Write {
		l = None
	}
	return json.Marshal(levelNames[l])
}

func (l *Level) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	for i, n := range levelNames {
		if n == s {
			*l = Level(i)
			return nil
		}
	}
	return errors.New("invalid level")
}

// Perms are the effective rights of one user.
//
// Rules are attached to paths and apply to everything below, the deepest rule
// wins. When several rules match at the same path, a rule naming the user wins
// over group / everyone rules (so a user can be excluded from a group's
// folder); otherwise the most permissive one wins.
// Every user has write access to their home folder, "<name>" at the root.
// Admins have write access everywhere.
type Perms struct {
	Admin bool
	At    map[string]Level // resolved level at each path having a rule for this user
}

func (s *Server) perms(u *User) (*Perms, error) {
	p := &Perms{Admin: u.Admin, At: map[string]Level{}}
	if u.Admin {
		return p, nil
	}
	rules, err := s.db.rulesFor(u)
	if err != nil {
		return nil, err
	}
	users, err := s.db.listUsers()
	if err != nil {
		return nil, err
	}
	// Home folders are private: rules set higher (e.g. on the root) do not
	// reach them, only rules set on or inside a home folder do.
	for _, o := range users {
		p.At[o.Name] = None
	}
	p.At[u.Name] = Write // own home folder, unless a rule names the user explicitly
	type acc struct {
		user, other Level
		hasUser     bool
		hasOther    bool
	}
	m := map[string]*acc{}
	for _, r := range rules {
		a := m[r.Path]
		if a == nil {
			a = &acc{}
			m[r.Path] = a
		}
		if strings.HasPrefix(r.Subject, "u:") {
			a.user, a.hasUser = r.Level, true
		} else if !a.hasOther || r.Level > a.other {
			a.other, a.hasOther = r.Level, true
		}
	}
	for path, a := range m {
		switch {
		case a.hasUser:
			p.At[path] = a.user
		case path == u.Name: // a group rule cannot restrict one's own home folder
		default:
			p.At[path] = a.other
		}
	}
	// Drop the "None" entries that only mark other homes and change nothing,
	// so clients get a short list.
	for path, l := range p.At {
		if l == None && parentLevel(p.At, path) == None {
			delete(p.At, path)
		}
	}
	return p, nil
}

// parentLevel is the level inherited by path from its ancestors.
func parentLevel(at map[string]Level, path string) Level {
	if path == "" {
		return None
	}
	for q := parent(path); ; q = parent(q) {
		if l, ok := at[q]; ok {
			return l
		}
		if q == "" {
			return None
		}
	}
}

func parent(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[:i]
	}
	return ""
}

// Level returns the access level on path p ("" = root).
func (p *Perms) Level(path string) Level {
	if p.Admin {
		return Write
	}
	for q := path; ; q = parent(q) {
		if l, ok := p.At[q]; ok {
			return l
		}
		if q == "" {
			return None
		}
	}
}

func (p *Perms) CanRead(path string) bool  { return p.Level(path) >= Read }
func (p *Perms) CanWrite(path string) bool { return p.Level(path) >= Write }

// Visible reports whether path can be listed: readable, or a folder on the way
// to something readable (its other content stays hidden).
func (p *Perms) Visible(path string) bool {
	if path == "" || p.CanRead(path) {
		return true
	}
	prefix := path + "/"
	for q, l := range p.At {
		if l >= Read && strings.HasPrefix(q, prefix) {
			return true
		}
	}
	return false
}

// CanWriteTree reports whether path and everything below it is writable
// (needed to delete or move a folder).
func (p *Perms) CanWriteTree(path string) bool {
	if !p.CanWrite(path) {
		return false
	}
	prefix := path + "/"
	for q, l := range p.At {
		if l < Write && strings.HasPrefix(q, prefix) {
			return false
		}
	}
	return true
}

// List returns the rule points, for clients that check rights locally.
func (p *Perms) List() []Rule {
	out := make([]Rule, 0, len(p.At))
	for q, l := range p.At {
		out = append(out, Rule{Path: q, Level: l})
	}
	return out
}

// canManage reports whether u may edit the rules of path: admins everywhere,
// users inside their own home folder.
func canManage(u *User, p string) bool {
	return u.Admin || p == u.Name || strings.HasPrefix(p, u.Name+"/")
}

// isTopLevel reports whether p is directly at the root (home folders, shared roots).
func isTopLevel(p string) bool { return p != "" && !strings.Contains(p, "/") }
