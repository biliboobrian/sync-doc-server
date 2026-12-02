package main

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

// Files live in one tree shared by every user; access is decided by the
// rules of the acl table (see perms.go). Each user has a home folder named
// after them at the root of the tree.
const schema = `
CREATE TABLE IF NOT EXISTS users (
	id         INTEGER PRIMARY KEY,
	username   TEXT NOT NULL UNIQUE,
	pass_hash  TEXT NOT NULL,
	is_admin   INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens (
	hash       TEXT PRIMARY KEY,
	user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	device     TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	last_used  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS shares (
	token      TEXT PRIMARY KEY,
	user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	path       TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS groups (
	id   INTEGER PRIMARY KEY,
	name TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS group_members (
	group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
	user_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	PRIMARY KEY (group_id, user_id)
);
-- subject: "*" (everyone), "u:<user>" or "g:<group>"; level: 0 none, 1 read, 2 write
CREATE TABLE IF NOT EXISTS acl (
	path    TEXT NOT NULL,
	subject TEXT NOT NULL,
	level   INTEGER NOT NULL,
	PRIMARY KEY (path, subject)
);
CREATE TABLE IF NOT EXISTS meta (
	k TEXT PRIMARY KEY,
	v INTEGER NOT NULL
);
`

const filesSchema = `
CREATE TABLE IF NOT EXISTS files (
	path    TEXT PRIMARY KEY,
	is_dir  INTEGER NOT NULL DEFAULT 0,
	size    INTEGER NOT NULL DEFAULT 0,
	mtime   INTEGER NOT NULL DEFAULT 0,
	hash    TEXT NOT NULL DEFAULT '',
	deleted INTEGER NOT NULL DEFAULT 0,
	seq     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS files_seq ON files(seq);
`

// Entry is a file or directory as seen by clients. Mtime is in Unix milliseconds.
type Entry struct {
	Path    string `json:"path"`
	Dir     bool   `json:"dir"`
	Size    int64  `json:"size"`
	Mtime   int64  `json:"mtime"`
	Hash    string `json:"hash"`
	Deleted bool   `json:"deleted"`
	Seq     int64  `json:"seq"`
}

type User struct {
	ID       int64
	Name     string
	PassHash string
	Admin    bool
}

type Share struct {
	Token     string `json:"token"`
	Path      string `json:"path"`
	CreatedAt int64  `json:"createdAt"`
	ExpiresAt int64  `json:"expiresAt"`
	URL       string `json:"url,omitempty"`
}

type querier interface {
	QueryRow(query string, args ...any) *sql.Row
	Query(query string, args ...any) (*sql.Rows, error)
	Exec(query string, args ...any) (sql.Result, error)
}

type DB struct {
	*sql.DB
	migrated bool // the per-user layout of v0.1 was converted at startup
}

func openDB(dataDir string) (*DB, error) {
	dsn := "file:" + filepath.ToSlash(filepath.Join(dataDir, "syncdoc.db")) +
		"?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	d := &DB{DB: db}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}
	if err := d.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	if _, err := db.Exec(filesSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}
	return d, nil
}

// migrate converts the v0.1 layout (one file tree per user) to the shared
// tree: every path gets its owner's name as first segment. Files on disk are
// already stored as files/<user>/<path>, so nothing moves on disk.
func (d *DB) migrate() error {
	var hasUserID int
	if err := d.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('files') WHERE name='user_id'`).Scan(&hasUserID); err != nil {
		return err
	}
	if hasUserID == 0 {
		return nil
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		`CREATE TABLE files_v2 (path TEXT PRIMARY KEY, is_dir INTEGER NOT NULL DEFAULT 0, size INTEGER NOT NULL DEFAULT 0,
			mtime INTEGER NOT NULL DEFAULT 0, hash TEXT NOT NULL DEFAULT '', deleted INTEGER NOT NULL DEFAULT 0, seq INTEGER NOT NULL)`,
		`INSERT INTO files_v2(path, is_dir, size, mtime, hash, deleted, seq)
			SELECT u.username || '/' || f.path, f.is_dir, f.size, f.mtime, f.hash, f.deleted, f.seq
			FROM files f JOIN users u ON u.id = f.user_id`,
		`DROP TABLE files`,
		`ALTER TABLE files_v2 RENAME TO files`,
		`UPDATE shares SET path = (SELECT username FROM users WHERE users.id = shares.user_id) || '/' || path`,
	} {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	d.migrated = true
	return nil
}

func (d *DB) metaGet(k string) (v int64) {
	_ = d.QueryRow(`SELECT v FROM meta WHERE k=?`, k).Scan(&v)
	return
}

func metaSet(q querier, k string, v int64) error {
	_, err := q.Exec(`INSERT INTO meta(k, v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v)
	return err
}

func nowMs() int64 { return time.Now().UnixMilli() }

func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func sha256hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// ---------- users ----------

var usernameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

func validUsername(n string) error {
	if !usernameRe.MatchString(n) {
		return errors.New("nom invalide (lettres, chiffres, . _ - ; 64 caractères max)")
	}
	return nil
}

func hashPassword(password string) (string, error) {
	if len(password) < 8 {
		return "", errors.New("le mot de passe doit faire au moins 8 caractères")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(h), err
}

func (d *DB) createUser(name, password string, admin bool) error {
	if err := validUsername(name); err != nil {
		return err
	}
	h, err := hashPassword(password)
	if err != nil {
		return err
	}
	_, err = d.Exec(`INSERT INTO users(username, pass_hash, is_admin, created_at) VALUES(?,?,?,?)`,
		name, h, admin, nowMs())
	if err != nil && isUnique(err) {
		return errors.New("ce nom est déjà pris")
	}
	return err
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "unique")
}

func (d *DB) setPassword(name, password string) error {
	h, err := hashPassword(password)
	if err != nil {
		return err
	}
	u, err := d.userByName(name)
	if err != nil {
		return err
	}
	if u == nil {
		return errors.New("no such user")
	}
	if _, err := d.Exec(`UPDATE users SET pass_hash=? WHERE id=?`, h, u.ID); err != nil {
		return err
	}
	_, err = d.Exec(`DELETE FROM tokens WHERE user_id=?`, u.ID)
	return err
}

func (d *DB) setAdmin(name string, admin bool) error {
	_, err := d.Exec(`UPDATE users SET is_admin=? WHERE username=?`, admin, name)
	return err
}

func (d *DB) deleteUser(name string) error {
	res, err := d.Exec(`DELETE FROM users WHERE username=?`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("no such user")
	}
	_, err = d.Exec(`DELETE FROM acl WHERE subject=?`, "u:"+name)
	return err
}

func (d *DB) countUsers() (n int, err error) {
	err = d.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	return
}

func (d *DB) listUsers() ([]User, error) {
	rows, err := d.Query(`SELECT id, username, is_admin FROM users ORDER BY username COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Name, &u.Admin); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (d *DB) userByName(name string) (*User, error) {
	u := &User{}
	err := d.QueryRow(`SELECT id, username, pass_hash, is_admin FROM users WHERE username=?`, name).
		Scan(&u.ID, &u.Name, &u.PassHash, &u.Admin)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return u, err
}

// ---------- groups ----------

func (d *DB) createGroup(name string) error {
	if err := validUsername(name); err != nil {
		return err
	}
	_, err := d.Exec(`INSERT INTO groups(name) VALUES(?)`, name)
	if isUnique(err) {
		return errors.New("ce groupe existe déjà")
	}
	return err
}

func (d *DB) deleteGroup(name string) error {
	if _, err := d.Exec(`DELETE FROM groups WHERE name=?`, name); err != nil {
		return err
	}
	_, err := d.Exec(`DELETE FROM acl WHERE subject=?`, "g:"+name)
	return err
}

// groups returns every group with its members.
func (d *DB) groups() (map[string][]string, error) {
	rows, err := d.Query(`SELECT g.name, COALESCE(u.username, '') FROM groups g
		LEFT JOIN group_members m ON m.group_id = g.id LEFT JOIN users u ON u.id = m.user_id
		ORDER BY g.name COLLATE NOCASE, u.username COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var g, u string
		if err := rows.Scan(&g, &u); err != nil {
			return nil, err
		}
		if _, ok := out[g]; !ok {
			out[g] = []string{}
		}
		if u != "" {
			out[g] = append(out[g], u)
		}
	}
	return out, rows.Err()
}

func (d *DB) userGroups(uid int64) ([]string, error) {
	rows, err := d.Query(`SELECT g.name FROM groups g JOIN group_members m ON m.group_id = g.id
		WHERE m.user_id=? ORDER BY g.name COLLATE NOCASE`, uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// setUserGroups replaces the groups of a user; unknown group names are an error.
func (d *DB) setUserGroups(uid int64, names []string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM group_members WHERE user_id=?`, uid); err != nil {
		return err
	}
	for _, n := range names {
		res, err := tx.Exec(`INSERT OR IGNORE INTO group_members(group_id, user_id) SELECT id, ? FROM groups WHERE name=?`, uid, n)
		if err != nil {
			return err
		}
		if k, _ := res.RowsAffected(); k == 0 {
			var exists int
			_ = tx.QueryRow(`SELECT COUNT(*) FROM groups WHERE name=?`, n).Scan(&exists)
			if exists == 0 {
				return fmt.Errorf("groupe inconnu : %s", n)
			}
		}
	}
	return tx.Commit()
}

// ---------- acl ----------

type Rule struct {
	Path    string `json:"path,omitempty"`
	Subject string `json:"subject"`
	Level   Level  `json:"level"`
}

func (d *DB) rulesAt(path string) ([]Rule, error) {
	return collectRules(d.Query(`SELECT path, subject, level FROM acl WHERE path=? ORDER BY subject`, path))
}

func (d *DB) allRules() ([]Rule, error) {
	return collectRules(d.Query(`SELECT path, subject, level FROM acl ORDER BY path, subject`))
}

// rulesFor returns the rules that apply to a user: everyone, the user, the user's groups.
func (d *DB) rulesFor(u *User) ([]Rule, error) {
	return collectRules(d.Query(`SELECT path, subject, level FROM acl
		WHERE subject='*' OR subject=? OR subject IN
		(SELECT 'g:' || g.name FROM groups g JOIN group_members m ON m.group_id=g.id WHERE m.user_id=?)`,
		"u:"+u.Name, u.ID))
}

func collectRules(rows *sql.Rows, err error) ([]Rule, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Rule{}
	for rows.Next() {
		var r Rule
		if err := rows.Scan(&r.Path, &r.Subject, &r.Level); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func setRules(q querier, path string, rules []Rule) error {
	if _, err := q.Exec(`DELETE FROM acl WHERE path=?`, path); err != nil {
		return err
	}
	for _, r := range rules {
		if _, err := q.Exec(`INSERT OR REPLACE INTO acl(path, subject, level) VALUES(?,?,?)`, path, r.Subject, r.Level); err != nil {
			return err
		}
	}
	return nil
}

// deleteRulesTree drops the rules of p and of everything below it.
func deleteRulesTree(q querier, p string) error {
	prefix := p + "/"
	_, err := q.Exec(`DELETE FROM acl WHERE path=? OR substr(path,1,?)=?`, p, utf8.RuneCountInString(prefix), prefix)
	return err
}

// rulesTree returns the rules of p and of everything below it.
func rulesTree(q querier, p string) ([]Rule, error) {
	prefix := p + "/"
	return collectRules(q.Query(`SELECT path, subject, level FROM acl WHERE path=? OR substr(path,1,?)=?`,
		p, utf8.RuneCountInString(prefix), prefix))
}

// moveRulesTree re-anchors the rules of from (and below) to to.
func moveRulesTree(q querier, from, to string) (bool, error) {
	rules, err := rulesTree(q, from)
	if err != nil || len(rules) == 0 {
		return false, err
	}
	if err := deleteRulesTree(q, from); err != nil {
		return false, err
	}
	for _, r := range rules {
		np := to + r.Path[len(from):]
		if _, err := q.Exec(`INSERT OR REPLACE INTO acl(path, subject, level) VALUES(?,?,?)`, np, r.Subject, r.Level); err != nil {
			return false, err
		}
	}
	return true, nil
}

// ---------- tokens ----------

func (d *DB) createToken(userID int64, device string) (string, error) {
	tok := randomToken(32)
	now := nowMs()
	_, err := d.Exec(`INSERT INTO tokens(hash, user_id, device, created_at, last_used) VALUES(?,?,?,?,?)`,
		sha256hex(tok), userID, device, now, now)
	return tok, err
}

func (d *DB) userByToken(tok string) (*User, error) {
	if tok == "" {
		return nil, nil
	}
	h := sha256hex(tok)
	u := &User{}
	var lastUsed int64
	err := d.QueryRow(`SELECT u.id, u.username, u.is_admin, t.last_used FROM tokens t JOIN users u ON u.id=t.user_id WHERE t.hash=?`, h).
		Scan(&u.ID, &u.Name, &u.Admin, &lastUsed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if now := nowMs(); now-lastUsed > 3600_000 {
		_, _ = d.Exec(`UPDATE tokens SET last_used=? WHERE hash=?`, now, h)
	}
	return u, nil
}

func (d *DB) deleteToken(tok string) error {
	_, err := d.Exec(`DELETE FROM tokens WHERE hash=?`, sha256hex(tok))
	return err
}

// ---------- files ----------

const entryCols = `path, is_dir, size, mtime, hash, deleted, seq`

type scanner interface{ Scan(dest ...any) error }

func scanEntry(s scanner) (*Entry, error) {
	e := &Entry{}
	if err := s.Scan(&e.Path, &e.Dir, &e.Size, &e.Mtime, &e.Hash, &e.Deleted, &e.Seq); err != nil {
		return nil, err
	}
	return e, nil
}

func getEntry(q querier, path string) (*Entry, error) {
	e, err := scanEntry(q.QueryRow(`SELECT `+entryCols+` FROM files WHERE path=?`, path))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return e, err
}

func putEntry(q querier, e *Entry) error {
	_, err := q.Exec(`INSERT INTO files(`+entryCols+`) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(path) DO UPDATE SET is_dir=excluded.is_dir, size=excluded.size, mtime=excluded.mtime,
		hash=excluded.hash, deleted=excluded.deleted, seq=excluded.seq`,
		e.Path, e.Dir, e.Size, e.Mtime, e.Hash, e.Deleted, e.Seq)
	return err
}

func collectEntries(rows *sql.Rows, err error) ([]Entry, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Entry{}
	for rows.Next() {
		e, err := scanEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *e)
	}
	return out, rows.Err()
}

// changes returns entries modified after `since`, oldest first.
// On a full sync (since == 0) tombstones are skipped.
func (d *DB) changes(since int64, limit int) ([]Entry, error) {
	q := `SELECT ` + entryCols + ` FROM files WHERE seq>?`
	if since == 0 {
		q += ` AND deleted=0`
	}
	q += ` ORDER BY seq LIMIT ?`
	return collectEntries(d.Query(q, since, limit))
}

// snapshot returns every live entry (parents first), then the tombstones
// newer than since (children first).
func (d *DB) snapshot(since int64) ([]Entry, error) {
	live, err := collectEntries(d.Query(`SELECT ` + entryCols + ` FROM files WHERE deleted=0 ORDER BY path`))
	if err != nil {
		return nil, err
	}
	dead, err := collectEntries(d.Query(`SELECT `+entryCols+` FROM files WHERE deleted=1 AND seq>? ORDER BY path DESC`, since))
	if err != nil {
		return nil, err
	}
	return append(live, dead...), nil
}

// children lists the live direct children of dir ("" = root).
func (d *DB) children(dir string) ([]Entry, error) {
	prefix := ""
	if dir != "" {
		prefix = dir + "/"
	}
	n := utf8.RuneCountInString(prefix)
	return collectEntries(d.Query(`SELECT `+entryCols+` FROM files
		WHERE deleted=0 AND substr(path,1,?)=? AND instr(substr(path,?),'/')=0
		ORDER BY is_dir DESC, path COLLATE NOCASE`, n, prefix, n+1))
}

// descendants lists every live entry below dir, deepest last.
func descendants(q querier, dir string) ([]Entry, error) {
	prefix := dir + "/"
	return collectEntries(q.Query(`SELECT `+entryCols+` FROM files
		WHERE deleted=0 AND substr(path,1,?)=? ORDER BY path`,
		utf8.RuneCountInString(prefix), prefix))
}

// usage counts the live files below dir ("" = everything).
func (d *DB) usage(dir string) (files int64, bytes int64, err error) {
	prefix := ""
	if dir != "" {
		prefix = dir + "/"
	}
	err = d.QueryRow(`SELECT COUNT(*), COALESCE(SUM(size),0) FROM files WHERE deleted=0 AND is_dir=0 AND substr(path,1,?)=?`,
		utf8.RuneCountInString(prefix), prefix).Scan(&files, &bytes)
	return
}

// ---------- shares ----------

func (d *DB) createShare(uid int64, path string, expires int64) (*Share, error) {
	s := &Share{Token: randomToken(18), Path: path, CreatedAt: nowMs(), ExpiresAt: expires}
	_, err := d.Exec(`INSERT INTO shares(token, user_id, path, created_at, expires_at) VALUES(?,?,?,?,?)`,
		s.Token, uid, s.Path, s.CreatedAt, s.ExpiresAt)
	return s, err
}

func (d *DB) listShares(uid int64) ([]Share, error) {
	rows, err := d.Query(`SELECT token, path, created_at, expires_at FROM shares WHERE user_id=? ORDER BY created_at DESC`, uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Share{}
	for rows.Next() {
		var s Share
		if err := rows.Scan(&s.Token, &s.Path, &s.CreatedAt, &s.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (d *DB) deleteShare(uid int64, token string) error {
	_, err := d.Exec(`DELETE FROM shares WHERE user_id=? AND token=?`, uid, token)
	return err
}

// shareByToken returns the user who created the link and the shared path.
func (d *DB) shareByToken(token string) (*User, *Share, error) {
	u := &User{}
	s := &Share{}
	err := d.QueryRow(`SELECT u.id, u.username, u.is_admin, s.token, s.path, s.created_at, s.expires_at
		FROM shares s JOIN users u ON u.id=s.user_id WHERE s.token=?`, token).
		Scan(&u.ID, &u.Name, &u.Admin, &s.Token, &s.Path, &s.CreatedAt, &s.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if s.ExpiresAt > 0 && s.ExpiresAt < nowMs() {
		return nil, nil, nil
	}
	return u, s, nil
}
