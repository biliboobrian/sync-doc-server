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

const schema = `
CREATE TABLE IF NOT EXISTS users (
	id         INTEGER PRIMARY KEY,
	username   TEXT NOT NULL UNIQUE,
	pass_hash  TEXT NOT NULL,
	is_admin   INTEGER NOT NULL DEFAULT 0,
	root       TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens (
	hash       TEXT PRIMARY KEY,
	user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	device     TEXT NOT NULL DEFAULT '',
	root       TEXT NOT NULL DEFAULT '',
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
`

// The file index is keyed by root folder (a top-level folder of data/files),
// so that several users sharing a root see the same files.
const filesTable = `
CREATE TABLE IF NOT EXISTS files (
	root    TEXT NOT NULL,
	path    TEXT NOT NULL,
	is_dir  INTEGER NOT NULL DEFAULT 0,
	size    INTEGER NOT NULL DEFAULT 0,
	mtime   INTEGER NOT NULL DEFAULT 0,
	hash    TEXT NOT NULL DEFAULT '',
	deleted INTEGER NOT NULL DEFAULT 0,
	seq     INTEGER NOT NULL,
	PRIMARY KEY (root, path)
);
CREATE INDEX IF NOT EXISTS files_seq ON files(root, seq);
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
	Root     string // top-level folder of data/files holding the user's files
	Created  int64

	tokenHash string // set by userByToken
	tokenRoot string // root the token's sync cursor belongs to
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

type DB struct{ *sql.DB }

func openDB(dataDir string) (*DB, error) {
	dsn := "file:" + filepath.ToSlash(filepath.Join(dataDir, "syncdoc.db")) +
		"?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	return &DB{db}, nil
}

func hasColumn(db *sql.DB, table, col string) (bool, error) {
	var n int
	err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?`, table, col).Scan(&n)
	return n > 0, err
}

// migrate upgrades databases created before root folders existed: each user
// gets its own name as root, and the file index moves from user_id to root.
func migrate(db *sql.DB) error {
	if ok, err := hasColumn(db, "users", "root"); err != nil {
		return err
	} else if !ok {
		if _, err := db.Exec(`ALTER TABLE users ADD COLUMN root TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	if _, err := db.Exec(`UPDATE users SET root=username WHERE root=''`); err != nil {
		return err
	}
	if ok, err := hasColumn(db, "tokens", "root"); err != nil {
		return err
	} else if !ok {
		if _, err := db.Exec(`ALTER TABLE tokens ADD COLUMN root TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
		if _, err := db.Exec(`UPDATE tokens SET root=(SELECT root FROM users WHERE users.id=tokens.user_id)`); err != nil {
			return err
		}
	}
	if old, err := hasColumn(db, "files", "user_id"); err != nil {
		return err
	} else if old {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		stmts := []string{
			`ALTER TABLE files RENAME TO files_v1`,
			`DROP INDEX IF EXISTS files_seq`,
			filesTable,
			`INSERT OR IGNORE INTO files(root, path, is_dir, size, mtime, hash, deleted, seq)
				SELECT u.root, f.path, f.is_dir, f.size, f.mtime, f.hash, f.deleted, f.seq
				FROM files_v1 f JOIN users u ON u.id=f.user_id`,
			`DROP TABLE files_v1`,
		}
		for _, q := range stmts {
			if _, err := tx.Exec(q); err != nil {
				return err
			}
		}
		return tx.Commit()
	}
	_, err := db.Exec(filesTable)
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
		return errors.New("invalid user name (letters, digits, . _ -; max 64)")
	}
	return nil
}

// validRoot checks a root folder name: one path segment, not hidden.
// It returns the name in canonical (NFC) form.
func validRoot(r string) (string, error) {
	c, err := cleanPath(r)
	if err != nil || c == "" || strings.Contains(c, "/") || strings.HasPrefix(c, ".") ||
		strings.ContainsAny(c, `<>:"|?*`) || utf8.RuneCountInString(c) > 100 {
		return "", errors.New("invalid folder name (a single folder name, not starting with a dot)")
	}
	return c, nil
}

var errUserExists = errors.New("user already exists")

func (d *DB) createUser(name, password string, admin bool, root string) error {
	if len(password) < 8 {
		return errors.New("password must be at least 8 characters")
	}
	if root == "" {
		root = name
	}
	root, err := validRoot(root)
	if err != nil {
		return err
	}
	if u, err := d.userByName(name); err != nil {
		return err
	} else if u != nil {
		return errUserExists
	}
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	_, err = d.Exec(`INSERT INTO users(username, pass_hash, is_admin, root, created_at) VALUES(?,?,?,?,?)`,
		name, string(h), admin, root, nowMs())
	return err
}

func (d *DB) setAdmin(name string, admin bool) error {
	_, err := d.Exec(`UPDATE users SET is_admin=? WHERE username=?`, admin, name)
	return err
}

// setRoot moves a user to another root folder. Its devices notice on their
// next /api/changes call (token root != user root) and resynchronise.
func (d *DB) setRoot(name, root string) error {
	_, err := d.Exec(`UPDATE users SET root=? WHERE username=?`, root, name)
	return err
}

func (d *DB) countAdmins() (n int, err error) {
	err = d.QueryRow(`SELECT COUNT(*) FROM users WHERE is_admin=1`).Scan(&n)
	return
}

// UserInfo is a user as shown in the admin page.
type UserInfo struct {
	Name     string `json:"username"`
	Admin    bool   `json:"admin"`
	Root     string `json:"root"`
	Created  int64  `json:"createdAt"`
	Devices  int    `json:"devices"`
	LastSeen int64  `json:"lastSeen"`
}

func (d *DB) userInfos() ([]UserInfo, error) {
	rows, err := d.Query(`SELECT u.username, u.is_admin, u.root, u.created_at,
		COUNT(t.hash), COALESCE(MAX(t.last_used),0)
		FROM users u LEFT JOIN tokens t ON t.user_id=u.id GROUP BY u.id ORDER BY u.username COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UserInfo{}
	for rows.Next() {
		var i UserInfo
		if err := rows.Scan(&i.Name, &i.Admin, &i.Root, &i.Created, &i.Devices, &i.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// rootUsage returns, for every root present in the index, its live file count and size.
func (d *DB) rootUsage() (map[string][2]int64, error) {
	rows, err := d.Query(`SELECT root, COUNT(*), COALESCE(SUM(size),0) FROM files WHERE deleted=0 AND is_dir=0 GROUP BY root`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][2]int64{}
	for rows.Next() {
		var r string
		var n, b int64
		if err := rows.Scan(&r, &n, &b); err != nil {
			return nil, err
		}
		out[r] = [2]int64{n, b}
	}
	return out, rows.Err()
}

func (d *DB) setPassword(name, password string) error {
	if len(password) < 8 {
		return errors.New("password must be at least 8 characters")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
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
	if _, err := d.Exec(`UPDATE users SET pass_hash=? WHERE id=?`, string(h), u.ID); err != nil {
		return err
	}
	_, err = d.Exec(`DELETE FROM tokens WHERE user_id=?`, u.ID)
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
	return nil
}

func (d *DB) countUsers() (n int, err error) {
	err = d.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	return
}

func (d *DB) listUsers() ([]User, error) {
	rows, err := d.Query(`SELECT id, username, is_admin, root FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Name, &u.Admin, &u.Root); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (d *DB) userByName(name string) (*User, error) {
	u := &User{}
	err := d.QueryRow(`SELECT id, username, pass_hash, is_admin, root, created_at FROM users WHERE username=?`, name).
		Scan(&u.ID, &u.Name, &u.PassHash, &u.Admin, &u.Root, &u.Created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return u, err
}

// ---------- tokens ----------

func (d *DB) createToken(u *User, device string) (string, error) {
	tok := randomToken(32)
	now := nowMs()
	_, err := d.Exec(`INSERT INTO tokens(hash, user_id, device, root, created_at, last_used) VALUES(?,?,?,?,?,?)`,
		sha256hex(tok), u.ID, device, u.Root, now, now)
	return tok, err
}

// setTokenRoot records that the token's device now syncs the given root.
func (d *DB) setTokenRoot(hash, root string) error {
	_, err := d.Exec(`UPDATE tokens SET root=? WHERE hash=?`, root, hash)
	return err
}

func (d *DB) userByToken(tok string) (*User, error) {
	if tok == "" {
		return nil, nil
	}
	h := sha256hex(tok)
	u := &User{}
	var lastUsed int64
	err := d.QueryRow(`SELECT u.id, u.username, u.is_admin, u.root, t.root, t.last_used FROM tokens t JOIN users u ON u.id=t.user_id WHERE t.hash=?`, h).
		Scan(&u.ID, &u.Name, &u.Admin, &u.Root, &u.tokenRoot, &lastUsed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	u.tokenHash = h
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

func getEntry(q querier, root string, path string) (*Entry, error) {
	e, err := scanEntry(q.QueryRow(`SELECT `+entryCols+` FROM files WHERE root=? AND path=?`, root, path))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return e, err
}

func putEntry(q querier, root string, e *Entry) error {
	_, err := q.Exec(`INSERT INTO files(root, `+entryCols+`) VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(root, path) DO UPDATE SET is_dir=excluded.is_dir, size=excluded.size, mtime=excluded.mtime,
		hash=excluded.hash, deleted=excluded.deleted, seq=excluded.seq`,
		root, e.Path, e.Dir, e.Size, e.Mtime, e.Hash, e.Deleted, e.Seq)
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
func (d *DB) changes(root string, since int64, limit int) ([]Entry, error) {
	q := `SELECT ` + entryCols + ` FROM files WHERE root=? AND seq>?`
	if since == 0 {
		q += ` AND deleted=0`
	}
	q += ` ORDER BY seq LIMIT ?`
	return collectEntries(d.Query(q, root, since, limit))
}

// children lists the live direct children of dir ("" = root).
func (d *DB) children(root string, dir string) ([]Entry, error) {
	prefix := ""
	if dir != "" {
		prefix = dir + "/"
	}
	n := utf8.RuneCountInString(prefix)
	return collectEntries(d.Query(`SELECT `+entryCols+` FROM files
		WHERE root=? AND deleted=0 AND substr(path,1,?)=? AND instr(substr(path,?),'/')=0
		ORDER BY is_dir DESC, path COLLATE NOCASE`, root, n, prefix, n+1))
}

// descendants lists every live entry below dir, deepest last.
func descendants(q querier, root string, dir string) ([]Entry, error) {
	prefix := dir + "/"
	return collectEntries(q.Query(`SELECT `+entryCols+` FROM files
		WHERE root=? AND deleted=0 AND substr(path,1,?)=? ORDER BY path`,
		root, utf8.RuneCountInString(prefix), prefix))
}

func (d *DB) usage(root string) (files int64, bytes int64, err error) {
	err = d.QueryRow(`SELECT COUNT(*), COALESCE(SUM(size),0) FROM files WHERE root=? AND deleted=0 AND is_dir=0`, root).
		Scan(&files, &bytes)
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

// shareByToken returns the owner's user and the shared path.
func (d *DB) shareByToken(token string) (*User, *Share, error) {
	u := &User{}
	s := &Share{}
	err := d.QueryRow(`SELECT u.id, u.username, u.root, s.token, s.path, s.created_at, s.expires_at
		FROM shares s JOIN users u ON u.id=s.user_id WHERE s.token=?`, token).
		Scan(&u.ID, &u.Name, &u.Root, &s.Token, &s.Path, &s.CreatedAt, &s.ExpiresAt)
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
