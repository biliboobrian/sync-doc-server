package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"image"
	"image/color"
	"image/jpeg"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

type client struct {
	t     *testing.T
	base  string
	token string
}

func (c *client) do(method, path string, body io.Reader, out any) int {
	c.t.Helper()
	req, _ := http.NewRequest(method, c.base+path, body)
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if out != nil {
		if s, ok := out.(*string); ok {
			*s = string(b)
		} else {
			_ = json.Unmarshal(b, out)
		}
	}
	return resp.StatusCode
}

// must fails the test unless the request answers with the wanted status.
func (c *client) must(want int, method, path string, body any, out any) {
	c.t.Helper()
	var r io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		r = strings.NewReader(b)
	default:
		r = jsonBody(b)
	}
	var raw string
	code := c.do(method, path, r, &raw)
	if code != want {
		c.t.Fatalf("%s %s: want %d, got %d (%s)", method, path, want, code, raw)
	}
	switch o := out.(type) {
	case nil:
	case *string:
		*o = raw
	case *changesResp:
		*o = changesResp{} // no stale fields from a previous answer
		_ = json.Unmarshal([]byte(raw), o)
	default:
		_ = json.Unmarshal([]byte(raw), out)
	}
}

func jsonBody(v any) io.Reader { b, _ := json.Marshal(v); return bytes.NewReader(b) }

type changesResp struct {
	Cursor  int64   `json:"cursor"`
	Reset   bool    `json:"reset"`
	Restore bool    `json:"restore"`
	More    bool    `json:"more"`
	Changes []Entry `json:"changes"`
	Perms   []Rule  `json:"perms"`
}

func (r changesResp) paths() string {
	var out []string
	for _, x := range r.Changes {
		s := x.Path
		if x.Deleted {
			s = "-" + s
		}
		out = append(out, s)
	}
	return strings.Join(out, ",")
}

func newTestServer(t *testing.T, dataDir string) (*Server, string) {
	cfg := Config{DataDir: dataDir, TrashDays: 30, AdminUser: "alice", AdminPassword: "password123"}
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s)
	t.Cleanup(func() { ts.Close(); s.db.Close() })
	return s, ts.URL
}

func login(t *testing.T, base, user, password string) *client {
	c := &client{t: t, base: base}
	var lr struct{ Token string }
	c.must(200, "POST", "/api/login", map[string]string{"username": user, "password": password}, &lr)
	c.token = lr.Token
	return c
}

func setup(t *testing.T) *client {
	_, base := newTestServer(t, t.TempDir())
	return login(t, base, "alice", "password123")
}

func TestAuth(t *testing.T) {
	c := setup(t)
	bad := &client{t: t, base: c.base}
	if code := bad.do("GET", "/api/me", nil, nil); code != 401 {
		t.Fatalf("want 401, got %d", code)
	}
	if code := bad.do("POST", "/api/login", jsonBody(map[string]string{"username": "alice", "password": "nope"}), nil); code != 401 {
		t.Fatalf("want 401, got %d", code)
	}
}

func TestSyncFlow(t *testing.T) {
	c := setup(t) // alice is admin: she can write anywhere

	var e Entry
	if code := c.do("PUT", "/api/files/Docs/a%20b.txt?mtime=1700000000000&base=", strings.NewReader("hello"), &e); code != 201 {
		t.Fatalf("put: %d", code)
	}
	if e.Hash != "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" || e.Size != 5 {
		t.Fatalf("bad entry %+v", e)
	}
	var body string
	c.do("GET", "/api/files/Docs/a%20b.txt", nil, &body)
	if body != "hello" {
		t.Fatalf("got %q", body)
	}

	// full listing: the home folder, the implicit folder and the file
	var ch changesResp
	c.do("GET", "/api/changes?since=0", nil, &ch)
	if ch.paths() != "alice,Docs,Docs/a b.txt" {
		t.Fatalf("changes: %s", ch.paths())
	}

	// stale base => conflict
	if code := c.do("PUT", "/api/files/Docs/a%20b.txt?base=deadbeef", strings.NewReader("x"), nil); code != 409 {
		t.Fatalf("want 409, got %d", code)
	}
	// "must not exist" base on an existing file => conflict
	if code := c.do("PUT", "/api/files/Docs/a%20b.txt?base=", strings.NewReader("x"), nil); code != 409 {
		t.Fatalf("want 409, got %d", code)
	}
	// good base => update
	if code := c.do("PUT", "/api/files/Docs/a%20b.txt?base="+e.Hash, strings.NewReader("hello2"), &e); code != 200 {
		t.Fatalf("update: %d", code)
	}

	// long-poll wakes up on change
	cursor := ch.Cursor + 1 // after the update above
	done := make(chan changesResp)
	go func() {
		var r changesResp
		c.do("GET", "/api/changes?wait=10&since="+itoa(cursor), nil, &r)
		done <- r
	}()
	time.Sleep(200 * time.Millisecond)
	c.do("POST", "/api/mkdir", jsonBody(map[string]string{"path": "Docs/Sub"}), nil)
	select {
	case r := <-done:
		if r.paths() != "Docs/Sub" {
			t.Fatalf("long poll: %+v", r)
		}
		cursor = r.Cursor
	case <-time.After(5 * time.Second):
		t.Fatal("long poll did not wake up")
	}

	// move a folder: creations then deletions
	if code := c.do("POST", "/api/move", jsonBody(map[string]string{"from": "Docs", "to": "Archive/Docs"}), nil); code != 200 {
		t.Fatalf("move: %d", code)
	}
	c.do("GET", "/api/changes?since="+itoa(cursor), nil, &ch)
	want := "Archive,Archive/Docs,Archive/Docs/Sub,Archive/Docs/a b.txt,-Docs/a b.txt,-Docs/Sub,-Docs"
	if ch.paths() != want {
		t.Fatalf("move changes:\n got %s\nwant %s", ch.paths(), want)
	}
	c.do("GET", "/api/files/Archive/Docs/a%20b.txt", nil, &body)
	if body != "hello2" {
		t.Fatalf("after move got %q", body)
	}

	// listing
	var ls struct{ Entries []listEntry }
	c.do("GET", "/api/list?path=Archive/Docs", nil, &ls)
	if len(ls.Entries) != 2 || !ls.Entries[0].Dir || ls.Entries[1].Access != Write {
		t.Fatalf("list: %+v", ls)
	}

	// share link works without auth
	var sh Share
	if code := c.do("POST", "/api/shares", jsonBody(map[string]string{"path": "Archive/Docs/a b.txt"}), &sh); code != 201 {
		t.Fatalf("share: %d", code)
	}
	anon := &client{t: t, base: c.base}
	anon.do("GET", "/s/"+sh.Token, nil, &body)
	if body != "hello2" {
		t.Fatalf("share got %q", body)
	}

	// recursive delete
	if code := c.do("DELETE", "/api/files/Archive", nil, nil); code != 200 {
		t.Fatalf("delete: %d", code)
	}
	if code := c.do("GET", "/api/files/Archive/Docs/a%20b.txt", nil, nil); code != 404 {
		t.Fatalf("want 404 after delete, got %d", code)
	}

	// path traversal is rejected
	if code := c.do("PUT", "/api/files/..%2F..%2Fetc%2Fpasswd", strings.NewReader("x"), nil); code != 400 {
		t.Fatalf("traversal: want 400, got %d", code)
	}
}

func names(entries []listEntry) string {
	var out []string
	for _, e := range entries {
		out = append(out, e.Path)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func TestPermissions(t *testing.T) {
	alice := setup(t)
	alice.must(201, "POST", "/api/admin/groups", map[string]string{"name": "famille"}, nil)
	alice.must(201, "POST", "/api/admin/users", map[string]any{"name": "bob", "password": "password-bob", "groups": []string{"famille"}}, nil)
	alice.must(201, "POST", "/api/admin/users", map[string]any{"name": "carol", "password": "password-carol"}, nil)
	alice.must(400, "POST", "/api/admin/users", map[string]any{"name": "bob", "password": "password-bob"}, nil)

	alice.must(201, "PUT", "/api/files/Famille/a.txt", "family", nil)
	alice.must(201, "POST", "/api/mkdir", map[string]string{"path": "Famille/Photos"}, nil)
	alice.must(201, "PUT", "/api/files/Prive/s.txt", "secret", nil)
	alice.must(201, "PUT", "/api/files/alice/mine.txt", "mine", nil)
	alice.must(200, "PUT", "/api/acl", map[string]any{"path": "Famille", "rules": []map[string]string{{"subject": "g:famille", "level": "read"}}}, nil)
	alice.must(200, "PUT", "/api/acl", map[string]any{"path": "Famille/Photos", "rules": []map[string]string{{"subject": "g:famille", "level": "write"}}}, nil)
	alice.must(400, "PUT", "/api/acl", map[string]any{"path": "Famille", "rules": []map[string]string{{"subject": "u:nobody", "level": "read"}}}, nil)

	bob := login(t, alice.base, "bob", "password-bob")
	carol := login(t, alice.base, "carol", "password-carol")

	// what bob sees
	var ls struct {
		Entries []listEntry
		Access  Level
	}
	bob.must(200, "GET", "/api/list?path=", nil, &ls)
	if names(ls.Entries) != "Famille,bob" || ls.Access != None {
		t.Fatalf("bob root: %s (access %v)", names(ls.Entries), ls.Access)
	}
	bob.must(200, "GET", "/api/files/Famille/a.txt", nil, nil)
	bob.must(404, "GET", "/api/files/Prive/s.txt", nil, nil)
	bob.must(404, "GET", "/api/files/alice/mine.txt", nil, nil)
	bob.must(404, "GET", "/api/list?path=Prive", nil, nil)

	// what bob can write
	bob.must(403, "PUT", "/api/files/Famille/b.txt", "x", nil)
	bob.must(403, "PUT", "/api/files/root.txt", "x", nil)
	bob.must(403, "POST", "/api/mkdir", map[string]string{"path": "Nouveau"}, nil)
	bob.must(201, "PUT", "/api/files/Famille/Photos/p.jpg", "jpeg", nil)
	bob.must(201, "PUT", "/api/files/bob/x.txt", "bob's", nil)
	bob.must(201, "POST", "/api/mkdir", map[string]string{"path": "bob/Sub/Deep"}, nil)
	bob.must(403, "DELETE", "/api/files/Famille/a.txt", nil, nil)
	bob.must(403, "DELETE", "/api/files/Famille/Photos", nil, nil) // its parent is read-only
	bob.must(403, "DELETE", "/api/files/bob", nil, nil)            // own home folder
	bob.must(403, "POST", "/api/move", map[string]string{"from": "Famille/a.txt", "to": "bob/a.txt"}, nil)
	bob.must(403, "POST", "/api/move", map[string]string{"from": "bob/x.txt", "to": "Famille/x.txt"}, nil)
	bob.must(200, "POST", "/api/move", map[string]string{"from": "bob/x.txt", "to": "Famille/Photos/x.txt"}, nil)
	bob.must(200, "DELETE", "/api/files/Famille/Photos/x.txt", nil, nil)

	// bob's change feed only contains what he may see
	var ch changesResp
	bob.must(200, "GET", "/api/changes?since=0", nil, &ch)
	if p := ch.paths(); strings.Contains(p, "Prive") || strings.Contains(p, "alice") || !strings.Contains(p, "Famille/a.txt") {
		t.Fatalf("bob changes: %s", p)
	}
	levels := map[string]Level{}
	for _, r := range ch.Perms {
		levels[r.Path] = r.Level
	}
	if levels["bob"] != Write || levels["Famille"] != Read || levels["Famille/Photos"] != Write {
		t.Fatalf("bob perms: %+v", ch.Perms)
	}
	cursor := ch.Cursor

	// carol sees only her home folder
	carol.must(200, "GET", "/api/list?path=", nil, &ls)
	if names(ls.Entries) != "carol" {
		t.Fatalf("carol root: %s", names(ls.Entries))
	}
	carol.must(404, "GET", "/api/files/Famille/a.txt", nil, nil)

	// sharing from a home folder: bob may manage his own folders only
	bob.must(201, "PUT", "/api/files/bob/hidden.txt", "not shared", nil)
	bob.must(200, "PUT", "/api/acl", map[string]any{"path": "bob/Sub", "rules": []map[string]string{{"subject": "u:carol", "level": "read"}}}, nil)
	bob.must(403, "PUT", "/api/acl", map[string]any{"path": "Famille", "rules": []map[string]string{}}, nil)
	carol.must(200, "GET", "/api/list?path=", nil, &ls)
	if names(ls.Entries) != "bob,carol" {
		t.Fatalf("carol root after share: %s", names(ls.Entries))
	}
	carol.must(200, "GET", "/api/list?path=bob", nil, &ls)
	if names(ls.Entries) != "bob/Sub" { // bob/x.txt stays hidden
		t.Fatalf("carol in bob: %s", names(ls.Entries))
	}

	// a change of rights makes the next change request a full snapshot
	alice.must(200, "PUT", "/api/acl", map[string]any{"path": "Prive", "rules": []map[string]string{{"subject": "u:bob", "level": "read"}}}, nil)
	bob.must(200, "GET", "/api/changes?since="+itoa(cursor), nil, &ch)
	if !ch.Reset || ch.Restore || !strings.Contains(ch.paths(), "Prive/s.txt") || strings.Contains(ch.paths(), "alice") {
		t.Fatalf("snapshot after acl change: reset=%v %s", ch.Reset, ch.paths())
	}
	bob.must(200, "GET", "/api/changes?since="+itoa(ch.Cursor), nil, &ch)
	if ch.Reset || len(ch.Changes) != 0 {
		t.Fatalf("after snapshot: %+v", ch)
	}

	// an explicit user rule beats the group rule
	alice.must(200, "PUT", "/api/acl", map[string]any{"path": "Famille", "rules": []map[string]string{
		{"subject": "g:famille", "level": "read"}, {"subject": "u:bob", "level": "none"}}}, nil)
	bob.must(404, "GET", "/api/files/Famille/a.txt", nil, nil)
	bob.must(201, "PUT", "/api/files/Famille/Photos/q.jpg", "still writable below", nil)

	// public links die with their creator's access
	var sh Share
	bob.must(201, "POST", "/api/shares", map[string]string{"path": "Prive/s.txt"}, &sh)
	anon := &client{t: t, base: alice.base}
	anon.must(200, "GET", "/s/"+sh.Token, nil, nil)
	alice.must(200, "PUT", "/api/acl", map[string]any{"path": "Prive", "rules": []map[string]string{}}, nil)
	anon.must(404, "GET", "/s/"+sh.Token, nil, nil)

	// a rule on the root does not reach home folders
	alice.must(200, "PUT", "/api/acl", map[string]any{"path": "", "rules": []map[string]string{{"subject": "*", "level": "write"}}}, nil)
	carol.must(201, "PUT", "/api/files/Commun.txt", "x", nil)
	carol.must(404, "GET", "/api/files/alice/mine.txt", nil, nil)
	carol.must(403, "PUT", "/api/files/alice/hack.txt", "x", nil)
	carol.must(403, "DELETE", "/api/files/bob", nil, nil)
	carol.must(200, "GET", "/api/files/Prive/s.txt", nil, nil) // not a home folder: the root rule applies

	// administration is for admins
	bob.must(403, "GET", "/api/admin/users", nil, nil)
	var users struct{ Users []adminUser }
	alice.must(200, "GET", "/api/admin/users", nil, &users)
	if len(users.Users) != 3 || users.Users[1].Name != "bob" || len(users.Users[1].Groups) != 1 {
		t.Fatalf("admin users: %+v", users)
	}
	alice.must(200, "PATCH", "/api/admin/users/bob", map[string]any{"groups": []string{}}, nil)
	alice.must(200, "PATCH", "/api/admin/users/bob", map[string]any{"password": "new-password"}, nil)
	bob.must(401, "GET", "/api/me", nil, nil) // the password change revoked his devices
	alice.must(400, "DELETE", "/api/admin/users/alice", nil, nil)
	alice.must(200, "DELETE", "/api/admin/users/carol", nil, nil)
	carol.must(401, "GET", "/api/me", nil, nil)
}

func TestThumbnail(t *testing.T) {
	c := setup(t)
	img := image.NewRGBA(image.Rect(0, 0, 900, 300))
	for x := 0; x < 900; x++ {
		for y := 0; y < 300; y++ {
			img.Set(x, y, color.RGBA{uint8(x), uint8(y), 100, 255})
		}
	}
	var buf bytes.Buffer
	_ = jpeg.Encode(&buf, img, nil)
	c.must(201, "PUT", "/api/files/alice/photo.jpg", buf.String(), nil)
	var out string
	c.must(200, "GET", "/api/thumb/alice/photo.jpg?s=300", nil, &out)
	cfg, err := jpeg.DecodeConfig(strings.NewReader(out))
	if err != nil || cfg.Width != 320 || cfg.Height != 106 {
		t.Fatalf("thumb: %v %+v", err, cfg)
	}
	c.must(201, "PUT", "/api/files/alice/doc.txt", "x", nil)
	c.must(415, "GET", "/api/thumb/alice/doc.txt", nil, nil)

	// EXIF orientation 6 (rotate 90° clockwise)
	exif := []byte{0xFF, 0xD8, 0xFF, 0xE1, 0, 32, 'E', 'x', 'i', 'f', 0, 0,
		'M', 'M', 0, 42, 0, 0, 0, 8, 0, 1, 0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, 6, 0, 0, 0, 0}
	if o, err := jpegOrientation(bytes.NewReader(exif)); err != nil || o != 6 {
		t.Fatalf("orientation: %v %v", o, err)
	}
	r := orient(image.NewRGBA(image.Rect(0, 0, 4, 2)), 6)
	if r.Bounds().Dx() != 2 || r.Bounds().Dy() != 4 {
		t.Fatalf("rotated: %v", r.Bounds())
	}
}

// TestMigration opens a v0.1 database (one tree per user) and checks that
// each user's files land in their home folder, and that clients resync.
func TestMigration(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(dir, "syncdoc.db")))
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, pass_hash TEXT NOT NULL, is_admin INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)`,
		`CREATE TABLE files (user_id INTEGER NOT NULL, path TEXT NOT NULL, is_dir INTEGER NOT NULL DEFAULT 0, size INTEGER NOT NULL DEFAULT 0, mtime INTEGER NOT NULL DEFAULT 0, hash TEXT NOT NULL DEFAULT '', deleted INTEGER NOT NULL DEFAULT 0, seq INTEGER NOT NULL, PRIMARY KEY (user_id, path))`,
		`CREATE INDEX files_seq ON files(user_id, seq)`,
		`CREATE TABLE shares (token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, path TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL DEFAULT 0)`,
		`INSERT INTO users VALUES (1, 'alice', '$2a$10$C6UzMDM.H6dfI/f/IKcEeO5Q7Z5/5ZpZp7EYz1YyJ1v0rN7Kq8bL2', 1, 0)`,
		`INSERT INTO files VALUES (1, 'Docs', 1, 0, 0, '', 0, 1)`,
		`INSERT INTO files VALUES (1, 'Docs/a.txt', 0, 5, 0, '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824', 0, 2)`,
		`INSERT INTO shares VALUES ('tok', 1, 'Docs/a.txt', 0, 0)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	db.Close()
	if err := os.MkdirAll(filepath.Join(dir, "files", "alice", "Docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "files", "alice", "Docs", "a.txt"), []byte("hello"), 0o644)

	s, base := newTestServer(t, dir)
	var hash string
	if err := s.db.QueryRow(`SELECT hash FROM files WHERE path='alice/Docs/a.txt'`).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	var sharePath string
	s.db.QueryRow(`SELECT path FROM shares WHERE token='tok'`).Scan(&sharePath)
	if sharePath != "alice/Docs/a.txt" {
		t.Fatalf("share path %q", sharePath)
	}
	if _, err := s.db.userByName("alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.db.setPassword("alice", "password123"); err != nil {
		t.Fatal(err)
	}
	c := login(t, base, "alice", "password123")
	var body string
	c.must(200, "GET", "/api/files/alice/Docs/a.txt", nil, &body)
	if body != "hello" {
		t.Fatalf("migrated file: %q", body)
	}
	// an old client cursor gets a snapshot with the new paths
	var ch changesResp
	c.must(200, "GET", "/api/changes?since=2", nil, &ch)
	if !ch.Reset || ch.paths() != "alice,alice/Docs,alice/Docs/a.txt" {
		t.Fatalf("after migration: reset=%v %s", ch.Reset, ch.paths())
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }
