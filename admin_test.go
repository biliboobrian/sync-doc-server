package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type changesFull struct {
	Cursor      int64   `json:"cursor"`
	Reset       bool    `json:"reset"`
	RootChanged bool    `json:"rootChanged"`
	Root        string  `json:"root"`
	Changes     []Entry `json:"changes"`
}

func login(t *testing.T, base, user, pw string) *client {
	t.Helper()
	c := &client{t: t, base: base}
	var lr struct{ Token string }
	if code := c.do("POST", "/api/login", jsonBody(map[string]string{"username": user, "password": pw}), &lr); code != 200 {
		t.Fatalf("login %s: %d", user, code)
	}
	c.token = lr.Token
	return c
}

func paths(list []Entry) string {
	var p []string
	for _, e := range list {
		if !e.Deleted {
			p = append(p, e.Path)
		}
	}
	return strings.Join(p, ",")
}

func TestAdminUsers(t *testing.T) {
	admin := setup(t)

	// non-admins are refused
	if code := admin.do("POST", "/api/admin/users", jsonBody(map[string]any{"username": "bob", "password": "password123"}), nil); code != 201 {
		t.Fatalf("create bob: %d", code)
	}
	bob := login(t, admin.base, "bob", "password123")
	if code := bob.do("GET", "/api/admin/users", nil, nil); code != 403 {
		t.Fatalf("bob listing users: want 403, got %d", code)
	}

	// validation
	for _, req := range []map[string]any{
		{"username": "bob", "password": "password123"},                     // exists
		{"username": "bad name", "password": "password123"},                // name
		{"username": "carol", "password": "short"},                         // password
		{"username": "carol", "password": "password123", "root": "../etc"}, // root
		{"username": "carol", "password": "password123", "root": "a/b"},
		{"username": "carol", "password": "password123", "root": ".hidden"},
	} {
		if code := admin.do("POST", "/api/admin/users", jsonBody(req), nil); code < 400 {
			t.Fatalf("%v accepted (%d)", req, code)
		}
	}

	// carol shares a "famille" folder with dave
	for _, n := range []string{"carol", "dave"} {
		if code := admin.do("POST", "/api/admin/users", jsonBody(map[string]any{"username": n, "password": "password123", "root": "famille"}), nil); code != 201 {
			t.Fatalf("create %s: %d", n, code)
		}
	}
	var users []UserInfo
	admin.do("GET", "/api/admin/users", nil, &users)
	got := map[string]string{}
	for _, u := range users {
		got[u.Name] = u.Root
	}
	if got["alice"] != "alice" || got["bob"] != "bob" || got["carol"] != "famille" || got["dave"] != "famille" {
		t.Fatalf("roots: %v", got)
	}

	carol := login(t, admin.base, "carol", "password123")
	dave := login(t, admin.base, "dave", "password123")
	if code := carol.do("PUT", "/api/files/menu.txt?base=", strings.NewReader("soupe"), nil); code != 201 && code != 200 {
		t.Fatalf("carol put: %d", code)
	}
	var ch changesFull
	dave.do("GET", "/api/changes?since=0", nil, &ch)
	if paths(ch.Changes) != "menu.txt" {
		t.Fatalf("dave should see carol's file, got %q", paths(ch.Changes))
	}
	bob.do("GET", "/api/changes?since=0", nil, &ch)
	if paths(ch.Changes) != "" {
		t.Fatalf("bob must not see famille, got %q", paths(ch.Changes))
	}

	// dave's long-poll is woken by carol's upload
	var dc changesFull
	dave.do("GET", "/api/changes?since=0", nil, &dc)
	done := make(chan changesFull, 1)
	go func() {
		var r changesFull
		dave.do("GET", "/api/changes?since="+itoa(dc.Cursor)+"&wait=10", nil, &r)
		done <- r
	}()
	time.Sleep(200 * time.Millisecond)
	carol.do("PUT", "/api/files/liste.txt", strings.NewReader("pain"), nil)
	select {
	case r := <-done:
		if paths(r.Changes) != "liste.txt" {
			t.Fatalf("long-poll got %q", paths(r.Changes))
		}
	case <-time.After(8 * time.Second):
		t.Fatal("long-poll not woken")
	}

	// folder picker
	var folders []FolderInfo
	admin.do("GET", "/api/admin/folders", nil, &folders)
	fm := map[string]FolderInfo{}
	for _, f := range folders {
		fm[f.Name] = f
	}
	if f := fm["famille"]; strings.Join(f.Users, ",") != "carol,dave" || f.Files != 2 {
		t.Fatalf("famille folder: %+v", f)
	}

	// self-protection
	if code := admin.do("PATCH", "/api/admin/users/alice", jsonBody(map[string]any{"admin": false}), nil); code != 400 {
		t.Fatalf("self demote: %d", code)
	}
	if code := admin.do("DELETE", "/api/admin/users/alice", nil, nil); code != 400 {
		t.Fatalf("self delete: %d", code)
	}

	// password change revokes devices; admin flag
	if code := admin.do("PATCH", "/api/admin/users/bob", jsonBody(map[string]any{"password": "newpassword1", "admin": true}), nil); code != 200 {
		t.Fatalf("patch bob: %d", code)
	}
	if code := bob.do("GET", "/api/me", nil, nil); code != 401 {
		t.Fatalf("bob's old token should be revoked, got %d", code)
	}
	bob = login(t, admin.base, "bob", "newpassword1")
	if code := bob.do("GET", "/api/admin/users", nil, nil); code != 200 {
		t.Fatalf("bob is admin now: %d", code)
	}
	if code := admin.do("DELETE", "/api/admin/users/dave", nil, nil); code != 200 {
		t.Fatalf("delete dave: %d", code)
	}
	if code := admin.do("DELETE", "/api/admin/users/dave", nil, nil); code != 404 {
		t.Fatalf("delete dave twice: %d", code)
	}
}

func TestRootChangeResyncs(t *testing.T) {
	admin := setup(t)
	admin.do("POST", "/api/admin/users", jsonBody(map[string]any{"username": "bob", "password": "password123"}), nil)
	admin.do("POST", "/api/admin/users", jsonBody(map[string]any{"username": "carol", "password": "password123", "root": "famille"}), nil)
	bob := login(t, admin.base, "bob", "password123")
	carol := login(t, admin.base, "carol", "password123")
	bob.do("PUT", "/api/files/perso.txt", strings.NewReader("bob"), nil)
	carol.do("PUT", "/api/files/menu.txt", strings.NewReader("soupe"), nil)

	var ch changesFull
	bob.do("GET", "/api/changes?since=0", nil, &ch)
	cursor := ch.Cursor
	if cursor == 0 || paths(ch.Changes) != "perso.txt" {
		t.Fatalf("bob initial: %+v", ch)
	}

	// bob's long-poll is woken by the move
	woke := make(chan changesFull, 1)
	go func() {
		var r changesFull
		bob.do("GET", "/api/changes?since="+itoa(cursor)+"&wait=20", nil, &r)
		woke <- r
	}()
	time.Sleep(200 * time.Millisecond)
	if code := admin.do("PATCH", "/api/admin/users/bob", jsonBody(map[string]any{"root": "famille"}), nil); code != 200 {
		t.Fatalf("move bob: %d", code)
	}
	select {
	case <-woke:
	case <-time.After(5 * time.Second):
		t.Fatal("long-poll not woken by root change")
	}

	// every incremental call asks for a reset until the device starts over
	for i := 0; i < 2; i++ {
		ch = changesFull{}
		bob.do("GET", "/api/changes?since="+itoa(cursor), nil, &ch)
		if !ch.Reset || !ch.RootChanged || ch.Root != "famille" {
			t.Fatalf("want rootChanged reset, got %+v", ch)
		}
	}
	ch = changesFull{}
	bob.do("GET", "/api/changes?since=0", nil, &ch)
	if ch.Reset || paths(ch.Changes) != "menu.txt" {
		t.Fatalf("full resync: %+v", ch)
	}
	cur := ch.Cursor
	ch = changesFull{}
	bob.do("GET", "/api/changes?since="+itoa(cur), nil, &ch)
	if ch.Reset {
		t.Fatal("no more reset after the full resync")
	}
	var me struct{ Root string }
	bob.do("GET", "/api/me", nil, &me)
	if me.Root != "famille" {
		t.Fatalf("me.root = %q", me.Root)
	}
	// bob's old files stay on disk, in his old folder
	var folders []FolderInfo
	admin.do("GET", "/api/admin/folders", nil, &folders)
	found := false
	for _, f := range folders {
		if f.Name == "bob" && f.Files == 1 && len(f.Users) == 0 {
			found = true
		}
	}
	if !found {
		t.Fatalf("old folder should remain listed: %+v", folders)
	}
}

// On a brand-new server (no file ever), a device must still get a non-zero
// cursor, otherwise a later root change could not be told from a fresh start.
func TestRootChangeOnEmptyServer(t *testing.T) {
	admin := setup(t)
	admin.do("POST", "/api/admin/users", jsonBody(map[string]any{"username": "bob", "password": "password123"}), nil)
	bob := login(t, admin.base, "bob", "password123")
	var ch changesFull
	bob.do("GET", "/api/changes?since=0", nil, &ch)
	if ch.Cursor == 0 {
		t.Fatal("cursor 0 handed out")
	}
	admin.do("PATCH", "/api/admin/users/bob", jsonBody(map[string]any{"root": "famille"}), nil)
	cur := ch.Cursor
	ch = changesFull{}
	bob.do("GET", "/api/changes?since="+itoa(cur), nil, &ch)
	if !ch.RootChanged {
		t.Fatalf("root change not reported: %+v", ch)
	}
}

func TestIndexExistingFolder(t *testing.T) {
	admin := setup(t)
	dir := filepath.Join(admin.dir, "files", "archives", "2024")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "facture.pdf"), []byte("pdf"), 0o640)
	admin.do("POST", "/api/admin/users", jsonBody(map[string]any{"username": "bob", "password": "password123", "root": "archives"}), nil)
	bob := login(t, admin.base, "bob", "password123")
	var ch changesFull
	for i := 0; i < 50; i++ {
		bob.do("GET", "/api/changes?since=0", nil, &ch)
		if paths(ch.Changes) == "2024,2024/facture.pdf" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if paths(ch.Changes) != "2024,2024/facture.pdf" {
		t.Fatalf("hand-placed files not indexed: %q", paths(ch.Changes))
	}
	if h, _, _ := hashFile(filepath.Join(dir, "facture.pdf")); ch.Changes[1].Hash != h || ch.Changes[1].Size != 3 {
		t.Fatalf("entry: %+v", ch.Changes[1])
	}
	var body string
	bob.do("GET", "/api/files/2024/facture.pdf", nil, &body)
	if body != "pdf" {
		t.Fatalf("download: %q", body)
	}
}

func TestMigrateV1(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(dir, "syncdoc.db")))
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, pass_hash TEXT NOT NULL, is_admin INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)`,
		`CREATE TABLE tokens (hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, device TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, last_used INTEGER NOT NULL)`,
		`CREATE TABLE files (user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, path TEXT NOT NULL, is_dir INTEGER NOT NULL DEFAULT 0, size INTEGER NOT NULL DEFAULT 0, mtime INTEGER NOT NULL DEFAULT 0, hash TEXT NOT NULL DEFAULT '', deleted INTEGER NOT NULL DEFAULT 0, seq INTEGER NOT NULL, PRIMARY KEY (user_id, path))`,
		`CREATE INDEX files_seq ON files(user_id, seq)`,
		`CREATE TABLE shares (token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, path TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL DEFAULT 0)`,
		`INSERT INTO users VALUES (1,'alice','x',1,0),(2,'bob','x',0,0)`,
		`INSERT INTO tokens VALUES ('` + sha256hex("tok-bob") + `',2,'pc',0,0)`,
		`INSERT INTO files VALUES (1,'a.txt',0,1,0,'h',0,1),(2,'b.txt',0,1,0,'h',0,2),(2,'old.txt',0,0,0,'',1,3)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	db.Close()

	d, err := openDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	u, err := d.userByToken("tok-bob")
	if err != nil || u == nil || u.Root != "bob" || u.tokenRoot != "bob" {
		t.Fatalf("migrated token/user: %+v %v", u, err)
	}
	list, err := d.changes("bob", 0, 100)
	if err != nil || paths(list) != "b.txt" {
		t.Fatalf("bob changes: %v %v", list, err)
	}
	if list, _ := d.changes("bob", 2, 100); len(list) != 1 || !list[0].Deleted {
		t.Fatalf("tombstone lost: %v", list)
	}
	if e, _ := getEntry(d, "alice", "a.txt"); e == nil {
		t.Fatal("alice's file lost")
	}
	// opening again is a no-op
	d.Close()
	if d, err = openDB(dir); err != nil {
		t.Fatal(err)
	}
}
