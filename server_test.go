package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type client struct {
	t     *testing.T
	base  string
	token string
	dir   string // server data directory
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

func jsonBody(v any) io.Reader { b, _ := json.Marshal(v); return bytes.NewReader(b) }

type changesResp struct {
	Cursor  int64   `json:"cursor"`
	Changes []Entry `json:"changes"`
}

func setup(t *testing.T) *client {
	cfg := Config{DataDir: t.TempDir(), TrashDays: 30, AdminUser: "alice", AdminPassword: "password123"}
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s)
	t.Cleanup(func() { ts.Close(); s.db.Close() })
	c := &client{t: t, base: ts.URL, dir: cfg.DataDir}
	var lr struct{ Token string }
	if code := c.do("POST", "/api/login", jsonBody(map[string]string{"username": "alice", "password": "password123"}), &lr); code != 200 {
		t.Fatalf("login: %d", code)
	}
	c.token = lr.Token
	return c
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
	c := setup(t)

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

	// full listing contains the implicit folder and the file
	var ch changesResp
	c.do("GET", "/api/changes?since=0", nil, &ch)
	if len(ch.Changes) != 2 || !ch.Changes[0].Dir || ch.Changes[0].Path != "Docs" {
		t.Fatalf("changes: %+v", ch)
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
		if len(r.Changes) != 1 || r.Changes[0].Path != "Docs/Sub" {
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
	var paths []string
	for _, x := range ch.Changes {
		s := x.Path
		if x.Deleted {
			s = "-" + s
		}
		paths = append(paths, s)
	}
	want := "Archive,Archive/Docs,Archive/Docs/Sub,Archive/Docs/a b.txt,-Docs/a b.txt,-Docs/Sub,-Docs"
	if strings.Join(paths, ",") != want {
		t.Fatalf("move changes:\n got %s\nwant %s", strings.Join(paths, ","), want)
	}
	c.do("GET", "/api/files/Archive/Docs/a%20b.txt", nil, &body)
	if body != "hello2" {
		t.Fatalf("after move got %q", body)
	}

	// listing
	var ls struct{ Entries []Entry }
	c.do("GET", "/api/list?path=Archive/Docs", nil, &ls)
	if len(ls.Entries) != 2 || !ls.Entries[0].Dir {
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

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }
