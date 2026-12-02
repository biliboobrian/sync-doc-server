package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"
)

var version = "dev"

// Config is read from environment variables (see README).
type Config struct {
	DataDir       string
	Addr          string
	BaseURL       string
	MaxUpload     int64 // bytes, 0 = unlimited
	TrashDays     int   // 0 = delete immediately
	AdminUser     string
	AdminPassword string
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
		log.Printf("ignoring invalid %s=%q", k, v)
	}
	return def
}

func loadConfig() Config {
	return Config{
		DataDir:       env("SYNCDOC_DATA", "./data"),
		Addr:          env("SYNCDOC_ADDR", ":8080"),
		BaseURL:       strings.TrimRight(env("SYNCDOC_BASE_URL", ""), "/"),
		MaxUpload:     int64(envInt("SYNCDOC_MAX_UPLOAD_MB", 0)) << 20,
		TrashDays:     envInt("SYNCDOC_TRASH_DAYS", 30),
		AdminUser:     env("SYNCDOC_ADMIN_USER", ""),
		AdminPassword: os.Getenv("SYNCDOC_ADMIN_PASSWORD"),
	}
}

func main() {
	cfg := loadConfig()
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "serve":
		serve(cfg)
	case "user":
		if err := userCmd(cfg, os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "healthcheck":
		os.Exit(healthcheck(cfg))
	case "version":
		fmt.Println(version)
	default:
		fmt.Fprintf(os.Stderr, `syncdoc-server %s

usage:
  syncdoc-server serve                          start the server (default)
  syncdoc-server user add <name> [--admin] [--root <folder>]
                                                create a user (password asked or $SYNCDOC_PASSWORD);
                                                its files live in data/files/<folder> (default: <name>)
  syncdoc-server user root <name> <folder>      move a user to another root folder (can be shared)
  syncdoc-server user passwd <name>             change a password (revokes all its devices)
  syncdoc-server user del <name>                delete a user (files are kept on disk)
  syncdoc-server user list                      list users
  syncdoc-server healthcheck                    exit 0 if the local server answers
`, version)
		os.Exit(2)
	}
}

func serve(cfg Config) {
	s, err := NewServer(cfg)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           logRequests(s),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		// No Read/WriteTimeout: uploads, downloads and long-polls can be long.
	}
	go func() {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
		<-ch
		log.Print("shutting down")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	log.Printf("syncdoc-server %s listening on %s, data in %s", version, cfg.Addr, cfg.DataDir)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	s.db.Close()
}

func healthcheck(cfg Config) int {
	addr := cfg.Addr
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + addr + "/healthz")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return 1
	}
	return 0
}

func readPassword(prompt string) (string, error) {
	if p := os.Getenv("SYNCDOC_PASSWORD"); p != "" {
		return p, nil
	}
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		fmt.Fprint(os.Stderr, "Confirm: ")
		b2, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		if string(b) != string(b2) {
			return "", errors.New("passwords do not match")
		}
		return string(b), nil
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func userCmd(cfg Config, args []string) error {
	if len(args) == 0 {
		return errors.New("missing subcommand (add, root, passwd, del, list)")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return err
	}
	db, err := openDB(cfg.DataDir)
	if err != nil {
		return err
	}
	defer db.Close()

	switch args[0] {
	case "list":
		users, err := db.listUsers()
		if err != nil {
			return err
		}
		for _, u := range users {
			admin := ""
			if u.Admin {
				admin = " (admin)"
			}
			fmt.Printf("%s%s  →  %s\n", u.Name, admin, u.Root)
		}
		return nil
	case "add", "root", "passwd", "del":
	default:
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
	if len(args) < 2 {
		return errors.New("missing user name")
	}
	name := args[1]
	if err := validUsername(name); err != nil {
		return err
	}
	switch args[0] {
	case "add":
		admin, root := false, name
		for i := 2; i < len(args); i++ {
			switch args[i] {
			case "--admin":
				admin = true
			case "--root":
				if i+1 >= len(args) {
					return errors.New("--root needs a folder name")
				}
				i++
				root = args[i]
			default:
				return fmt.Errorf("unknown option %q", args[i])
			}
		}
		if root, err = validRoot(root); err != nil {
			return err
		}
		pw, err := readPassword("Password: ")
		if err != nil {
			return err
		}
		if err := db.createUser(name, pw, admin, root); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Join(cfg.DataDir, "files", root), 0o750); err != nil {
			return err
		}
		fmt.Printf("user created: %s (folder %s)\n", name, root)
	case "root":
		if len(args) < 3 {
			return errors.New("usage: user root <name> <folder>")
		}
		root, err := validRoot(args[2])
		if err != nil {
			return err
		}
		u, err := db.userByName(name)
		if err != nil {
			return err
		}
		if u == nil {
			return errors.New("no such user")
		}
		if err := os.MkdirAll(filepath.Join(cfg.DataDir, "files", root), 0o750); err != nil {
			return err
		}
		if err := db.setRoot(name, root); err != nil {
			return err
		}
		fmt.Printf("%s now uses folder %s; its devices will resynchronise.\n", name, root)
		fmt.Println("Files already in that folder are indexed at the next server start.")
	case "passwd":
		pw, err := readPassword("New password: ")
		if err != nil {
			return err
		}
		if err := db.setPassword(name, pw); err != nil {
			return err
		}
		fmt.Println("password changed, devices must log in again")
	case "del":
		if err := db.deleteUser(name); err != nil {
			return err
		}
		fmt.Println("user deleted (its files stay on disk)")
	}
	return nil
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func logRequests(h http.Handler) http.Handler {
	quiet := os.Getenv("SYNCDOC_LOG_REQUESTS") != "1"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if quiet {
			h.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: 200}
		h.ServeHTTP(sw, r)
		log.Printf("%s %s %d %s", r.Method, r.URL.Path, sw.status, time.Since(start).Round(time.Millisecond))
	})
}
