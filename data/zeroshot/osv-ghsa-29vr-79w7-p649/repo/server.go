package main

import (
	"crypto/rand"
	"encoding/hex"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"

	_ "embed"
)

//go:embed static/index.html
var indexHTML []byte

// Server is the application state shared by all handlers.
type Server struct {
	root       string // absolute path of the studio root
	scraperctl string // absolute path of the generator script
	store      *Store
	log        *log.Logger

	mu       sync.Mutex
	sessions map[string]string // bearer token -> username
}

func NewServer(root string) (*Server, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(absRoot, "data"), 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(absRoot, "projects"), 0o755); err != nil {
		return nil, err
	}
	store, err := LoadStore(filepath.Join(absRoot, "data", "store.json"))
	if err != nil {
		return nil, err
	}
	return &Server{
		root:       absRoot,
		scraperctl: filepath.Join(absRoot, "bin", "scraperctl"),
		store:      store,
		log:        log.New(os.Stderr, "[studio] ", log.LstdFlags),
		sessions:   map[string]string{},
	}, nil
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()

	// UI (public)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(indexHTML)
	})

	// auth
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/logout", s.auth(s.handleLogout))

	// overview
	mux.HandleFunc("GET /api/overview", s.auth(s.handleOverview))

	// projects
	mux.HandleFunc("GET /api/projects", s.auth(s.handleProjectsList))
	mux.HandleFunc("POST /api/projects", s.auth(s.handleProjectCreate))
	mux.HandleFunc("DELETE /api/projects/{name}", s.auth(s.handleProjectDelete))
	mux.HandleFunc("POST /api/projects/{name}/jobs", s.auth(s.handleRun))

	// project configuration (Save & regenerate)
	mux.HandleFunc("GET /api/projects/{name}/config", s.auth(s.handleConfigure))
	mux.HandleFunc("POST /api/projects/{name}/config", s.auth(s.handleConfigure))

	// clients
	mux.HandleFunc("GET /api/clients", s.auth(s.handleClientsList))
	mux.HandleFunc("POST /api/clients", s.auth(s.handleClientCreate))
	mux.HandleFunc("GET /api/clients/{id}/status", s.auth(s.handleClientStatus))

	// jobs
	mux.HandleFunc("GET /api/jobs", s.auth(s.handleJobsList))

	return mux
}

// auth wraps a handler so it only runs for requests carrying a valid
// session token, mirroring the IsAuthenticated permission class upstream.
func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := bearerToken(r)
		s.mu.Lock()
		_, ok := s.sessions[tok]
		s.mu.Unlock()
		if !ok {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		next(w, r)
	}
}

func randomToken() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
