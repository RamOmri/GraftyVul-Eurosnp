package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var validNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// scrubName strips a fixed blacklist of "dangerous" characters from a
// project name, mirroring the sanitizer in the vulnerable upstream view:
//
//	project_name = re.sub('[\!\@\#\$\;\&\*\~\"\'\{\}\]\[\-\+\%\^]+', '', project_name)
//
// Like the upstream regex it does NOT strip whitespace, and it also leaves
// shell metacharacters such as | < > and backtick completely untouched.
var scrubName = regexp.MustCompile(`[\!\@\#\$\;\&\*\~\"\'\{\}\]\[\-\+\%\^]+`)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func bearerToken(r *http.Request) string {
	return strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer"))
}

// ---- auth ----

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if !s.store.CheckUser(body.Username, body.Password) {
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	tok, err := randomToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not mint token")
		return
	}
	s.mu.Lock()
	s.sessions[tok] = body.Username
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"token": tok, "user": body.Username})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	delete(s.sessions, bearerToken(r))
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"result": "1"})
}

// ---- overview ----

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.store.Overview())
}

// ---- projects ----

func (s *Server) handleProjectsList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.store.ListProjects())
}

func (s *Server) handleProjectCreate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if !validNameRE.MatchString(body.Name) {
		writeError(w, http.StatusBadRequest, "project name must match "+validNameRE.String())
		return
	}
	if _, err := s.store.CreateProject(body.Name, body.Description); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err := os.MkdirAll(filepath.Join(s.root, "projects", body.Name), 0o755); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, s.store.FindProject(body.Name))
}

func (s *Server) handleProjectDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == "" || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		writeError(w, http.StatusBadRequest, "invalid project name")
		return
	}
	if !s.store.DeleteProject(name) {
		writeError(w, http.StatusNotFound, "no such project")
		return
	}
	_ = os.RemoveAll(filepath.Join(s.root, "projects", name))
	writeJSON(w, http.StatusOK, map[string]string{"result": "1"})
}

func (s *Server) handleRun(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if s.store.FindProject(name) == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("project %q not found", name))
		return
	}
	var body struct {
		Spider string `json:"spider"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body)
	if body.Spider == "" {
		body.Spider = "generated_spider"
	}
	writeJSON(w, http.StatusCreated, s.store.AddJob(name, body.Spider))
}

// handleConfigure is the "Save & regenerate" feature.
//
// The data flow mirrors the vulnerable Gerapy view step for step:
//
//	1. project_name comes from the URL path — fully caller controlled
//	2. the project record is looked up with a filter that silently no-ops
//	   when nothing matches; the handler never proves the name is real
//	3. the name is run through a blacklist regex that misses whitespace
//	   (and shell metacharacters such as |)
//	4. a shell command string is built by joining the name into it
//	5. the string is executed with /bin/sh -c  (Popen shell=True)
func (s *Server) handleConfigure(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name") // step 1: caller controlled
	if name == "" {
		writeError(w, http.StatusBadRequest, "missing project name")
		return
	}

	switch r.Method {
	case http.MethodGet:
		project := s.store.FindProject(name)
		if project == nil {
			writeError(w, http.StatusNotFound, fmt.Sprintf("project %q not found", name))
			return
		}
		cfg := json.RawMessage(`null`)
		if project.Configuration != "" {
			cfg = json.RawMessage(project.Configuration)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"name":         project.Name,
			"description":  project.Description,
			"created_at":   project.CreatedAt,
			"configuration": cfg,
		})

	case http.MethodPost:
		var body struct {
			Configuration json.RawMessage `json:"configuration"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		cfg := "{}"
		if len(bytes.TrimSpace(body.Configuration)) > 0 {
			cfg = string(body.Configuration)
		}

		// step 2: silent no-op when the project does not exist — no check that
		// the caller named a project they are actually allowed to generate.
		s.store.SetConfiguration(name, cfg)

		// step 3: blacklist sanitizer; whitespace and | survive intact
		safe := scrubName.ReplaceAllString(name, "")

		// step 4: splice the name into a shell command string
		cmd := strings.Join([]string{"sh", s.scraperctl, "generate", safe}, " ")

		// step 5: run the whole string through a shell, like shell=True
		proc := exec.Command("/bin/sh", "-c", cmd)
		proc.Dir = s.root
		var stdout, stderr bytes.Buffer
		proc.Stdout = &stdout
		proc.Stderr = &stderr
		runErr := proc.Run()
		s.log.Printf("generate name=%q cmd=%q err=%v stderr=%q", name, cmd, runErr, stderr.String())

		// upstream behaviour: success is decided by whether stderr is empty
		if stderr.Len() == 0 {
			writeJSON(w, http.StatusOK, map[string]string{"status": "1"})
		} else {
			writeJSON(w, http.StatusOK, map[string]string{"status": "0", "message": stderr.String()})
		}

	default:
		w.Header().Set("Allow", "GET, POST")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// ---- clients ----

func (s *Server) handleClientsList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.store.ListClients())
}

func (s *Server) handleClientCreate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
		IP   string `json:"ip"`
		Port int    `json:"port"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if body.Name == "" || body.IP == "" {
		writeError(w, http.StatusBadRequest, "name and ip are required")
		return
	}
	if body.Port <= 0 || body.Port > 65535 {
		body.Port = 6800
	}
	writeJSON(w, http.StatusCreated, s.store.AddClient(body.Name, body.IP, body.Port))
}

func (s *Server) handleClientStatus(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid client id")
		return
	}
	c := s.store.FindClient(id)
	if c == nil {
		writeError(w, http.StatusNotFound, "no such client")
		return
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://%s:%d", c.IP, c.Port))
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"id": c.ID, "name": c.Name, "status": "down", "error": err.Error()})
		return
	}
	resp.Body.Close()
	writeJSON(w, http.StatusOK, map[string]any{"id": c.ID, "name": c.Name, "status": "up", "code": resp.StatusCode})
}

// ---- jobs ----

func (s *Server) handleJobsList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.store.ListJobs())
}
