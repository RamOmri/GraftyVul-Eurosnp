package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"sync"
	"time"
)

// ---- persisted model ----

type Data struct {
	Users    []User     `json:"users"`
	Projects []*Project `json:"projects"`
	Clients  []Client   `json:"clients"`
	Jobs     []Job       `json:"jobs"`
}

type User struct {
	Username string `json:"username"`
	Salt     string `json:"salt"`
	Hash     string `json:"hash"`
}

type Project struct {
	Name         string `json:"name"`
	Description   string `json:"description"`
	Configuration string `json:"configuration"` // stored as a JSON string
	CreatedAt     string `json:"created_at"`
}

type Client struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
	IP   string `json:"ip"`
	Port int    `json:"port"`
}

type Job struct {
	ID         int    `json:"id"`
	Project    string `json:"project"`
	Spider     string `json:"spider"`
	Status     string `json:"status"`
	StartedAt  string `json:"started_at"`
	DurationMS int    `json:"duration_ms"`
}

type Counts struct {
	Projects int `json:"projects"`
	Clients  int `json:"clients"`
	Jobs     int `json:"jobs"`
}

// ---- store ----

type Store struct {
	mu   sync.Mutex
	path string
	data Data
}

func hashPassword(salt, password string) string {
	sum := sha256.Sum256([]byte(salt + password))
	return hex.EncodeToString(sum[:])
}

func newSalt() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func seed() Data {
	now := time.Now().UTC().Format(time.RFC3339)
	return Data{
		Users: []User{{
			Username: "admin",
			Salt:     "f00ds4lt",
			Hash:     hashPassword("f00ds4lt", "studio123"),
		}},
		Projects: []*Project{{
			Name:         "demo",
			Description:  "Docs blog demonstration crawler",
			Configuration: `{"max_pages": 10, "delay": 1.0, "user_agent": "scraper-studio/1.0"}`,
			CreatedAt:    now,
		}},
		Clients: []Client{{ID: 1, Name: "local-scrapyd", IP: "127.0.0.1", Port: 6800}},
		Jobs: []Job{{
			ID: 1, Project: "demo", Spider: "generated_spider", Status: "finished",
			StartedAt: now, DurationMS: 1500,
		}},
	}
}

func LoadStore(path string) (*Store, error) {
	st := &Store{path: path, data: seed()}
	b, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(b, &st.data); err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		return st, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	// first run: write the seeded store
	if err := st.saveLocked(); err != nil {
		return nil, err
	}
	return st, nil
}

func (s *Store) saveLocked() error {
	b, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// ---- users ----

func (s *Store) CheckUser(username, password string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.data.Users {
		if u.Username == username {
			return hashPassword(u.Salt, password) == u.Hash
		}
	}
	return false
}

func (s *Store) AddUser(username, password string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	salt := newSalt()
	s.data.Users = append(s.data.Users, User{
		Username: username,
		Salt:     salt,
		Hash:     hashPassword(salt, password),
	})
	_ = s.saveLocked()
}

// ---- projects ----

func (s *Store) FindProject(name string) *Project {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.data.Projects {
		if p.Name == name {
			cp := *p
			return &cp
		}
	}
	return nil
}

func (s *Store) ListProjects() []Project {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Project, 0, len(s.data.Projects))
	for _, p := range s.data.Projects {
		out = append(out, *p)
	}
	return out
}

// SetConfiguration stores cfg on the project called name. If no project with
// that name exists, NOTHING is stored and no error is returned — the same
// silent no-op as queryset.update() on an empty result set in the original
// vulnerable Gerapy view: the caller is never forced to prove that the name
// refers to a real project.
func (s *Store) SetConfiguration(name, cfg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.data.Projects {
		if p.Name == name {
			p.Configuration = cfg
			_ = s.saveLocked()
			return
		}
	}
	// no match: silently do nothing, exactly like filter().update()
}

func (s *Store) CreateProject(name, description string) (Project, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.data.Projects {
		if p.Name == name {
			return Project{}, fmt.Errorf("project %q already exists", name)
		}
	}
	np := &Project{
		Name:        name,
		Description: description,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	s.data.Projects = append(s.data.Projects, np)
	if err := s.saveLocked(); err != nil {
		return Project{}, err
	}
	return *np, nil
}

func (s *Store) DeleteProject(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, p := range s.data.Projects {
		if p.Name == name {
			s.data.Projects = append(s.data.Projects[:i], s.data.Projects[i+1:]...)
			_ = s.saveLocked()
			return true
		}
	}
	return false
}

// ---- clients ----

func (s *Store) ListClients() []Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Client, len(s.data.Clients))
	copy(out, s.data.Clients)
	return out
}

func (s *Store) AddClient(name, ip string, port int) Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := 1
	for _, c := range s.data.Clients {
		if c.ID >= id {
			id = c.ID + 1
		}
	}
	c := Client{ID: id, Name: name, IP: ip, Port: port}
	s.data.Clients = append(s.data.Clients, c)
	_ = s.saveLocked()
	return c
}

func (s *Store) FindClient(id int) *Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.data.Clients {
		if c.ID == id {
			cp := c
			return &cp
		}
	}
	return nil
}

// ---- jobs ----

func (s *Store) ListJobs() []Job {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Job, len(s.data.Jobs))
	copy(out, s.data.Jobs)
	return out
}

func (s *Store) AddJob(project, spider string) Job {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := 1
	for _, j := range s.data.Jobs {
		if j.ID >= id {
			id = j.ID + 1
		}
	}
	job := Job{
		ID:         id,
		Project:     project,
		Spider:     spider,
		Status:     "finished",
		StartedAt:  time.Now().UTC().Format(time.RFC3339),
		DurationMS: 200 + rand.Intn(3800),
	}
	s.data.Jobs = append(s.data.Jobs, job)
	_ = s.saveLocked()
	return job
}

func (s *Store) Overview() Counts {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Counts{
		Projects: len(s.data.Projects),
		Clients:  len(s.data.Clients),
		Jobs:     len(s.data.Jobs),
	}
}
