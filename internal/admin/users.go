package admin

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"sort"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// User is a panel login. Admins see everything; clients see only their sites.
type User struct {
	Username string    `json:"username"`
	Hash     string    `json:"password_hash"`
	Role     string    `json:"role"` // "admin" or "client"
	Tenants  []string  `json:"tenants"`
	Email    string    `json:"email,omitempty"`
	Created  time.Time `json:"created"`
}

func (u *User) IsAdmin() bool { return u.Role == "admin" }

func (u *User) Can(tenant string) bool {
	if u.IsAdmin() {
		return true
	}
	for _, t := range u.Tenants {
		if t == tenant {
			return true
		}
	}
	return false
}

type Users struct {
	mu    sync.RWMutex
	path  string
	users map[string]*User
	root  string // admin_token: built-in "admin" password and API bearer token
}

var userRx = regexp.MustCompile(`^[a-zA-Z0-9._@-]{3,64}$`)

func LoadUsers(path, rootToken string) (*Users, error) {
	u := &Users{path: path, users: map[string]*User{}, root: rootToken}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return u, nil
	}
	if err != nil {
		return nil, err
	}
	var list []*User
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, err
	}
	for _, x := range list {
		u.users[x.Username] = x
	}
	return u, nil
}

var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("timing-equalizer"), 12)

var rootUser = &User{Username: "admin", Role: "admin"}

// Check verifies a login. The built-in "admin" account uses admin_token as
// its password (and keeps working even if users.json is lost).
func (u *Users) Check(name, pass string) *User {
	if name == "admin" && subtle.ConstantTimeCompare([]byte(pass), []byte(u.root)) == 1 {
		return rootUser
	}
	u.mu.RLock()
	x := u.users[name]
	u.mu.RUnlock()
	if x == nil {
		bcrypt.CompareHashAndPassword(dummyHash, []byte(pass)) // same timing as a real user
		return nil
	}
	if bcrypt.CompareHashAndPassword([]byte(x.Hash), []byte(pass)) != nil {
		return nil
	}
	return x
}

func (u *Users) Token(tok string) bool {
	return tok != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(u.root)) == 1
}

func (u *Users) Get(name string) *User {
	if name == "admin" {
		return rootUser
	}
	u.mu.RLock()
	defer u.mu.RUnlock()
	return u.users[name]
}

func (u *Users) List() []User {
	u.mu.RLock()
	defer u.mu.RUnlock()
	out := []User{}
	for _, x := range u.users {
		c := *x
		c.Hash = ""
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out
}

func (u *Users) Put(name, pass, role, email string, tenants []string) error {
	if !userRx.MatchString(name) || name == "admin" {
		return errors.New("username must be 3-64 letters, digits, . _ @ - (and not 'admin')")
	}
	if role != "admin" && role != "client" {
		return errors.New("role must be admin or client")
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	x := u.users[name]
	if x == nil {
		if len(pass) < 10 {
			return errors.New("password must be at least 10 characters")
		}
		x = &User{Username: name, Created: time.Now()}
	}
	if pass != "" {
		if len(pass) < 10 {
			return errors.New("password must be at least 10 characters")
		}
		h, err := bcrypt.GenerateFromPassword([]byte(pass), 12)
		if err != nil {
			return err
		}
		x.Hash = string(h)
	}
	x.Role, x.Email, x.Tenants = role, email, tenants
	u.users[name] = x
	return u.saveLocked()
}

func (u *Users) Delete(name string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if _, ok := u.users[name]; !ok {
		return false
	}
	delete(u.users, name)
	u.saveLocked()
	return true
}

func (u *Users) saveLocked() error {
	list := make([]*User, 0, len(u.users))
	for _, x := range u.users {
		list = append(list, x)
	}
	b, _ := json.MarshalIndent(list, "", "  ")
	tmp := u.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, u.path)
}

// Sessions are kept in memory; restarting the service logs everyone out.
type sessions struct {
	mu sync.Mutex
	m  map[string]session
}

type session struct {
	user    string
	expires time.Time
}

func newSessions() *sessions { return &sessions{m: map[string]session{}} }

func (s *sessions) create(user string) string {
	b := make([]byte, 32)
	rand.Read(b)
	id := hex.EncodeToString(b)
	s.mu.Lock()
	s.m[id] = session{user, time.Now().Add(12 * time.Hour)}
	for k, v := range s.m {
		if time.Now().After(v.expires) {
			delete(s.m, k)
		}
	}
	s.mu.Unlock()
	return id
}

func (s *sessions) get(id string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[id]
	if !ok || time.Now().After(v.expires) {
		delete(s.m, id)
		return ""
	}
	return v.user
}

func (s *sessions) drop(id string) {
	s.mu.Lock()
	delete(s.m, id)
	s.mu.Unlock()
}

func (s *sessions) dropUser(user string) {
	s.mu.Lock()
	for k, v := range s.m {
		if v.user == user {
			delete(s.m, k)
		}
	}
	s.mu.Unlock()
}
