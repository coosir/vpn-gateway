// Package subscription issues connection-only credentials, separate from API sessions.
package subscription

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
)

var ErrNotFound = errors.New("no such subscription")

// Record is private persistent state. Only Summary may be returned in lists.
type Record struct {
	ID          string
	Username    string
	Label       string
	TokenHash   string
	ProxySecret string
	OwnerStamp  string
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

type Summary struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	Label     string    `json:"label"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Valid     bool      `json:"valid"`
}

type Store interface {
	LoadSubscriptions() ([]Record, error)
	PutSubscription(Record) error
	DeleteSubscription(string) error
}

type Owners interface {
	CredentialStamp(string) string
	CanUse(string, string) bool
}

type Passwords interface {
	GetOrCreatePassword(token, username, tunnel string) string
	RevokeSession(string)
}

// Manager persists grants and validates them independently of login sessions.
type Manager struct {
	mu        sync.RWMutex
	store     Store
	owners    Owners
	records   map[string]Record
	swept     map[string]bool
	passwords Passwords
}

func New(st Store, owners Owners) (*Manager, error) {
	records, err := st.LoadSubscriptions()
	if err != nil {
		return nil, err
	}
	m := &Manager{store: st, owners: owners, records: map[string]Record{}, swept: map[string]bool{}}
	for _, r := range records {
		m.records[r.ID] = r
	}
	return m, nil
}

// SetPasswords restores the passwords of cached profiles after a restart.
// Only startup calls this, before accepting traffic.
func (m *Manager) SetPasswords(p Passwords, tunnels []string) {
	m.passwords = p
	for _, r := range m.records {
		if m.valid(r) {
			for _, name := range tunnels {
				m.Password(r, name)
			}
		}
	}
}

func randomSecret() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func hash(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func (m *Manager) valid(r Record) bool {
	return !r.ExpiresAt.IsZero() && time.Now().Before(r.ExpiresAt) && r.OwnerStamp != "" && r.OwnerStamp == m.owners.CredentialStamp(r.Username)
}

// Create returns the download token exactly once. Its hash alone is stored.
func (m *Manager) Create(username, label string, expires time.Time) (Summary, string, error) {
	stamp := m.owners.CredentialStamp(username)
	if stamp == "" {
		return Summary{}, "", errors.New("no such user")
	}
	label = strings.TrimSpace(label)
	if len(label) > 80 {
		return Summary{}, "", errors.New("label must be at most 80 bytes")
	}
	if !expires.After(time.Now()) || expires.After(time.Now().AddDate(1, 0, 0)) {
		return Summary{}, "", errors.New("expiry must be in the future and within one year")
	}
	id, err := randomSecret()
	if err != nil {
		return Summary{}, "", err
	}
	token, err := randomSecret()
	if err != nil {
		return Summary{}, "", err
	}
	secret, err := randomSecret()
	if err != nil {
		return Summary{}, "", err
	}
	r := Record{ID: id, Username: username, Label: label, TokenHash: hash(token), ProxySecret: "sub_" + secret, OwnerStamp: stamp, CreatedAt: time.Now().UTC(), ExpiresAt: expires.UTC()}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.store.PutSubscription(r); err != nil {
		return Summary{}, "", err
	}
	m.records[id] = r
	return m.summary(r), token, nil
}

func (m *Manager) summary(r Record) Summary {
	return Summary{r.ID, r.Username, r.Label, r.CreatedAt, r.ExpiresAt, m.valid(r)}
}

func (m *Manager) List(username string) []Summary {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []Summary{}
	for _, r := range m.records {
		if r.Username == username {
			out = append(out, m.summary(r))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (m *Manager) Resolve(token string) (Record, bool) {
	if len(token) != 64 {
		return Record{}, false
	}
	h := hash(token)
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, r := range m.records {
		if r.TokenHash == h && m.valid(r) {
			return r, true
		}
	}
	return Record{}, false
}

// Validate is used only by the proxy authenticator, never by API middleware.
func (m *Manager) Validate(secret string) (string, bool, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, r := range m.records {
		if r.ProxySecret == secret && m.valid(r) {
			return r.Username, false, true
		}
	}
	return "", false, false
}

// Password refuses stale records even if a reset raced a profile download.
func (m *Manager) Password(r Record, tunnel string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	current, ok := m.records[r.ID]
	if !ok || current.ProxySecret != r.ProxySecret || !m.valid(current) || !m.owners.CanUse(r.Username, tunnel) || m.passwords == nil {
		return ""
	}
	return m.passwords.GetOrCreatePassword(r.ProxySecret, r.Username, tunnel)
}

func (m *Manager) Delete(username, id string) error {
	m.mu.Lock()
	r, ok := m.records[id]
	if !ok || r.Username != username {
		m.mu.Unlock()
		return ErrNotFound
	}
	if err := m.store.DeleteSubscription(id); err != nil {
		m.mu.Unlock()
		return err
	}
	delete(m.records, id)
	delete(m.swept, id)
	m.mu.Unlock()
	if m.passwords != nil {
		m.passwords.RevokeSession(r.ProxySecret)
	}
	return nil
}

// Sweep closes connections of expired grants and of changed/deleted owners.
// Authentication rejects these immediately; the timer also cuts idle streams.
func (m *Manager) Sweep() {
	m.mu.Lock()
	var invalid []string
	for _, r := range m.records {
		if !m.swept[r.ID] && !m.valid(r) {
			m.swept[r.ID] = true
			invalid = append(invalid, r.ProxySecret)
		}
	}
	m.mu.Unlock()
	if m.passwords != nil {
		for _, secret := range invalid {
			m.passwords.RevokeSession(secret)
		}
	}
}

// Sessions is the existing native-client session validator.
type Sessions interface {
	Validate(string) (string, bool, bool)
}

// Validator adds subscription credentials to the data plane alone. The API
// continues using the original users.Manager and cannot accept these secrets.
type Validator struct {
	Sessions      Sessions
	Subscriptions *Manager
}

func (v Validator) Validate(token string) (string, bool, bool) {
	if strings.HasPrefix(token, "sub_") {
		return v.Subscriptions.Validate(token)
	}
	return v.Sessions.Validate(token)
}
func (v Validator) CanUse(username, tunnel string) bool {
	return v.Subscriptions.owners.CanUse(username, tunnel)
}
