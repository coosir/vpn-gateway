package subscription

import (
	"errors"
	"testing"
	"time"
)

type memory struct {
	records map[string]Record
	fail    bool
}

func (s *memory) LoadSubscriptions() ([]Record, error) {
	var out []Record
	for _, r := range s.records {
		out = append(out, r)
	}
	return out, nil
}
func (s *memory) PutSubscription(r Record) error {
	if s.fail {
		return errors.New("disk full")
	}
	s.records[r.ID] = r
	return nil
}
func (s *memory) DeleteSubscription(id string) error {
	if s.fail {
		return errors.New("disk full")
	}
	delete(s.records, id)
	return nil
}

type owner struct{ stamp string }

func (o *owner) CredentialStamp(u string) string {
	if u == "alice" {
		return o.stamp
	}
	return ""
}
func (o *owner) CanUse(u, t string) bool { return u == "alice" && t == "office" }

type passwords struct{ revoked []string }

func (p *passwords) GetOrCreatePassword(token, u, t string) string { return token + ":" + t }
func (p *passwords) RevokeSession(token string)                    { p.revoked = append(p.revoked, token) }

func TestExpiryOwnershipAndPersistenceFailures(t *testing.T) {
	st := &memory{records: map[string]Record{}}
	o := &owner{"original"}
	m, err := New(st, o)
	if err != nil {
		t.Fatal(err)
	}
	p := &passwords{}
	m.SetPasswords(p, []string{"office"})
	for _, expiry := range []time.Time{time.Now().Add(-time.Hour), time.Now().AddDate(2, 0, 0)} {
		if _, _, err := m.Create("alice", "device", expiry); err == nil {
			t.Fatal("accepted bad expiry")
		}
	}
	if _, _, err := m.Create("missing", "device", time.Now().Add(time.Hour)); err == nil {
		t.Fatal("accepted nonexistent owner")
	}
	st.fail = true
	if _, _, err := m.Create("alice", "device", time.Now().Add(time.Hour)); err == nil || len(m.List("alice")) != 0 {
		t.Fatal("failed write published grant")
	}
	st.fail = false
	summary, token, err := m.Create("alice", "device", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	record, ok := m.Resolve(token)
	if !ok {
		t.Fatal("resolve failed")
	}
	if record.TokenHash == token || record.ProxySecret == token {
		t.Fatal("stored raw download credential or reused secrets")
	}
	if m.Password(record, "office") == "" || m.Password(record, "lab") != "" {
		t.Fatal("password grant escaped permission")
	}
	st.fail = true
	if err := m.Delete("alice", summary.ID); err == nil {
		t.Fatal("ignored storage error")
	}
	if _, ok := m.Resolve(token); !ok {
		t.Fatal("failed delete changed live grant")
	}
	st.fail = false
	// Expiration also closes idle connections, without a profile refresh.
	m.mu.Lock()
	r := m.records[summary.ID]
	r.ExpiresAt = time.Now().Add(-time.Second)
	m.records[summary.ID] = r
	m.mu.Unlock()
	if _, ok := m.Resolve(token); ok {
		t.Fatal("expired download valid")
	}
	if _, _, ok := m.Validate(record.ProxySecret); ok {
		t.Fatal("expired proxy valid")
	}
	m.Sweep()
	m.Sweep() // Historical invalid grants are cleaned only once.
	if len(p.revoked) != 1 || p.revoked[0] != record.ProxySecret {
		t.Fatal("expired connection not revoked")
	}
	// A reset must not be undone by a download holding the previous record.
	if err := m.Delete("alice", summary.ID); err != nil {
		t.Fatal(err)
	}
	if m.Password(record, "office") != "" {
		t.Fatal("stale export recreated revoked credentials")
	}
	_, token, err = m.Create("alice", "second", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	o.stamp = "recreated"
	if _, ok := m.Resolve(token); ok {
		t.Fatal("recreated account inherited grants")
	}
}
