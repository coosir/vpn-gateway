package tunnel

import (
	"context"
	"strings"
	"testing"

	"github.com/vpn-gateway/vpn-gateway/internal/server/runtime"
)

// buildEngine tells builds apart, as a registry that has had a new image
// pushed under the same tag does.
type buildEngine struct {
	countingEngine
	tag       string // the build the tag points at on this machine
	container string // the build the container was created from
	next      string // what a pull fetches
	pulled    int
}

func (b *buildEngine) Inspect(ctx context.Context, name string) (runtime.Status, error) {
	st, _ := b.countingEngine.Inspect(ctx, name)
	b.mu.Lock()
	defer b.mu.Unlock()
	if st.Exists {
		st.ImageID = b.container
	}
	return st, nil
}

func (b *buildEngine) Create(ctx context.Context, spec runtime.Spec) error {
	b.countingEngine.Create(ctx, spec)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.container = b.tag
	return nil
}

func (b *buildEngine) ImageID(context.Context, string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.tag, nil
}

func (b *buildEngine) HasImage(context.Context, string) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.tag != "", nil
}

func (b *buildEngine) Pull(context.Context, string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pulled++
	if b.next != "" {
		b.tag = b.next
	}
	return nil
}

func newBuildEngine() *buildEngine {
	return &buildEngine{tag: "sha256:old", next: "sha256:old"}
}

func reconciled(t *testing.T, m *Manager) *Tunnel {
	t.Helper()
	tun, _ := m.Lookup("office")
	tun.pullPolicy = "missing"
	if err := tun.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	return tun
}

// A tunnel started again after a new build was fetched runs the new build:
// nothing is dialled in a stopped container, so replacing it costs nothing.
func TestAStoppedContainerMovesToTheNewerBuild(t *testing.T) {
	engine := newBuildEngine()
	m := managerFor(t, engine, oneTunnel())
	tun := reconciled(t, m)
	engine.Stop(context.Background(), "", 0)

	engine.tag = "sha256:new" // fetched by hand, or by the admin page
	if err := tun.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	creates, _, _, removes := engine.counts()
	if removes != 1 || creates != 2 {
		t.Fatalf("removes=%d creates=%d, want the container made again", removes, creates)
	}
	if engine.container != "sha256:new" {
		t.Fatalf("container runs %s, want the newer build", engine.container)
	}
}

// A running container holds a session. Reconciling it -- a server restart
// adopting it -- must not throw that away for a newer build.
func TestARunningContainerKeepsItsBuild(t *testing.T) {
	engine := newBuildEngine()
	m := managerFor(t, engine, oneTunnel())
	tun := reconciled(t, m)

	engine.tag = "sha256:new"
	if err := tun.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, _, _, removes := engine.counts(); removes != 0 {
		t.Fatalf("a running container was removed %d times", removes)
	}
}

// With pull_policy always, a restart asks the registry first, and only once.
func TestAlwaysFetchesBeforeARestart(t *testing.T) {
	engine := newBuildEngine()
	m := managerFor(t, engine, oneTunnel())
	tun, _ := m.Lookup("office")
	tun.pullPolicy = "always"
	if err := tun.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	engine.Stop(context.Background(), "", 0)
	engine.pulled = 0

	engine.next = "sha256:pushed"
	if err := tun.reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	if engine.pulled != 1 {
		t.Fatalf("pulled %d times, want once", engine.pulled)
	}
	if engine.container != "sha256:pushed" {
		t.Fatalf("container runs %s, want the build just pushed", engine.container)
	}
}

func TestUpdateImageReplacesARunningTunnel(t *testing.T) {
	engine := newBuildEngine()
	m := managerFor(t, engine, oneTunnel())
	tun := reconciled(t, m)
	tun.wanted.Store(true)

	engine.next = "sha256:pushed"
	got, err := m.UpdateImage(context.Background(), "office")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Changed || !got.Restarting {
		t.Fatalf("got %+v, want a change applied now", got)
	}
	if !tun.refresh.Load() {
		t.Fatal("the supervisor was not asked to replace the container")
	}
}

func TestUpdateImageWaitsForAStoppedTunnel(t *testing.T) {
	engine := newBuildEngine()
	m := managerFor(t, engine, oneTunnel())
	tun := reconciled(t, m)
	engine.Stop(context.Background(), "", 0)

	engine.next = "sha256:pushed"
	got, err := m.UpdateImage(context.Background(), "office")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Changed || got.Restarting || tun.refresh.Load() {
		t.Fatalf("got %+v refresh=%v, want it left for the next start", got, tun.refresh.Load())
	}
}

func TestUpdateImageSaysWhenAlreadyNewest(t *testing.T) {
	engine := newBuildEngine()
	m := managerFor(t, engine, oneTunnel())
	tun := reconciled(t, m)
	tun.wanted.Store(true)

	got, err := m.UpdateImage(context.Background(), "office")
	if err != nil {
		t.Fatal(err)
	}
	if got.Changed || got.Restarting || tun.refresh.Load() {
		t.Fatalf("got %+v, want nothing to do", got)
	}
}

func TestUpdateImageRespectsNever(t *testing.T) {
	engine := newBuildEngine()
	m := managerFor(t, engine, oneTunnel())
	tun, _ := m.Lookup("office")
	tun.pullPolicy = "never"
	if _, err := m.UpdateImage(context.Background(), "office"); err == nil || !strings.Contains(err.Error(), "never") {
		t.Fatalf("err = %v, want a refusal naming the policy", err)
	}
	if engine.pulled != 0 {
		t.Fatal("pulled despite pull_policy never")
	}
}

func TestSameImageIgnoresThePrefix(t *testing.T) {
	if !runtime.SameImage("sha256:abc", "abc") || runtime.SameImage("sha256:abc", "sha256:abd") {
		t.Fatal("SameImage")
	}
}
