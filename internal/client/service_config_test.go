package client

import (
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

// A first run has no configuration at all, and installing the service is the
// first thing it does. The service needs a file it can start with, serving
// an interface the application can find.
func TestAServiceCanBePreparedBeforeAnythingIsConfigured(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vpn-gateway", "client.yaml")

	cfg, err := PrepareServiceConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("no configuration was written: %v", err)
	}
	if !cfg.UI.Enabled {
		t.Error("the service would run without an interface")
	}
	if cfg.UI.Listen != DefaultServiceListen {
		t.Errorf("ui.listen = %q, want %q", cfg.UI.Listen, DefaultServiceListen)
	}
	if want := ServiceLinkPath(path); cfg.UI.LinkFile != want {
		t.Errorf("ui.link_file = %q, want %q", cfg.UI.LinkFile, want)
	}
	// With nothing imported it is an ordinary proxy client, which is still
	// something to run.
	if !cfg.Proxy.Enabled {
		t.Error("a fresh configuration takes no traffic")
	}
}

// Root writes the link file, and a file owned by root is one the desktop
// session cannot read.
func TestTheLinkFileGoesToWhoeverPreparedTheService(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Skip("no current user:", err)
	}
	cfg, err := PrepareServiceConfig(filepath.Join(t.TempDir(), "client.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UI.LinkOwner != me.Username {
		t.Errorf("ui.link_owner = %q, want %q", cfg.UI.LinkOwner, me.Username)
	}
}

// An operator who named a path, an address or an owner in the file meant it,
// and a comment someone wrote is still there afterwards.
func TestPreparingTheServiceKeepsWhatWasChosen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.yaml")
	written := `# my notes about this machine
ui:
  listen: 127.0.0.1:9999
  link_file: /tmp/somewhere-else
  link_owner: someone
proxy:
  enabled: true
  listen: 127.0.0.1:1081
`
	if err := os.WriteFile(path, []byte(written), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := PrepareServiceConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.UI.Enabled {
		t.Error("the interface was not turned on")
	}
	if cfg.UI.Listen != "127.0.0.1:9999" || cfg.UI.LinkFile != "/tmp/somewhere-else" || cfg.UI.LinkOwner != "someone" {
		t.Errorf("a chosen setting was replaced: %+v", cfg.UI)
	}
	if cfg.Proxy.Listen != "127.0.0.1:1081" {
		t.Errorf("preparing the service changed the proxy: %q", cfg.Proxy.Listen)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "# my notes about this machine") {
		t.Errorf("the comment was lost:\n%s", raw)
	}
}

// A file the service could not start with is reported here, not left to a
// service that restarts in a loop.
func TestABrokenConfigurationIsNotPreparedOver(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.yaml")
	if err := os.WriteFile(path, []byte("not_a_setting: [\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareServiceConfig(path); err == nil {
		t.Fatal("a configuration that does not parse was accepted")
	}
	raw, _ := os.ReadFile(path)
	if string(raw) != "not_a_setting: [\n" {
		t.Errorf("the broken file was rewritten:\n%s", raw)
	}
}
