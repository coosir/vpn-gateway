package client

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
)

// DefaultServiceListen is where the background service serves its interface
// unless the configuration names somewhere else. It is fixed, rather than a
// port of the service's choosing, so the desktop application can find it
// again even when the link file has gone missing.
const DefaultServiceListen = "127.0.0.1:8645"

// ServiceLinkPath is where the background service publishes the link to its
// interface, token included, for the desktop application to read: beside the
// configuration, in a directory that belongs to the person whose
// configuration it is.
func ServiceLinkPath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "service-link")
}

// PrepareServiceConfig makes the configuration at path one the background
// service can run and be reached through, creating it if there is none yet.
//
// The service owns the network: it is the only thing that runs the client.
// The desktop application drives it through the interface it serves, so the
// configuration has to turn that interface on, put it where the application
// will look, and give the link file to the person who will read it -- the
// service runs as root or SYSTEM, and a file it writes is otherwise one the
// desktop session cannot open.
//
// What someone already chose is kept: a listen address, a link file or an
// owner written into the file by hand are what they meant. Everything else in
// the file is left exactly as it was, comments included.
func PrepareServiceConfig(path string) (*Config, error) {
	cfg, err := LoadConfig(path)
	fresh := false
	switch {
	case err == nil:
	case errors.Is(err, fs.ErrNotExist):
		// A first run: nothing has been imported yet, and the service still
		// needs something it can start with. It starts as an ordinary proxy
		// client and takes a bundle through its interface later.
		cfg = defaultConfig(filepath.Join(filepath.Dir(path), "client.json"))
		fresh = true
	default:
		return nil, err
	}

	cfg.UI.Enabled = true
	if cfg.UI.Listen == "" {
		cfg.UI.Listen = DefaultServiceListen
	}
	if cfg.UI.LinkFile == "" {
		cfg.UI.LinkFile = ServiceLinkPath(path)
	}
	if cfg.UI.LinkOwner == "" {
		if u, err := user.Current(); err == nil {
			cfg.UI.LinkOwner = u.Username
		}
	}

	if fresh {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return nil, fmt.Errorf("create the configuration directory: %w", err)
		}
		if err := writeInitialConfig(path, cfg); err != nil {
			return nil, err
		}
	} else if err := SaveSettings(path, cfg); err != nil {
		return nil, err
	}

	// What the service will read is what was just written, so read it back
	// the way the service will: a file it would refuse to start with is
	// better found out here than as a service that never comes up.
	return LoadConfig(path)
}
