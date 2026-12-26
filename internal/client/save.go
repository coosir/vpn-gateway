package client

import (
	"fmt"
	"os"
	"path/filepath"
)

// writeAtomically replaces path in one step, so an interrupted write cannot
// leave a client with a half-written configuration and no way to start.
func writeAtomically(path string, content []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("prepare %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".vpn-gateway-*.yaml")
	if err != nil {
		return fmt.Errorf("create a temporary file next to the configuration: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	// Match the mode of the file being replaced; the configuration names a
	// bundle full of tunnel passwords.
	mode := os.FileMode(0o600)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := preserveOwner(tmp, path); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return fmt.Errorf("write the configuration: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
