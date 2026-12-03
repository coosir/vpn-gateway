package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestIsNotFoundRecognisesAbsence covers the wordings the engines use.
// Absence is a normal state here -- it is how the manager decides to create a
// container or fetch an image -- so treating one of these as a failure hides
// the explanation the manager would otherwise give.
func TestIsNotFoundRecognisesAbsence(t *testing.T) {
	absent := []string{
		"Error response from daemon: No such container: vpngw-office",
		"Error response from daemon: No such image: coosir/vg-mock:latest",
		"Error: no such object: vpngw-net-office",
		"Error response from daemon: network vpngw-net-lab not found",
		"Error: image not known",
	}
	for _, msg := range absent {
		if !isNotFound(errors.New(msg)) {
			t.Errorf("not recognised as absence: %q", msg)
		}
	}

	present := []string{
		"Cannot connect to the Docker daemon at unix:///var/run/docker.sock",
		"permission denied while trying to connect to the Docker daemon socket",
		"failed to fetch: no route to host",
	}
	for _, msg := range present {
		if isNotFound(errors.New(msg)) {
			t.Errorf("a real failure was mistaken for absence: %q", msg)
		}
	}
}

// The engine is stood in for by a script that records what it was asked.
func TestPortsArePublishedOnLoopbackUnlessTold(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "args")
	bin := filepath.Join(dir, "engine")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho \"$@\" > "+out+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	c := &CLI{bin: bin}
	if err := c.Create(context.Background(), Spec{Name: "n", Image: "i", Ports: []PortMap{
		{HostPort: 1, ContainerPort: 2},
		{HostIP: "0.0.0.0", HostPort: 3, ContainerPort: 4},
	}}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"-p 127.0.0.1:1:2", "-p 0.0.0.0:3:4"} {
		if !strings.Contains(string(got), want) {
			t.Errorf("args %q lack %q", got, want)
		}
	}
}
