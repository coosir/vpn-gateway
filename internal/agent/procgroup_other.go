//go:build !unix

package agent

import "os/exec"

func ownGroup(*exec.Cmd) {}
func endGroup(int)       {}
