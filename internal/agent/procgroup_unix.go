//go:build unix

package agent

import (
	"os/exec"
	"syscall"
)

// ownGroup starts the child as the leader of a process group of its own, so
// whatever it leaves running can be found and ended with it.
func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// endGroup kills what is left of the child's process group.
func endGroup(pid int) {
	_ = syscall.Kill(-pid, syscall.SIGKILL)
}
