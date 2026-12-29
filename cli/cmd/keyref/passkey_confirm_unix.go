//go:build !windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// setConfirmProcessGroup runs the native dialog in its own process group and
// kills the whole group on cancellation so helper descendants cannot survive
// as orphans.
func setConfirmProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
}
