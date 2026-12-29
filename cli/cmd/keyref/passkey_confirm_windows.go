//go:build windows

package main

import "os/exec"

func setConfirmProcessGroup(cmd *exec.Cmd) {}
