//go:build !windows

package daemon

import "syscall"

// sysProcAttr detaches the child from the controlling terminal and creates a
// new session so it survives shell exit and SIGHUP.
func sysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setsid: true}
}
