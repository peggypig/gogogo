// Package daemon re-executes the current binary as a detached background
// process. It intentionally does not implement PID files or service
// supervision; systemd, launchd, or a Windows service is the right choice for
// long-lived production deployments.
package daemon

import (
	"fmt"
	"io"
	"os"
	"os/exec"
)

const childEnv = "GOGOGO_DAEMON_CHILD"

// IsChild reports whether the current process is the re-executed background
// child. The child keeps its -d flag but must not detach again.
func IsChild() bool {
	return os.Getenv(childEnv) == "1"
}

// Start re-executes the current binary with args and returns after the child
// has started. stdin is detached from the terminal; stdout and stderr are
// inherited so startup errors and explicitly enabled logs remain visible (and
// can be redirected by the caller). The child is placed in its own session on
// Unix and a detached process group on Windows.
func Start(args []string, stdout io.Writer) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate executable: %w", err)
	}
	cmd := exec.Command(exe, args...)
	cmd.Env = append(os.Environ(), childEnv+"=1")
	cmd.Stdin = nil
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = sysProcAttr()
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start background process: %w", err)
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	if _, err := fmt.Fprintf(stdout, "started in background (pid %d)\n", pid); err != nil {
		return fmt.Errorf("report background process: %w", err)
	}
	return nil
}
