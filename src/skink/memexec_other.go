//go:build !linux

package skink

import (
	"fmt"
	"os"
	"os/exec"
)

// ExecFromMemory is the non-Linux fallback: writes to a temp file, executes, then deletes.
// On Windows this is NOT true disk-less execution (Linux uses memfd_create + fexecve).
// Uses os.CreateTemp with a random name to avoid predictable paths.
func ExecFromMemory(data []byte, args []string) error {
	tmpFile, err := os.CreateTemp("", "skink_exec_*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()

	if _, err := tmpFile.Write(data); err != nil {
		tmpFile.Close()
		os.Remove(tmpPath)
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("close temp file: %w", err)
	}

	if err := os.Chmod(tmpPath, 0700); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("chmod temp file: %w", err)
	}
	defer os.Remove(tmpPath)

	cmdArgs := args
	if len(cmdArgs) == 0 {
		cmdArgs = []string{tmpPath}
	} else {
		cmdArgs = append([]string{tmpPath}, cmdArgs...)
	}

	cmd := exec.Command(tmpPath, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	return cmd.Run()
}
