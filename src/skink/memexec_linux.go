//go:build linux

package skink

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// memfdCreate creates an anonymous file in memory backed by RAM (Linux-specific).
// The returned file descriptor has MFD_CLOEXEC set so it is not leaked to children.
func memfdCreate() (int, error) {
	fd, err := unix.MemfdCreate("ld-linux.so.2", unix.MFD_CLOEXEC)
	if err != nil {
		return -1, fmt.Errorf("memfd_create: %w", err)
	}
	return fd, nil
}

// fexecve executes the binary referenced by fd, replacing the current process.
// Linux's fexecve is implemented via the execveat syscall with AT_EMPTY_PATH.
func fexecve(fd int, args []string, env []string) error {
	// execveat requires a pointer to an empty (NUL-terminated) pathname
	empty, err := unix.BytePtrFromString("")
	if err != nil {
		return err
	}
	argv, err := syscall.SlicePtrFromStrings(args)
	if err != nil {
		return fmt.Errorf("fexecve argv: %w", err)
	}
	envv, err := syscall.SlicePtrFromStrings(env)
	if err != nil {
		return fmt.Errorf("fexecve envp: %w", err)
	}
	_, _, errno := unix.Syscall6(
		unix.SYS_EXECVEAT,
		uintptr(fd),
		uintptr(unsafe.Pointer(empty)),
		uintptr(unsafe.Pointer(&argv[0])),
		uintptr(unsafe.Pointer(&envv[0])),
		unix.AT_EMPTY_PATH,
		0,
	)
	if errno != 0 {
		return fmt.Errorf("fexecve: %w", errno)
	}
	return nil
}

// ExecFromMemory loads binary data into an anonymous memory file and executes it.
// On Linux, uses memfd_create + fexecve for true disk-less execution.
// args[0] becomes argv[0] for the executed process. If empty, defaults to "memexec".
// The child process inherits the parent's environment.
func ExecFromMemory(data []byte, args []string) error {
	fd, err := memfdCreate()
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	// Write the binary data to the memfd
	if _, err := unix.Write(fd, data); err != nil {
		return fmt.Errorf("write to memfd: %w", err)
	}

	// Set up argv
	if len(args) == 0 {
		args = []string{"memexec"}
	}

	// fexecve replaces the current process with the binary from the fd
	return fexecve(fd, args, os.Environ())
}
