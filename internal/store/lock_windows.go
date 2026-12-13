//go:build windows

package store

import (
	"os"

	"golang.org/x/sys/windows"
)

// Lock the first byte; the lock file is empty, but Windows allows locking
// beyond the end of a file.
func lockFile(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &windows.Overlapped{})
}

func unlockFile(f *os.File) error {
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &windows.Overlapped{})
}
