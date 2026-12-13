//go:build !unix && !windows

package store

import "os"

// Platforms without file locking run unlocked.
func lockFile(*os.File) error   { return nil }
func unlockFile(*os.File) error { return nil }
