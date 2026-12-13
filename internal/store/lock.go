package store

import (
	"os"
	"path/filepath"
)

// Lock takes an exclusive advisory lock on the store, blocking until it is
// available, and returns a function that releases it. Hold it around
// read-modify-write of config.yaml, state.yaml or the token cache so
// concurrent vaultctx processes do not lose each other's updates. It is not
// reentrant: do not call Lock again before releasing it.
func (s *Store) Lock() (unlock func(), err error) {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(s.Dir, ".lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		f.Close()
		return nil, err
	}
	return func() {
		unlockFile(f)
		f.Close()
	}, nil
}
