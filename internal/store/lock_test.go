package store

import (
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestLockSerializesReadModifyWrite(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	counter := filepath.Join(s.Dir, "counter")
	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Go(func() {
			unlock, err := s.Lock()
			if err != nil {
				errs <- err
				return
			}
			defer unlock()
			data, _ := os.ReadFile(counter)
			v, _ := strconv.Atoi(string(data))
			time.Sleep(time.Millisecond)
			errs <- writeFileAtomic(counter, []byte(strconv.Itoa(v+1)))
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(counter)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != strconv.Itoa(n) {
		t.Errorf("counter = %s, want %d (lost updates)", data, n)
	}
}

func TestLockBlocksUntilReleased(t *testing.T) {
	s := &Store{Dir: filepath.Join(t.TempDir(), "new")} // created by Lock
	unlock, err := s.Lock()
	if err != nil {
		t.Fatal(err)
	}
	acquired := make(chan struct{})
	go func() {
		unlock2, err := s.Lock()
		if err != nil {
			t.Error(err)
		} else {
			unlock2()
		}
		close(acquired)
	}()
	select {
	case <-acquired:
		t.Fatal("second Lock succeeded while the first was held")
	case <-time.After(100 * time.Millisecond):
	}
	unlock()
	select {
	case <-acquired:
	case <-time.After(5 * time.Second):
		t.Fatal("second Lock not acquired after release")
	}
}
