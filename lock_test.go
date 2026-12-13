package main

import (
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/moexx399/vaultctx/internal/store"
)

func TestConcurrentAddKeepsEveryContext(t *testing.T) {
	a := &app{st: &store.Store{Dir: t.TempDir()}, out: io.Discard, errw: io.Discard, now: time.Now}
	const n = 20
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			name := fmt.Sprintf("ctx%d", i)
			if err := a.add([]string{name, "--address", "https://" + name}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	cfg, err := a.st.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Contexts) != n {
		t.Errorf("got %d contexts, want %d (lost updates): %v", len(cfg.Contexts), n, cfg.Names())
	}
}
