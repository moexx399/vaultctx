package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// If config.yaml changes while the editor is open (another vaultctx ran
// add, rename, ...), edit must not overwrite it, and must keep the edits.
func TestEditRefusesToClobberConcurrentChange(t *testing.T) {
	f := newEditFixture(t)
	f.writeConfig(editValid2)
	concurrent := editValid2 + "  - name: other\n    address: http://other:8200\n    auth: {method: token}\n"
	if err := os.WriteFile(filepath.Join(f.dir, "concurrent.yaml"), []byte(concurrent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "edit1.yaml"), []byte(editValid), 0o600); err != nil {
		t.Fatal(err)
	}
	editor := filepath.Join(f.dir, "racing-editor")
	script := "#!/bin/sh\nfor x; do :; done\ncp '" + filepath.Join(f.dir, "edit1.yaml") + "' \"$x\"\ncp '" +
		filepath.Join(f.dir, "concurrent.yaml") + "' '" + f.a.st.ConfigPath() + "'\n"
	if err := os.WriteFile(editor, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EDITOR", editor)

	err := f.run()
	if err == nil || !strings.Contains(err.Error(), "changed while you were editing") {
		t.Fatalf("edit = %v, want concurrent-change error", err)
	}
	if got := f.config(); got != concurrent {
		t.Errorf("config.yaml = %q, want the concurrent change kept", got)
	}
	kept := strings.TrimSpace(err.Error()[strings.LastIndex(err.Error(), " in ")+4:])
	kept = strings.TrimSuffix(kept, ")")
	if b, rerr := os.ReadFile(kept); rerr != nil || string(b) != editValid {
		t.Errorf("edited copy %s = %q, %v; want the user's edits kept", kept, b, rerr)
	}
}
