package store

import (
	"os"
	"strings"
	"testing"
)

func TestParseConfig(t *testing.T) {
	cfg, err := ParseConfig([]byte("# comment\ncontexts:\n  - {name: a, address: x, auth: {method: token}}\n"))
	if err != nil || len(cfg.Contexts) != 1 || cfg.Contexts[0].Name != "a" {
		t.Fatalf("ParseConfig = %+v, %v", cfg, err)
	}
	for _, empty := range []string{"", "# nothing\n", "contexts:\n"} {
		if cfg, err := ParseConfig([]byte(empty)); err != nil || len(cfg.Contexts) != 0 {
			t.Errorf("ParseConfig(%q) = %+v, %v", empty, cfg, err)
		}
	}
	for name, yml := range map[string]string{
		"yaml":      "contexts: [\n",
		"duplicate": "contexts:\n- {name: a, address: x, auth: {method: token}}\n- {name: a, address: y, auth: {method: token}}\n",
		"edit":      "contexts:\n- {name: edit, address: x, auth: {method: token}}\n",
		"method":    "contexts:\n- {name: a, address: x}\n",
	} {
		if _, err := ParseConfig([]byte(yml)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestLoadConfigErrorsNamePath(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	if cfg, err := s.LoadConfig(); err != nil || len(cfg.Contexts) != 0 {
		t.Fatalf("missing config: %+v, %v", cfg, err)
	}
	for _, yml := range []string{"contexts: [\n", "contexts:\n- {name: a, auth: {method: token}}\n"} {
		os.WriteFile(s.ConfigPath(), []byte(yml), 0o600)
		if _, err := s.LoadConfig(); err == nil || !strings.HasPrefix(err.Error(), s.ConfigPath()+": ") {
			t.Errorf("LoadConfig(%q) err = %v, want it prefixed with the path", yml, err)
		}
	}
}

func TestSaveConfigDataKeepsBytes(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	data := []byte("# keep me\ncontexts: []\n")
	if err := s.SaveConfigData(data); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(s.ConfigPath())
	if err != nil || string(got) != string(data) {
		t.Fatalf("config.yaml = %q, %v", got, err)
	}
	if info, _ := os.Stat(s.ConfigPath()); info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", info.Mode().Perm())
	}
}
