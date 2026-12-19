package app

import (
	"myvpn/internal/model"
	"os"
	"path/filepath"
	"testing"
)

func TestUnreadableStateIsNeverReplaced(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app-state.json")
	for _, broken := range []string{"", "null", `{"settings":`, `{"settings":{"mode":"future-mode"},"profiles":[]}`} {
		if err := os.WriteFile(path, []byte(broken), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewStore(dir); err == nil {
			t.Fatal("damaged settings were accepted")
		}
		if b, err := os.ReadFile(path); err != nil || string(b) != broken {
			t.Fatal("damaged settings were overwritten")
		}
	}
}

func TestFailedProfileWritesRollback(t *testing.T) {
	s := &Store{path: filepath.Join(t.TempDir(), "missing", "state.json")}
	s.data.Profiles = []model.Profile{{ID: "first", Name: "saved"}}
	s.data.ActiveProfileID = "first"
	if s.UpsertProfile(model.Profile{ID: "first", Name: "draft"}, true) == nil || s.data.Profiles[0].Name != "saved" {
		t.Fatal("overwrote profile in memory")
	}
	if s.UpsertProfile(model.Profile{ID: "second"}, true) == nil || len(s.data.Profiles) != 1 || s.data.ActiveProfileID != "first" {
		t.Fatal("unsaved profile became active")
	}
	if s.DeleteProfile("first") == nil || len(s.data.Profiles) != 1 || s.data.ActiveProfileID != "first" {
		t.Fatal("lost active profile")
	}
}
