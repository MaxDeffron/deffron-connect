package sim

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestExplicitCoreMustBeChecked(t *testing.T) {
	if _, err := LoadSingBoxFromJSON([]byte("{}"), filepath.Join(t.TempDir(), "missing-core")); !errors.Is(err, ErrCheckUnavailable) {
		t.Fatalf("invalid validation result: %v", err)
	}
}
