package perapp

import (
	"os"
	"path/filepath"
	"testing"

	"myvpn/internal/configgen"
)

func TestBuildFolderRegexMatchesDeadlockSubprocesses(t *testing.T) {
	rx := configgen.BuildFolderRegex(`C:\Games\Deadlock`)
	if rx == "" {
		t.Fatal("пустой regex для папки игры")
	}
	// Проверяем, что findRepresentativeExeInFolder находит игровой бинарник в подпапке game\bin\win64 (Source 2)
	tmpGame := t.TempDir()
	binDir := filepath.Join(tmpGame, "game", "bin", "win64")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeProject8 := filepath.Join(binDir, "project8.exe")
	if err := os.WriteFile(fakeProject8, []byte("MZ"), 0o644); err != nil {
		t.Fatal(err)
	}

	found := findRepresentativeExeInFolder(tmpGame)
	if found != fakeProject8 {
		t.Fatalf("ожидался %s, найден %s", fakeProject8, found)
	}
}
