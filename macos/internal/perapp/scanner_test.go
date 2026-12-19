package perapp

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"myvpn/internal/configgen"
)

func TestExcludeDeffronFromAppPicker(t *testing.T) {
	for _, name := range []string{"deffron connect.app", "deffronconnect.app", "deffron vpn.app", "deffronvpn.app"} {
		if !isOurMacAppName(name) {
			t.Errorf("client must be excluded from its app picker: %s", name)
		}
	}
}

func TestMacAppBundleRegexCoversMainBinaryAndHelpers(t *testing.T) {
	root, ok := configgen.DetectMacAppBundleRoot("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
	if !ok || root != "/Applications/Google Chrome.app" {
		t.Fatalf("ожидался корень бандла /Applications/Google Chrome.app, получено %q (ok=%v)", root, ok)
	}

	rxStr := configgen.BuildFolderRegex(root)
	re, err := regexp.Compile(rxStr)
	if err != nil {
		t.Fatalf("некорректный regex %q: %v", rxStr, err)
	}

	mustMatch := []string{
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper (Alerts).app/Contents/MacOS/Google Chrome Helper",
	}
	for _, p := range mustMatch {
		if !re.MatchString(p) {
			t.Errorf("regex %q должен покрывать подпроцесс бандла %q", rxStr, p)
		}
	}
	if re.MatchString("/Applications/Safari.app/Contents/MacOS/Safari") {
		t.Errorf("regex %q не должен задевать Safari.app", rxStr)
	}
}

func TestReadExeDisplayNameParsesMacInfoPlist(t *testing.T) {
	tmp := t.TempDir()
	bundle := filepath.Join(tmp, "Yandex Telemost.app")
	contents := filepath.Join(bundle, "Contents")
	if err := os.MkdirAll(contents, 0o755); err != nil {
		t.Fatal(err)
	}
	plist := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>CFBundleName</key>
	<string>Telemost</string>
	<key>CFBundleDisplayName</key>
	<string>Яндекс Телемост</string>
</dict>
</plist>`
	if err := os.WriteFile(filepath.Join(contents, "Info.plist"), []byte(plist), 0o644); err != nil {
		t.Fatal(err)
	}

	got := ReadExeDisplayName(bundle)
	if got != "Яндекс Телемост" {
		t.Fatalf("ожидалось имя из CFBundleDisplayName 'Яндекс Телемост', получено %q", got)
	}
}
