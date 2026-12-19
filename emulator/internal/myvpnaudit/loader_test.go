package myvpnaudit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"net-dpi-emulator/internal/sim"
)

const auditConfig = `{
  "dns": {"final": "dns-remote"},
  "inbounds": [{"type":"tun","tag":"tun-in","address":["172.20.0.1/30"]}],
  "route": {"final":"proxy-select"}
}`

const auditState = `{"settings":{"mode":"tun","dpi":{
  "enabled":true,"preset":"general","game_filter":"all","ipset_mode":"loaded",
  "enable_games":false,"enable_discord":true,"enable_youtube":false,"enable_web":true
}}}`

func writeFixture(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func launchRecord() RecordedLaunch {
	return RecordedLaunch{
		PresetID: "general", GameFilter: "off", IPSetMode: "loaded", PhysicalIfIdx: 11,
		EnableDiscord: true, EnableWeb: true,
		Args: []string{"--wf-iface=11", "--wf-tcp=443", "--filter-tcp=443", "--dpi-desync=fake"},
	}
}

func snapshotFixture(t *testing.T, state, launch string, host sim.HostEnv) (*Snapshot, error) {
	t.Helper()
	dir := t.TempDir()
	if state != "" {
		writeFixture(t, filepath.Join(dir, "state.json"), state)
	}
	if launch != "" {
		writeFixture(t, filepath.Join(dir, "launch.json"), launch)
	}
	writeFixture(t, filepath.Join(dir, "config.json"), auditConfig)
	writeFixture(t, filepath.Join(dir, "list.txt"), "example.org\n")
	return LoadFromPaths(filepath.Join(dir, "state.json"), filepath.Join(dir, "config.json"),
		filepath.Join(dir, "launch.json"), dir, dir, "", host)
}

func TestDisabledDPIIgnoresStaleLaunch(t *testing.T) {
	for _, launch := range []string{"", "{", `{"args":["--wf-tcp=443"]}`} {
		st := strings.Replace(auditState, `"enabled":true`, `"enabled":false`, 1)
		snap, err := snapshotFixture(t, st, launch, sim.DefaultUserPCTopology())
		if err != nil || snap.Winws == nil || snap.Winws.Enabled || snap.DiscordInDPI || snap.WebInDPI || len(snap.Issues) != 0 {
			t.Fatalf("disabled DPI: snapshot=%+v err=%v", snap, err)
		}
	}
}

func TestRejectUnavailableOrInvalidSnapshot(t *testing.T) {
	for _, state := range []string{"", "{", "null", "{}", `{"settings":{"dpi":{}}}`, `{"settings":{"dpi":{"enabled":null}}}`} {
		if _, err := snapshotFixture(t, state, "", sim.DefaultUserPCTopology()); err == nil {
			t.Fatalf("accepted invalid state %q", state)
		}
	}
	for _, launch := range []string{"", "{", "null", "{}", `{"args":[]}`, `{"args":["--new"]}`} {
		if _, err := snapshotFixture(t, auditState, launch, sim.DefaultUserPCTopology()); err == nil {
			t.Fatalf("accepted invalid launch %q", launch)
		}
	}
}

func TestLaunchMustMatchStateAndArguments(t *testing.T) {
	tests := map[string]func(*RecordedLaunch){
		"preset":              func(r *RecordedLaunch) { r.PresetID = "stale" },
		"game_filter":         func(r *RecordedLaunch) { r.GameFilter = "all" },
		"ipset_mode":          func(r *RecordedLaunch) { r.IPSetMode = "none" },
		"youtube":             func(r *RecordedLaunch) { r.EnableYouTube = true },
		"web":                 func(r *RecordedLaunch) { r.EnableWeb = false },
		"discord":             func(r *RecordedLaunch) { r.EnableDiscord = false },
		"games":               func(r *RecordedLaunch) { r.EnableGames = true },
		"interface":           func(r *RecordedLaunch) { r.PhysicalIfIdx = 13 },
		"missing filter":      func(r *RecordedLaunch) { r.Args = r.Args[1:] },
		"malformed interface": func(r *RecordedLaunch) { r.Args[0] = "--wf-iface=oops" },
		"empty args":          func(r *RecordedLaunch) { r.Args = nil },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			rec := launchRecord()
			mutate(&rec)
			b, _ := json.Marshal(rec)
			if _, err := snapshotFixture(t, auditState, string(b), sim.DefaultUserPCTopology()); err == nil {
				t.Fatalf("accepted inconsistent launch")
			}
		})
	}
}

func TestAdapterMustNotBeSilentlyRepaired(t *testing.T) {
	for _, tt := range []struct {
		name        string
		host, index int
		filter      string
		want        int
		issue       string
	}{
		{"unbound", 0, 0, "", 11, "DPI_UNBOUND_INTERFACE"},
		{"virtual", 0, 42, "--wf-iface=42", 11, "DPI_VIRTUAL_INTERFACE"},
		{"tap", 0, 24, "--wf-iface=24", 11, "DPI_VIRTUAL_INTERFACE"},
		{"forced mismatch", 11, 9, "--wf-iface=9", 11, "DPI_INTERFACE_MISMATCH"},
		{"auto", 0, 9, "--wf-iface=9", 9, ""},
		{"expected", 11, 11, "--wf-iface=11", 11, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rec := launchRecord()
			rec.PhysicalIfIdx = tt.index
			rec.Args[0] = tt.filter
			if tt.filter == "" {
				rec.Args = rec.Args[1:]
			}
			rec.Args = append(rec.Args, `--hostlist=Z:\original\lists\list.txt`)
			b, _ := json.Marshal(rec)
			host := sim.DefaultUserPCTopology()
			host.PhysicalIfIdx = tt.host
			snap, err := snapshotFixture(t, auditState, string(b), host)
			if err != nil {
				t.Fatal(err)
			}
			if snap.PhysicalIfIdx != tt.want || snap.Winws.FilterIfIdx != tt.index || !snap.Winws.Enabled {
				t.Fatalf("host=%d filter=%d", snap.PhysicalIfIdx, snap.Winws.FilterIfIdx)
			}
			if got, _, _ := strings.Cut(strings.Join(snap.Issues, "|"), ":"); got != tt.issue {
				t.Fatalf("issues=%v want %q", snap.Issues, tt.issue)
			}
			if prof := snap.Winws.MatchDesyncProfile("tcp", "198.51.100.1", 443, "example.org", "tls"); prof == nil {
				t.Fatalf("snapshot-local list did not load")
			}
		})
	}
}

func TestStaticScanUsesMetadataOnly(t *testing.T) {
	dir := t.TempDir()
	strategies := filepath.Join(dir, "strategies")
	if err := os.Mkdir(strategies, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(strategies, "sample.bat")
	writeFixture(t, file, `winws.exe --wf-tcp=443 --filter-tcp=443 --hostlist="%LISTS%missing.txt" --dpi-desync=fake --dpi-desync-fooling=ts`)
	reports, err := ScanAllStrategies(dir)
	if err != nil || len(reports) != 1 || !reports[0].UsesFoolingTS {
		t.Fatalf("scan=%+v err=%v", reports, err)
	}
	writeFixture(t, file, "rem no command")
	if _, err := ScanAllStrategies(dir); err == nil {
		t.Fatal("invalid strategy missing from scan without reporting an error")
	}
}
