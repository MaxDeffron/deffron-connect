package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"

	"myvpn/internal/configgen"
	"myvpn/internal/dpi"
	"myvpn/internal/integrity"
	"myvpn/internal/model"
)

func TestTypedCorePolicy(t *testing.T) {
	settings := model.DefaultSettings()
	settings.ClashAPISecret = strings.Repeat("test", 8)
	settings.TunName = "foreign-adapter"
	valid := StartCoreRequest{
		Settings: settings,
		Nodes:    []model.Node{{Protocol: model.ProtoSOCKS, Tag: "sample", Server: "192.0.2.1", Port: 443}},
	}
	dir := filepath.Join(t.TempDir(), "private runtime")
	data, err := valid.build(dir)
	if err != nil {
		t.Fatal(err)
	}
	var cfg configgen.SingConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Log.Output != "" || cfg.Experimental.CacheFile.Path != filepath.Join(dir, "cache.db") ||
		cfg.Experimental.ClashAPI.ExternalController != fmt.Sprintf("127.0.0.1:%d", settings.ClashAPIPort) {
		t.Fatal("unexpected privileged output or API listener")
	}
	for _, inbound := range cfg.Inbounds {
		if inbound.Type == "tun" && inbound.InterfaceName != model.DefaultSettings().TunName ||
			inbound.Type != "tun" && inbound.Listen != "127.0.0.1" || inbound.SetSystemProxy {
			t.Fatalf("unexpected inbound %+v", inbound)
		}
	}
	for name, mutate := range map[string]func(*StartCoreRequest){
		"proxy only":      func(r *StartCoreRequest) { r.Settings.Mode = model.ModeSystemProxy },
		"privileged port": func(r *StartCoreRequest) { r.Settings.MixedPort = 80 },
		"unauthenticated": func(r *StartCoreRequest) { r.Settings.ClashAPISecret = "" },
		"DNS transport":   func(r *StartCoreRequest) { r.Settings.DirectDNS = "file://example.test/tmp" },
		"probe scheme":    func(r *StartCoreRequest) { r.Settings.LatencyTestURL = "file://example.test/a" },
		"plugin":          func(r *StartCoreRequest) { r.Nodes[0].Plugin = "test" },
	} {
		t.Run(name, func(t *testing.T) {
			in := valid
			in.Nodes = append([]model.Node(nil), valid.Nodes...)
			mutate(&in)
			if _, err := in.build(dir); err == nil {
				t.Fatal("unsafe settings accepted")
			}
		})
	}
}

func TestInvalidRequestsFailBeforeRunnerAccess(t *testing.T) {
	for _, raw := range []string{
		`{"command":"start","config_json":"e30="}`,
		`{"command":"start","core":{"cache_file_path":"C:/file"}}`,
		`{"command":"start","core":{"log_file_path":"C:/file"}}`,
		`{"command":"dpi/start","dpi":{"args":["--debug"]}}`,
		`{"command":"quit"}{}`,
	} {
		var buf bytes.Buffer
		buf.Write([]byte{0, 0, 0, byte(len(raw))})
		buf.WriteString(raw)
		if err := readFrame(&buf, new(request)); err == nil {
			t.Errorf("accepted unknown field or trailing value: %s", raw)
		}
	}
	if readFrame(bytes.NewReader([]byte{0xff, 0xff, 0xff, 0xff}), new(request)) == nil {
		t.Fatal("accepted invalid frame length")
	}
	daemon := &Daemon{}
	for _, req := range []request{
		{}, {Command: "start"}, {Command: "heal"}, {Command: "stop", DPI: &dpi.LaunchSpec{}},
		{Command: "dpi/start", DPI: &dpi.LaunchSpec{PresetID: "../foreign"}},
	} {
		if _, err := daemon.dispatch(t.Context(), req); err == nil {
			t.Errorf("accepted invalid request %+v", req)
		}
	}
}

func TestServiceIdentityRejectsOtherInstallations(t *testing.T) {
	id := installation{prefix: filepath.Join(t.TempDir(), "Deffron Connect Service-test-"), owner: "S-1-5-21-123-456-789-1001"}
	d := deployment{root: id.prefix + strings.Repeat("a", 24), owner: id.owner, hash: strings.Repeat("b", 64)}
	cfg := mgr.Config{DisplayName: WindowsDisplayName, ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, ServiceStartName: "LocalSystem", BinaryPathName: d.command()}
	if got, err := id.verify(cfg); err != nil || got != d {
		t.Fatalf("owned service not recognized: %+v %v", got, err)
	}
	if d.checkMarker() == nil {
		t.Fatal("missing ownership marker accepted")
	}
	if err := os.Mkdir(d.root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d.root, "installation.txt"), []byte(d.command()), 0600); err != nil {
		t.Fatal(err)
	}
	if err := d.checkMarker(); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{
		strings.Replace(d.command(), id.owner, "S-1-5-18", 1),
		strings.Replace(d.command(), id.prefix, id.prefix+"other-", 1),
		strings.Replace(d.command(), serviceBinary, "other.exe", 1),
		strings.ReplaceAll(d.command(), `"`, ""),
		d.command() + " extra",
		`"C:\Old Client\bin\myvpn-service.exe" run`,
	} {
		cfg.BinaryPathName = cmd
		if _, err := id.verify(cfg); !errors.Is(err, errOtherInstall) {
			t.Errorf("accepted foreign or ambiguous service command %q", cmd)
		}
	}
}

func TestStageFilesOnlyCopiesApprovedKit(t *testing.T) {
	src, dst := t.TempDir(), filepath.Join(t.TempDir(), "staged kit")
	groups := []integrity.Group{integrity.Core, integrity.Tunnel, integrity.DPI}
	approved := []string{serviceBinary}
	for _, g := range groups {
		approved = append(approved, integrity.Files(g)...)
	}
	forbidden := []string{"maintenance.exe", "ipc.token", "zapret/bin/other.exe", "zapret/bin/other.bin", "zapret/strategies/general (NEW).bat", "zapret/lists/list-general-user.txt"}
	for _, rel := range append(approved, forbidden...) {
		name := filepath.Join(src, rel)
		if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := stageFiles(src, dst, groups...); err != nil {
		t.Fatal(err)
	}
	for _, rel := range approved {
		if _, err := os.Stat(filepath.Join(dst, rel)); err != nil {
			t.Fatal(err)
		}
	}
	for _, rel := range forbidden {
		if _, err := os.Stat(filepath.Join(dst, rel)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("copied unexpected file %s", rel)
		}
	}
}

func TestPipeAndServiceACL(t *testing.T) {
	owner := "S-1-5-21-123-456-789-1001"
	for _, build := range []func(string) (*windows.SECURITY_DESCRIPTOR, error){pipeDescriptor, serviceDescriptor} {
		sd, err := build(owner)
		if err != nil {
			t.Fatal(err)
		}
		s := sd.String()
		if !strings.Contains(s, owner) || !strings.Contains(s, ";;;SY)") ||
			strings.Contains(s, ";;;IU)") || strings.Contains(s, ";;;WD)") || strings.Contains(s, ";;;AU)") {
			t.Fatalf("unexpected DACL %s", s)
		}
		if _, err := build(owner + ")(A;;GA;;;WD"); err == nil {
			t.Fatal("accepted malformed SID")
		}
	}
	if pipeClientAccess&windows.FILE_APPEND_DATA != 0 {
		t.Fatal("client could create server instances")
	}
}

// Use a private, temporary in-process pipe. No service registration, live
// endpoint, network, token file or real client configuration is accessed.
func TestSyntheticPipeRoundTrip(t *testing.T) {
	owner, err := currentSID()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := pipeDescriptor(owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, match := range []bool{false, true} {
		name := fmt.Sprintf(`\\.\pipe\DeffronConnect.Test.%d.%d`, os.Getpid(), time.Now().UnixNano())
		h, err := createPipe(name, sd, true)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			if err := windows.ConnectNamedPipe(h, nil); err != nil && err != windows.ERROR_PIPE_CONNECTED {
				windows.CloseHandle(h)
				done <- err
				return
			}
			f := os.NewFile(uintptr(h), name)
			defer f.Close()
			var req request
			err := readFrame(f, &req)
			if match && err == nil && req.Command == "status" {
				err = writeFrame(f, response{PID: 1234})
			}
			done <- err
		}()
		pid := uint32(os.Getpid())
		if !match {
			pid++
		}
		f, err := openPipe(ctx, name, pid)
		if !match {
			if err == nil {
				f.Close()
				t.Fatal("accepted unverified pipe owner")
			}
		} else {
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			stop := context.AfterFunc(ctx, func() { f.Close() })
			defer stop()
			if err := writeFrame(f, request{Command: "status"}); err != nil {
				t.Fatal(err)
			}
			var got response
			if err := readFrame(f, &got); err != nil || got.PID != 1234 {
				t.Fatalf("round trip failed %+v %v", got, err)
			}
		}
		select {
		case err := <-done:
			if match && err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("pipe server hung")
		}
	}
}

type fakeStartup struct{ cmd string }

func (k *fakeStartup) GetStringValue(string) (string, uint32, error) {
	if k.cmd == "" {
		return "", 0, registry.ErrNotExist
	}
	return k.cmd, registry.SZ, nil
}
func (k *fakeStartup) SetStringValue(_ string, v string) error { k.cmd = v; return nil }
func (k *fakeStartup) DeleteValue(string) error                { k.cmd = ""; return nil }

func TestStartupEntryOwnershipAndCancelledShutdown(t *testing.T) {
	k := &fakeStartup{}
	exe := `C:\Apps\Deffron Connect\DeffronConnect.exe`
	if err := setStartup(k, exe, true); err != nil {
		t.Fatal(err)
	}
	if err := setStartup(k, exe, false); err != nil || k.cmd != "" {
		t.Fatal("failed to remove owned startup")
	}
	for _, enabled := range []bool{false, true} {
		foreign := `"C:\Other\DeffronConnect.exe"`
		k.cmd = foreign
		if err := setStartup(k, exe, enabled); err == nil || k.cmd != foreign {
			t.Fatal("overwrote foreign startup entry")
		}
	}
	calls := 0
	cleanup := func() { calls++ }
	if result, ok := sessionMessage(wmQueryEndSession, 0, cleanup); result != 1 || !ok {
		t.Fatal("shutdown query was not accepted")
	}
	sessionMessage(wmEndSession, 0, cleanup)
	if calls != 0 {
		t.Fatal("cancelled session ran cleanup")
	}
	sessionMessage(wmEndSession, 1, cleanup)
	if calls != 1 {
		t.Fatal("confirmed session did not run cleanup")
	}
}

func TestConcurrentSyntheticPipeListener(t *testing.T) {
	owner, err := currentSID()
	if err != nil {
		t.Fatal(err)
	}
	// In this fixture the server and client run as the same unprivileged
	// test identity. Production grants server permissions only to SYSTEM.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;" + owner + ")")
	if err != nil {
		t.Fatal(err)
	}
	d := newDaemon(t.TempDir(), owner)
	name := fmt.Sprintf(`\\.\pipe\DeffronConnect.Test.%d.%d`, os.Getpid(), time.Now().UnixNano())
	if err := d.listenOn(name, sd); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	defer d.shutdown()
	testCall := func() error {
		f, err := openPipe(ctx, name, uint32(os.Getpid()))
		if err != nil {
			return err
		}
		defer f.Close()
		stop := context.AfterFunc(ctx, func() { f.Close() })
		defer stop()
		dry := true
		if err := writeFrame(f, request{Command: "heal", DryRun: &dry}); err != nil {
			return err
		}
		var got response
		if err := readFrame(f, &got); err != nil {
			return err
		}
		if got.Heal == nil || !got.Heal.DryRun {
			return fmt.Errorf("unexpected result %+v", got)
		}
		return nil
	}
	results := make(chan error, 12)
	for range cap(results) {
		go func() { results <- testCall() }()
	}
	for range cap(results) {
		select {
		case err := <-results:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("listener hung")
		}
	}
	d.cancel()
	select {
	case <-d.quitCh:
	case <-ctx.Done():
		t.Fatal("pending accept did not stop")
	}
}

func TestServiceManagementRights(t *testing.T) {
	for _, op := range []string{"set-auto", "set-manual", "install", "install-auto", "uninstall"} {
		rights := managementAccess(op)
		if rights == 0 || rights&windows.WRITE_OWNER != 0 ||
			(rights&windows.DELETE != 0) != (op == "uninstall") ||
			(rights&windows.WRITE_DAC != 0) != strings.HasPrefix(op, "install") ||
			strings.HasPrefix(op, "set-") && rights&(windows.SERVICE_STOP|windows.SERVICE_START) != 0 {
			t.Errorf("%s requested %#x", op, rights)
		}
	}
	if managementAccess("unknown") != 0 {
		t.Fatal("unknown operation has rights")
	}
}

func TestMismatchedHelperBeforeSCMOrElevation(t *testing.T) {
	dir := t.TempDir()
	client := NewClient(filepath.Join(dir, "data"))
	if err := os.MkdirAll(filepath.Dir(client.serviceExe), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(client.serviceExe, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	var failure *integrity.Failure
	err := client.EnsureReady(t.Context(), client.serviceExe, false)
	if !errors.As(err, &failure) || failure.Group != integrity.Service {
		t.Fatalf("unexpected helper check: %v", err)
	}
	if _, err := holdHelper(filepath.Join(dir, "another.exe")); !errors.Is(err, errOtherInstall) {
		t.Fatal(err)
	}
}

func TestAbsentProtectedKitNamesServiceWithoutLeakingInstallPath(t *testing.T) {
	root := t.TempDir()
	d := newDaemon(root, "fixture")
	defer d.cancel()
	_, err := d.dispatch(t.Context(), request{Command: "dpi/start", DPI: &dpi.LaunchSpec{PresetID: "general"}})
	var f *integrity.Failure
	if !errors.As(err, &f) || f.Group != integrity.DPI || !strings.Contains(err.Error(), "установленной службы") || strings.Contains(err.Error(), root) {
		t.Fatalf("service failure: %v", err)
	}
}
