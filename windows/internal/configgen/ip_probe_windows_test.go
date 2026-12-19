package configgen

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"myvpn/internal/model"
)

// Run the actual Windows process matcher and HTTP CONNECT routing on loopback.
// Both exits are local test servers. No TUN, public DNS, or external connection.
func TestDashboardProxyRoute(t *testing.T) {
	for _, dashboard := range []bool{true, false} {
		t.Run(fmt.Sprintf("dashboard=%v", dashboard), func(t *testing.T) { checkDashboardProxyRoute(t, dashboard) })
	}
}

func checkDashboardProxyRoute(t *testing.T, dashboard bool) {
	type hit struct{ route, host string }
	calls := make(chan hit, 8)
	var exits []map[string]any
	for _, tag := range []string{TagDirect, TagProxySelect} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls <- hit{tag, r.Host}
			w.WriteHeader(http.StatusBadGateway)
		}))
		defer srv.Close()
		exits = append(exits, map[string]any{"type": "http", "tag": tag, "server": "127.0.0.1", "server_port": srv.Listener.Addr().(*net.TCPAddr).Port})
	}
	socket, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := socket.Addr().(*net.TCPAddr).Port
	socket.Close()
	s := model.DefaultSettings()
	s.Mode = model.ModeSystemProxy
	s.PerApp.Mode = model.PerAppWhitelist
	s.MixedPort = uint16(port)
	cfg, err := BuildStruct(BuildInput{Settings: s, Nodes: sampleNodes()})
	if err != nil {
		t.Fatal(err)
	}
	// Limit the test process to this loopback proxy, with both possible routes
	// terminating in our stubs. Preserve the generated rules and their order.
	if len(cfg.Inbounds) != 1 || cfg.Inbounds[0].Type != "mixed" || cfg.Inbounds[0].Listen != "127.0.0.1" || cfg.Inbounds[0].SetSystemProxy {
		t.Fatal("not an isolated loopback proxy")
	}
	cfg.Log = &LogConfig{Disabled: true}
	cfg.DNS = nil
	cfg.Route.DefaultDomainResolver = nil
	cfg.Experimental = nil
	cfg.Outbounds = exits
	cfg.Endpoints = nil
	// Run under the test process name in place of the UI executable.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for i := range cfg.Route.Rules {
		r := &cfg.Route.Rules[i]
		if dashboard && slices.Contains(r.ProcessName, "myvpn.exe") {
			r.ProcessName = append(r.ProcessName, filepath.Base(exe))
		}
	}
	runLoopbackCore(t, cfg)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	want := TagDirect
	if dashboard {
		want = TagProxySelect
	}
	for _, c := range []hit{
		{want, "ipwho.is:443"},
		{want, "api.ipify.org:443"},
		{want, "ident.me:443"},
		{TagDirect, "other.ipwho.is:443"},
		{TagDirect, "ipwho.is:8443"},
	} {
		var conn net.Conn
		for n := 0; n < 50; n++ {
			conn, err = net.DialTimeout("tcp4", addr, 100*time.Millisecond)
			if err == nil {
				break
			}
			time.Sleep(40 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		_, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", c.host, c.host)
		if err != nil {
			conn.Close()
			t.Fatal(err)
		}
		select {
		case got := <-calls:
			conn.Close()
			if c != got {
				t.Errorf("CONNECT %s used %s, want %s", got.host, got.route, c.route)
			}
		case <-time.After(2 * time.Second):
			conn.Close()
			t.Fatalf("no local exit saw %s", c.host)
		}
	}
}

func runLoopbackCore(t *testing.T, cfg any) {
	t.Helper()
	core, err := filepath.Abs("../../bin/sing-box.exe")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(core); os.IsNotExist(err) {
		t.Skip("requires the Windows sing-box binary")
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	t.Cleanup(cancel)
	var cmd *exec.Cmd
	var logs bytes.Buffer
	dir := t.TempDir()
	if err := launchTestCore(ctx, func() error {
		cmd = exec.CommandContext(ctx, core, "run", "-c", "stdin", "-D", dir)
		cmd.Stdout = &logs
		cmd.Stderr = &logs
		cmd.Stdin = bytes.NewReader(data)
		return cmd.Start()
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
		if t.Failed() {
			t.Log(logs.String())
		}
	})
}
