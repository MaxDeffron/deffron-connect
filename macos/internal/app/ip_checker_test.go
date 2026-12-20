package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"myvpn/internal/model"
)

// Intercept the transport before it can perform DNS or contact an IP service.
func TestExternalIPRoute(t *testing.T) {
	c := newTestController(t, t.TempDir())
	handler := NewAPIMiddleware(c, nil)(nil)
	check := func(method, query string, status int) ExternalIPInfo {
		t.Helper()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(method, "/api/ip"+query, nil))
		if rec.Code != status || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s: HTTP %d, headers %v", method, query, rec.Code, rec.Header())
		}
		var info ExternalIPInfo
		if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
			t.Fatal(err)
		}
		return info
	}

	c.probeExitIP = func(context.Context, http.RoundTripper) ExternalIPInfo {
		t.Fatalf("unexpected external request in state %s", c.state)
		return ExternalIPInfo{}
	}
	for _, query := range []string{"?via=", "?via=unknown", "?via=vpn&via=direct", "?via=direct&via=%zz"} {
		check("POST", query, http.StatusBadRequest)
	}
	check("DELETE", "?via=direct", http.StatusMethodNotAllowed)
	check("HEAD", "?via=direct", http.StatusMethodNotAllowed)
	for _, state := range []model.ConnectionState{model.StateConnecting, model.StateStopping, model.StateError} {
		c.state = state
		check("POST", "?via=vpn", http.StatusOK)
		check("POST", "?via=direct", http.StatusOK)
	}

	c.state = model.StateConnected
	check("POST", "?via=direct", http.StatusOK)
	c.coreWarning = "unreachable"
	check("POST", "?via=vpn", http.StatusOK)
	c.coreWarning = ""
	c.store.data.Settings.MixedPort = 0
	check("POST", "?via=vpn", http.StatusOK)
	c.store.data.Settings.MixedPort = c.store.data.Settings.ClashAPIPort
	check("POST", "?via=vpn", http.StatusOK)
	c.store.data.Settings.MixedPort = 23456
	c.store.data.Settings.DryRunMode = true
	check("POST", "?via=vpn", http.StatusOK)
	c.state = model.StateDisconnected
	check("POST", "?via=direct", http.StatusOK)
	c.store.data.Settings.DryRunMode = false
	check("POST", "?via=vpn", http.StatusOK)
	check("GET", "", http.StatusOK)
	check("POST", "", http.StatusOK)
	c.shuttingDown = true
	check("POST", "?via=direct", http.StatusOK)
	c.shuttingDown = false
	c.opMu.Lock()
	check("POST", "?via=direct", http.StatusOK)
	c.opMu.Unlock()

	c.probeExitIP = func(_ context.Context, rt http.RoundTripper) ExternalIPInfo {
		transport := rt.(*http.Transport)
		if c.state == model.StateDisconnected {
			if transport.Proxy != nil {
				t.Fatal("explicit direct check inherited a proxy")
			}
		} else {
			if transport.Proxy == nil {
				t.Fatal("VPN check has no proxy")
			}
			proxy, err := transport.Proxy(httptest.NewRequest("GET", "https://example.test/", nil))
			if err != nil || proxy == nil || proxy.String() != "http://127.0.0.1:23456" {
				t.Fatalf("wrong proxy: %v %v", proxy, err)
			}
		}
		return ExternalIPInfo{IP: "203.0.113.8"}
	}
	if info := check("POST", "?via=direct", http.StatusOK); info.IP == "" || info.ViaVPN {
		t.Fatalf("direct check: %+v", info)
	}
	c.state = model.StateConnected
	if info := check("GET", "?via=vpn", http.StatusOK); info.IP == "" || !info.ViaVPN {
		t.Fatalf("VPN check reused direct cache: %+v", info)
	}
}

func TestExternalIPProxyFailure(t *testing.T) {
	c := newTestController(t, t.TempDir())
	c.state = model.StateConnected
	c.store.data.Settings.MixedPort = 23456
	var dials atomic.Int32
	c.probeExitIP = func(ctx context.Context, rt http.RoundTripper) ExternalIPInfo {
		rt.(*http.Transport).DialContext = func(_ context.Context, _, addr string) (net.Conn, error) {
			dials.Add(1)
			if addr != "127.0.0.1:23456" {
				t.Errorf("unexpected direct dial to %s", addr)
			}
			return nil, errors.New("proxy unavailable")
		}
		return probeExitIP(ctx, rt)
	}
	if got := c.checkExternalIP(t.Context(), "vpn", true); got.IP != "" || dials.Load() != 3 {
		t.Fatalf("unavailable proxy: %+v, %d dials", got, dials.Load())
	}
}

func TestExternalIPCacheAndSupersededRefresh(t *testing.T) {
	c := newTestController(t, t.TempDir())
	c.state = model.StateConnected
	c.cachedExitIP = ExternalIPInfo{IP: "192.0.2.1", ViaVPN: true}
	c.probeExitIP = func(context.Context, http.RoundTripper) ExternalIPInfo {
		return ExternalIPInfo{}
	}
	if got := c.checkExternalIP(t.Context(), "vpn", false); got != c.cachedExitIP || got.IP == "" {
		t.Fatalf("valid cached result lost: %+v", got)
	}
	if got := c.checkExternalIP(t.Context(), "vpn", true); got.IP != "" || c.cachedExitIP.IP != "" {
		t.Fatal("failed refresh retained the previous address")
	}

	// Complete a newer request before an older one returns, even if the old
	// transport ignores cancellation and delivers a successful response.
	c.probeExitIP = func(ctx context.Context, _ http.RoundTripper) ExternalIPInfo {
		c.probeExitIP = func(context.Context, http.RoundTripper) ExternalIPInfo {
			return ExternalIPInfo{IP: "192.0.2.2"}
		}
		if got := c.checkExternalIP(t.Context(), "vpn", true); got.IP != "192.0.2.2" || ctx.Err() == nil {
			t.Fatalf("new check did not supersede old check: %+v", got)
		}
		return ExternalIPInfo{IP: "192.0.2.1"}
	}
	if got := c.checkExternalIP(t.Context(), "vpn", true); got.IP != "" || c.cachedExitIP.IP != "192.0.2.2" {
		t.Fatalf("late response won: %+v, cache %+v", got, c.cachedExitIP)
	}
}

func TestExternalIPNodeChanges(t *testing.T) {
	// Only the loopback Clash stub is contacted. No core or service is started.
	clash := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer clash.Close()
	c := newTestController(t, t.TempDir())
	c.store.data.Settings.ClashAPIPort = uint16(clash.Listener.Addr().(*net.TCPAddr).Port)
	c.state = model.StateConnected
	c.probeExitIP = func(ctx context.Context, _ http.RoundTripper) ExternalIPInfo {
		if !c.opMu.TryLock() || !c.mu.TryLock() {
			t.Fatal("controller lock held during external I/O")
		}
		c.mu.Unlock()
		c.opMu.Unlock()
		if err := c.SelectNode(t.Context(), "", "new-node"); err != nil || ctx.Err() == nil {
			t.Fatalf("selection did not cancel check: %v", err)
		}
		return ExternalIPInfo{IP: "192.0.2.1"}
	}
	if got := c.checkExternalIP(t.Context(), "vpn", true); got.IP != "" || c.cachedExitIP.IP != "" {
		t.Fatal("stale IP survived node change")
	}

	old := c.exitIPGeneration
	c.observeExitNode(old, "auto (one)")
	c.probeExitIP = func(ctx context.Context, _ http.RoundTripper) ExternalIPInfo {
		c.observeExitNode(old, "auto (two)")
		c.observeExitNode(old, "auto (one)")
		if ctx.Err() == nil || c.exitIPNode != "auto (two)" {
			t.Fatal("stale status or check survived automatic node change")
		}
		return ExternalIPInfo{IP: "192.0.2.2"}
	}
	if got := c.checkExternalIP(t.Context(), "vpn", true); got.IP != "" || c.cachedExitIP.IP != "" {
		t.Fatal("stale IP survived automatic node change")
	}
}

func TestExternalIPConnectionTransition(t *testing.T) {
	c := newTestController(t, t.TempDir())
	c.state = model.StateConnected
	c.probeExitIP = func(context.Context, http.RoundTripper) ExternalIPInfo {
		c.mu.Lock()
		c.state = model.StateStopping
		c.mu.Unlock()
		return ExternalIPInfo{IP: "192.0.2.1"}
	}
	if got := c.checkExternalIP(t.Context(), "vpn", true); got.IP != "" || c.cachedExitIP.IP != "" {
		t.Fatal("late VPN response accepted after connection state changed")
	}
}

func TestExternalIPCancelOnDryRun(t *testing.T) {
	c := newTestController(t, t.TempDir())
	c.probeExitIP = func(ctx context.Context, _ http.RoundTripper) ExternalIPInfo {
		settings := c.store.GetSettings()
		settings.DryRunMode = true
		if _, err := c.applySettings(t.Context(), settings); err != nil || ctx.Err() == nil {
			t.Fatalf("dry run did not cancel direct check: %v", err)
		}
		return ExternalIPInfo{IP: "192.0.2.1"}
	}
	if got := c.checkExternalIP(t.Context(), "direct", true); got.IP != "" || c.cachedExitIP.IP != "" {
		t.Fatal("stale IP survived dry run")
	}
}

type exitIPRoundTrip func(*http.Request) (*http.Response, error)

func (fn exitIPRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

func TestExternalIPProviders(t *testing.T) {
	urls := []string{"https://ipwho.is/", "https://api.ipify.org?format=json", "https://ident.me"}
	calls := 0
	info := probeExitIP(t.Context(), exitIPRoundTrip(func(req *http.Request) (*http.Response, error) {
		if calls >= len(urls) || req.URL.String() != urls[calls] {
			t.Fatalf("unexpected endpoint or redirect: %s", req.URL)
		}
		calls++
		resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header)}
		body := " 2001:db8::3\n"
		switch calls {
		case 1:
			resp.StatusCode = http.StatusFound
			resp.Header.Set("Location", "https://other.test/")
			body = `{"ip":"192.0.2.1"}`
		case 2:
			body = `{"ip":"192.0.2.2"}` + strings.Repeat(" ", 4096)
		}
		resp.Body = io.NopCloser(strings.NewReader(body))
		return resp, nil
	}))
	if calls != 3 || info.IP != "2001:db8::3" {
		t.Fatalf("unexpected fallback: %d calls, %+v", calls, info)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls = 0
	probeExitIP(ctx, exitIPRoundTrip(func(*http.Request) (*http.Response, error) {
		calls++
		cancel()
		return nil, context.Canceled
	}))
	if calls != 1 {
		t.Fatalf("canceled check tried %d providers", calls)
	}
}

func TestExternalIPValidation(t *testing.T) {
	for _, tc := range []struct {
		body    string
		json    bool
		ip      string
		country string
	}{
		{`{"ip":" 192.0.2.1 ","country_code":" nz ","success":true}`, true, "192.0.2.1", "NZ"},
		{`{"ip":"192.0.2.2","country_code":"<X>"}`, true, "192.0.2.2", ""},
		{`{"ip":"192.0.2.3","success":false}`, true, "", ""},
		{`{"ip":"not an IP"}`, true, "", ""},
		{`{"ip":"192.0.2.3"} trailing`, true, "", ""},
		{"bad gateway", false, "", ""},
		{"0.0.0.0", false, "", ""},
		{"127.0.0.1", false, "", ""},
		{"192.168.1.1", false, "", ""},
		{"2001:db8::1%zone", false, "", ""},
		{"::ffff:192.0.2.1\n", false, "192.0.2.1", ""},
	} {
		if got := parseExitIP([]byte(tc.body), tc.json); got.IP != tc.ip || got.Country != tc.country {
			t.Errorf("parseExitIP(%q) = %+v", tc.body, got)
		}
	}
}
