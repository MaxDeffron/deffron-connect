package app

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"myvpn/internal/configgen"
	"myvpn/internal/engine"
	"myvpn/internal/model"
)

type fakeFailoverClash struct {
	main, auto           string
	probes, urls, writes []string
	read                 func(context.Context) error
	delay                func(string) error
}

func (f *fakeFailoverClash) GetNowNode(ctx context.Context, group string) (string, error) {
	if f.read != nil {
		if err := f.read(ctx); err != nil {
			return "", err
		}
	}
	if group == configgen.TagAutoBest {
		return f.auto, nil
	}
	return f.main, nil
}
func (f *fakeFailoverClash) TestDelay(ctx context.Context, tag, target string, ms int) (int, error) {
	if _, ok := ctx.Deadline(); !ok || ms < 1 || ms > 5000 || !strings.HasPrefix(target, "https://") {
		panic("health checks must be bounded and HTTPS")
	}
	f.probes, f.urls = append(f.probes, tag), append(f.urls, target)
	if f.delay != nil {
		return 0, f.delay(tag)
	}
	return 55, nil
}
func (f *fakeFailoverClash) SelectNode(_ context.Context, group, target string) error {
	f.writes = append(f.writes, group+"="+target)
	if group == configgen.TagAutoBest {
		f.auto = target
	} else {
		f.main = target
	}
	return nil
}

func newFailoverTest(t *testing.T, selected string) (*failoverWorker, *fakeFailoverClash) {
	t.Helper()
	c := newTestController(t, t.TempDir())
	c.state = model.StateConnected
	c.store.data.ActiveProfileID, c.store.data.SelectedNodeTag = "p", selected
	c.store.data.Profiles = []model.Profile{
		{ID: "p", Nodes: []model.Node{
			{Tag: "DE 1", Server: "one.example"},
			{Tag: "US 1", LastPingMs: 15}, {Tag: "NL 1", LastPingMs: 25},
			{Tag: "Германия", LastPingMs: 130}, {Tag: "DE 2", LastPingMs: 70},
		}},
		{ID: "other", Nodes: []model.Node{{Tag: "foreign"}}},
	}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	api := &fakeFailoverClash{main: selected, auto: "DE 1"}
	w := &failoverWorker{ctrl: c, ctx: ctx, cancel: cancel, clash: api, profileID: "p", saved: selected,
		policy: model.DefaultFailoverSettings(), events: make(chan failoverSignal, 1)}
	c.failover = failoverRuntime{stream: t.Context(), worker: w, status: model.FailoverStatus{State: "idle"}}
	return w, api
}

func TestFailoverCountries(t *testing.T) {
	for label, expected := range map[string]string{
		"🇩🇪 Frankfurt": "DE", "Германия": "DE", "Germany #23": "DE", "DE02": "DE", "🇦🇪": "AE",
		"United States": "US", "UK": "GB", "Нидерланды": "NL", "[NL] #2": "NL", "DE - WS - TLS": "DE",
		"🇦🇹 🇩🇪": "", "DE | NL": "", "example.DE": "", "🇩🇪 США": "", "Unknown": "", "Moscow": "", "test-node": "",
	} {
		if got := nodeCountry(&model.Node{Name: label}); got != expected {
			t.Errorf("%q got %q, want %q", label, got, expected)
		}
	}
}

func TestFailoverModes(t *testing.T) {
	w, _ := newFailoverTest(t, "DE 1")
	p, _ := w.ctrl.store.ActiveProfile()
	p.Nodes = append(p.Nodes, model.Node{Tag: "direct"}, model.Node{Tag: "direct-ovpn"}, model.Node{Tag: "auto"})
	w.policy.Priority = map[string][]string{
		"p":     {"direct", "missing", "foreign", "DE 1", "NL 1", "NL 1", "auto", "US 1"},
		"other": {"Германия"},
	}
	for mode, want := range map[string][]string{
		"smart":        {"DE 2", "Германия", "US 1", "NL 1"},
		"same_country": {"DE 2", "Германия"},
		"priority":     {"NL 1", "US 1"},
		"manual":       nil, "unsupported": nil,
	} {
		w.policy.Mode = mode
		if got := failoverCandidates(p, "DE 1", w.policy); !slices.Equal(got, want) {
			t.Errorf("%s: %v want %v", mode, got, want)
		}
	}
	w.policy.Mode = "same_country"
	for _, tag := range []string{"US 1", "missing", "direct", "auto"} {
		if len(failoverCandidates(p, tag, w.policy)) > 0 {
			t.Errorf("unexpected fallback for %s", tag)
		}
	}
}

func TestFailoverPassiveSignals(t *testing.T) {
	w, _ := newFailoverTest(t, "DE 1")
	const refused = "[19 0ms] connection: open connection to 127.0.0.1:1234 using outbound/socks[DE 1]: dial tcp 127.0.0.1:1234: connect: connection refused"
	if failedOutbound("error", refused) != "DE 1" {
		t.Fatal("missed sing-box 1.14.10 connection failure")
	}
	const msg = "connection: open connection to example.test:443 using outbound/selector[proxy-select]: dial tcp: i/o timeout"
	for _, other := range []string{
		"connection reset by peer", "dns: lookup failed: " + msg,
		strings.Replace(msg, "selector[proxy-select]", "direct[direct]", 1),
		strings.Replace(msg, "i/o timeout", "context canceled", 1),
	} {
		if tag := failedOutbound("error", other); tag != "" {
			t.Errorf("unrelated failure %q matched %q", other, tag)
		}
	}
	if failedOutbound("info", msg) != "" {
		t.Fatal("info counted as a failure")
	}
	for range 5 {
		w.ctrl.signalFailover(t.Context(), "error", msg)
	}
	if len(w.events) != 1 {
		t.Fatal("signals must be bounded and nonblocking")
	}
	e := <-w.events
	if e.tag != configgen.TagProxySelect || w.repeatedFailure(e) || w.repeatedFailure(e) {
		t.Fatal("a single failure or immediate duplicate triggered probing")
	}
	e.at = e.at.Add(time.Minute)
	if w.repeatedFailure(e) {
		t.Fatal("counted a stale failure")
	}
	e.at = e.at.Add(time.Second)
	if !w.repeatedFailure(e) {
		t.Fatal("missed repeat failure")
	}
}

func TestFailoverDefaultIsQuietAndConfirmsFailures(t *testing.T) {
	w, api := newFailoverTest(t, "DE 1")
	now := time.Now()
	w.check(now, "")
	w.check(now, "US 1")
	if len(api.probes) != 0 {
		t.Fatal("unexpected probes from idle time or another outbound")
	}
	api.delay = func(string) error {
		if len(api.probes) == 1 {
			return engine.ErrDelayFailed
		}
		return nil
	}
	w.check(now, "proxy-select")
	if len(api.probes) != 2 || api.urls[0] == api.urls[1] || len(api.writes) != 0 {
		t.Fatal("one failed test should not cause a switch")
	}
	w.check(now.Add(time.Second), "DE 1")
	if len(api.probes) != 2 {
		t.Fatal("missing cooldown")
	}
	api.delay = func(string) error { return errors.New("control channel unavailable") }
	w.check(now.Add(time.Minute), "DE 1")
	if len(api.probes) != 3 || len(api.writes) != 0 {
		t.Fatal("unavailable API treated as an outbound failure")
	}
}

func TestFailoverBoundedRotationAndStrictPriority(t *testing.T) {
	w, api := newFailoverTest(t, "DE 1")
	w.policy.Mode = "priority"
	w.policy.Priority = map[string][]string{"p": {"NL 1", "DE 2", "Германия"}}
	api.delay = func(tag string) error {
		if tag == "Германия" {
			return nil
		}
		return engine.ErrDelayFailed
	}
	now := time.Now()
	w.check(now, "DE 1")
	if !slices.Equal(api.probes, []string{"DE 1", "DE 1", "NL 1", "DE 2"}) || w.ctrl.failover.status.State != "waiting" {
		t.Fatalf("unbounded or out of order: %v", api.probes)
	}
	w.check(now.Add(time.Second), "DE 1")
	if len(api.probes) != 4 {
		t.Fatal("retried during backoff")
	}
	w.check(now.Add(time.Minute), "DE 1")
	if !slices.Equal(api.writes, []string{"proxy-select=Германия"}) {
		t.Fatalf("rotation failed: %v", api.writes)
	}
	if _, tag := w.ctrl.store.Selection(); tag != "DE 1" {
		t.Fatal("automatic switch overwrote the saved preference")
	}
	if w.ctrl.failover.status != (model.FailoverStatus{State: "switched", From: "DE 1", To: "Германия", Sequence: 1}) || w.ctrl.exitIPGeneration != 1 {
		t.Fatalf("missing switch status or IP invalidation: %+v", w.ctrl.failover.status)
	}
}

func TestFailoverNestedAuto(t *testing.T) {
	w, api := newFailoverTest(t, configgen.TagAutoBest)
	w.policy.BackgroundChecks = true
	api.delay = func(tag string) error {
		if tag == "DE 1" {
			return engine.ErrDelayFailed
		}
		return nil
	}
	now := time.Now()
	w.check(now, "")
	if !slices.Equal(api.writes, []string{"auto=DE 2"}) || api.main != configgen.TagAutoBest {
		t.Fatalf("nested selector: %v", api.writes)
	}
	api.delay = nil
	w.policy.BackgroundChecks = false
	w.check(now.Add(healthInterval), "")
	if len(api.probes) != 3 {
		t.Fatal("background return without opt-in")
	}
	w.policy.AutoReturn = true
	w.check(now.Add(2*healthInterval), "")
	if len(api.probes) != 3 || len(api.writes) != 1 {
		t.Fatal("auto has no explicitly preferred server to restore")
	}
}

func TestFailoverStableRecovery(t *testing.T) {
	w, api := newFailoverTest(t, "DE 1")
	w.policy.Mode = "priority"
	w.policy.Priority = map[string][]string{"p": {"DE 2"}}
	w.policy.AutoReturn = true
	api.delay = func(tag string) error {
		if tag == "DE 1" {
			return engine.ErrDelayFailed
		}
		return nil
	}
	now := time.Now()
	w.check(now, "DE 1")
	api.delay = nil
	w.check(now.Add(healthInterval), "")
	if len(api.writes) != 1 {
		t.Fatal("returned after one sample")
	}
	w.check(now.Add(2*healthInterval), "")
	if !slices.Equal(api.writes, []string{"proxy-select=DE 2", "proxy-select=DE 1"}) || w.ctrl.failover.status.Sequence != 2 {
		t.Fatalf("preferred was not restored: %v", api.writes)
	}
}

func TestFailoverRejectsStaleResults(t *testing.T) {
	for name, change := range map[string]func(*failoverWorker, *fakeFailoverClash){
		"new session":     func(w *failoverWorker, _ *fakeFailoverClash) { w.ctrl.sessionID++ },
		"canceled":        func(w *failoverWorker, _ *fakeFailoverClash) { w.cancel() },
		"explicit switch": func(_ *failoverWorker, api *fakeFailoverClash) { api.main = "US 1" },
		"replaced node": func(w *failoverWorker, _ *fakeFailoverClash) {
			w.ctrl.store.data.Profiles[0].Nodes[4].Server = "other.test"
		},
		"other subscription":  func(w *failoverWorker, _ *fakeFailoverClash) { w.ctrl.store.data.ActiveProfileID = "other" },
		"shutdown":            func(w *failoverWorker, _ *fakeFailoverClash) { w.ctrl.shuttingDown = true },
		"missing guard":       func(w *failoverWorker, _ *fakeFailoverClash) { w.ctrl.protectionExpected = true },
		"unconfirmed service": func(w *failoverWorker, _ *fakeFailoverClash) { w.ctrl.coreWarning = "unknown" },
	} {
		t.Run(name, func(t *testing.T) {
			w, api := newFailoverTest(t, "DE 1")
			api.delay = func(tag string) error {
				if tag == "DE 1" {
					return engine.ErrDelayFailed
				}
				change(w, api)
				return nil
			}
			w.check(time.Now(), "proxy-select")
			if len(api.probes) != 3 || len(api.writes) != 0 || w.ctrl.failover.status.Sequence != 0 {
				t.Fatal("stale result switched the active server")
			}
		})
	}
}

func TestFailoverRefreshKeepsFallbackAndStopsManual(t *testing.T) {
	w, api := newFailoverTest(t, "DE 1")
	c := w.ctrl
	api.delay = func(tag string) error {
		if tag == "DE 1" {
			return engine.ErrDelayFailed
		}
		return nil
	}
	w.check(time.Now(), "DE 1")
	c.store.data.Settings.Failover.Mode = "manual"
	c.mu.Lock()
	defer c.mu.Unlock()
	c.refreshFailoverLocked()
	next := c.failover.worker
	if w.ctx.Err() == nil || next.events != nil || next.current != "DE 2" || next.preferred != "DE 1" || next.nextCheck != w.nextCheck ||
		c.failover.status.Sequence != 1 || c.failover.status.To != "DE 2" {
		t.Fatal("policy edit lost the live state or kept probes enabled")
	}
	c.stopFailoverLocked()
	if c.failover.status.To != "" || c.failover.status.Sequence != 1 || next.ctx.Err() == nil {
		t.Fatal("session teardown retained pending work")
	}
}

func TestFailoverSelectorAlignmentDoesNotProbe(t *testing.T) {
	w, api := newFailoverTest(t, configgen.TagAutoBest)
	api.main, api.auto = "DE 2", "NL 1"
	w.alignSelectors()
	w.alignSelectors()
	if len(api.probes) != 0 || !slices.Equal(api.writes, []string{"auto=US 1", "proxy-select=auto"}) {
		t.Fatalf("failed to restore defaults idempotently: %v", api.writes)
	}
}

func TestFailoverAlignmentWaitsForLocalAPIWithoutBlockingDisconnect(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		w, api := newFailoverTest(t, "DE 1")
		api.main = "NL 1"
		reads := 0
		api.read = func(ctx context.Context) error {
			reads++
			if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 2*time.Second {
				t.Fatal("missing bounded startup deadline")
			}
			if reads == 1 {
				if !w.ctrl.opMu.TryLock() {
					t.Fatal("startup retry held the operation lock")
				}
				w.ctrl.opMu.Unlock()
				if cancel {
					w.cancel()
				}
				return errors.New("listener not ready")
			}
			return nil
		}
		w.alignSelectors()
		if len(api.probes) != 0 {
			t.Fatal("startup should never trigger health checks")
		}
		if cancel && (reads != 1 || len(api.writes) != 0) {
			t.Fatal("canceled startup reached a replacement session")
		}
		if !cancel && (reads < 3 || !slices.Equal(api.writes, []string{"proxy-select=DE 1"})) {
			t.Fatal("did not recheck the restored selector and apply the preference")
		}
	}
}

func TestFailoverNoBackupNeedsConfirmationAndPassiveRecovery(t *testing.T) {
	w, api := newFailoverTest(t, "DE 1")
	w.policy.Mode = "priority" // empty list, no eligible backups
	now := time.Now()
	w.check(now, "DE 1")
	if w.ctrl.failover.status.State != "idle" || len(api.probes) != 1 {
		t.Fatal("an unconfirmed destination error must not leave the UI waiting")
	}
	api.delay = func(string) error { return engine.ErrDelayFailed }
	w.check(now.Add(time.Minute), "DE 1")
	if w.ctrl.failover.status.State != "waiting" || len(api.probes) != 3 {
		t.Fatal("confirmed outage with no allowed fallback did not enter waiting")
	}
	w.check(now.Add(time.Hour), "")
	c := w.ctrl
	start := c.failover.waiting.at
	before, after := start.Add(-time.Second).Format(time.RFC3339Nano), start.Add(time.Second).Format(time.RFC3339Nano)
	observe := func(conns ...model.LiveConnection) {
		c.mu.Lock()
		c.observeFailoverTrafficLocked(conns)
		c.mu.Unlock()
	}
	observe(
		model.LiveConnection{Start: before, Chains: []string{"DE 1"}, Download: 5},
		model.LiveConnection{Start: after, Chains: []string{"direct"}, Download: 10},
		model.LiveConnection{Start: after, Chains: []string{"DE 2", "proxy-select"}, Download: 15},
		model.LiveConnection{Start: after, Chains: []string{"DE 1"}, Upload: 1},
	)
	if len(w.events) != 0 {
		t.Fatal("unrelated traffic cleared a confirmed outage")
	}
	observe(model.LiveConnection{Start: after, Chains: []string{"DE 1", "auto", "proxy-select"}, Download: 11})
	select {
	case e := <-w.events:
		if !e.recovered {
			t.Fatal("fresh routed download was not recognized")
		}
		w.observeRecovery(e)
	default:
		t.Fatal("missing recovery event")
	}
	if c.failover.status.State != "idle" || w.backoff != 0 || len(api.probes) != 3 || len(api.writes) != 0 {
		t.Fatal("passive recovery must reset waiting without requests or selector changes")
	}
}
