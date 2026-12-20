package app

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"myvpn/internal/configgen"
	"myvpn/internal/engine"
	"myvpn/internal/model"
)

const (
	healthInterval        = 90 * time.Second
	healthCooldown        = 30 * time.Second
	healthProbeTimeout    = 3500 * time.Millisecond
	maxCandidatesPerCheck = 2
)

// These calls all go to the local authenticated core. No direct HTTP fallback.
type failoverClash interface {
	GetNowNode(context.Context, string) (string, error)
	SelectNode(context.Context, string, string) error
	TestDelay(context.Context, string, string, int) (int, error)
}

// Controller.mu protects the snapshot and worker lifetime. Only the worker
// updates its counters. A new selection or session cancels all pending probes.
type failoverRuntime struct {
	stream                context.Context
	worker                *failoverWorker
	status                model.FailoverStatus
	waiting               failoverSignal
	preferred             string
	nextCheck, switchedAt time.Time
}

type failoverSignal struct {
	at        time.Time
	tag       string
	recovered bool
}

type failoverWorker struct {
	ctrl                      *Controller
	ctx                       context.Context
	cancel                    context.CancelFunc
	clash                     failoverClash
	session                   uint64
	profileID, saved, testURL string
	policy                    model.FailoverSettings
	events                    chan failoverSignal
	first                     failoverSignal
	preferred, current        string
	nextCheck, switchedAt     time.Time
	backoff                   time.Duration
	cursor, recoveries        int
}

func (c *Controller) stopFailoverLocked() {
	if c.failover.worker != nil {
		c.failover.worker.cancel()
	}
	c.failover = failoverRuntime{status: model.FailoverStatus{State: "idle", Sequence: c.failover.status.Sequence}}
}

func (c *Controller) startFailoverLocked(stream context.Context) {
	c.stopFailoverLocked()
	c.failover.stream = stream
	c.refreshFailoverLocked()
}

func (c *Controller) restartFailoverLocked() {
	c.startFailoverLocked(c.failover.stream)
	if w := c.failover.worker; w != nil && w.saved == configgen.TagAutoBest {
		// Re-selecting Auto after a fallback must also reset its inner selector.
		go w.alignSelectors()
	}
}

// Live policy edits keep the actual server, original choice and cooldown.
// They never trigger an immediate probe or alter a selector.
func (c *Controller) refreshFailoverLocked() {
	f := &c.failover
	if f.worker != nil {
		f.worker.cancel()
		f.worker = nil
	}
	f.status.State = "idle"
	f.waiting = failoverSignal{}
	if f.status.To != "" {
		f.status.State = "switched"
	}
	if f.stream == nil || f.stream.Err() != nil || c.state != model.StateConnected || c.shuttingDown {
		return
	}
	s := c.store.GetSettings()
	id, saved := c.store.Selection()
	if id == "" || s.DryRunMode {
		return
	}
	ctx, cancel := context.WithCancel(f.stream)
	w := &failoverWorker{
		ctrl: c, ctx: ctx, cancel: cancel, session: c.sessionID,
		clash:     engine.NewClashClient(s.ClashAPIPort, s.ClashAPISecret),
		profileID: id, saved: saved, policy: s.Failover, testURL: s.LatencyTestURL,
		current: f.status.To, preferred: f.preferred, nextCheck: f.nextCheck, switchedAt: f.switchedAt,
	}
	f.worker = w
	switch w.policy.Mode {
	case "", "smart", "same_country", "priority":
		w.events = make(chan failoverSignal, 8)
		go w.run()
	}
}

// Only FakeDNS needs the disk cache, which also restores old selector choices.
// Call only for fresh launches. Reattaching to a live daemon must be read-only.
func (c *Controller) syncFailoverSelectorsLocked() {
	s := c.store.GetSettings()
	if w := c.failover.worker; w != nil && s.EnableFakeDNS && !s.DPI.Enabled &&
		s.PerApp.Mode != model.PerAppWhitelist && s.PerApp.Mode != model.PerAppBlacklist {
		go w.alignSelectors()
	}
}

func (w *failoverWorker) alignSelectors() {
	// Process creation can precede the local API listener. Never hold the
	// operation lock while waiting for it or block a manual disconnect.
	ctx, cancel := context.WithTimeout(w.ctx, 2*time.Second)
	defer cancel()
	for delay := 50 * time.Millisecond; ; delay = min(2*delay, 400*time.Millisecond) {
		if !w.valid() || ctx.Err() != nil {
			return
		}
		if now, err := w.clash.GetNowNode(ctx, configgen.TagProxySelect); err == nil && now != "" {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
	c := w.ctrl
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.mu.Lock()
	fresh := w.validLocked() && c.failover.status.To == ""
	c.mu.Unlock()
	if !fresh || ctx.Err() != nil {
		return
	}
	p, saved := c.store.ActiveProfile()
	if p == nil || p.ID != w.profileID || saved != w.saved {
		return
	}
	if profileNode(p, saved) == nil {
		saved = configgen.TagAutoBest
	}
	align := func(group, target string) bool {
		now, err := w.clash.GetNowNode(ctx, group)
		if err != nil {
			return false
		}
		if now == target {
			return true
		}
		if !w.valid() || w.clash.SelectNode(ctx, group, target) != nil {
			return false
		}
		c.mu.Lock()
		c.resetExitIPLocked()
		c.mu.Unlock()
		return true
	}
	if saved == configgen.TagAutoBest {
		target := configgen.AutoNodeTag(p.Nodes)
		if !isServerTag(target) || !align(configgen.TagAutoBest, target) {
			return
		}
	}
	align(configgen.TagProxySelect, saved)
}

func (w *failoverWorker) validLocked() bool {
	c := w.ctrl
	return w.ctx.Err() == nil && c.failover.worker == w && w.session == c.sessionID &&
		c.state == model.StateConnected && !c.shuttingDown && c.coreWarning == "" && !c.servicePending &&
		(!c.protectionExpected || c.serviceGuard)
}

func (w *failoverWorker) valid() bool {
	w.ctrl.mu.Lock()
	defer w.ctrl.mu.Unlock()
	return w.validLocked()
}

func (w *failoverWorker) run() {
	var ticks <-chan time.Time
	if w.policy.BackgroundChecks || (w.policy.AutoReturn && isServerTag(w.saved)) {
		ticker := time.NewTicker(healthInterval)
		defer ticker.Stop()
		ticks = ticker.C
	}
	for {
		select {
		case <-w.ctx.Done():
			return
		case e := <-w.events:
			if e.recovered {
				w.observeRecovery(e)
			} else if w.repeatedFailure(e) {
				w.check(e.at, e.tag)
			}
		case now := <-ticks:
			w.check(now, "")
		}
	}
}

// sing-box logs the outbound responsible for a failed connection. Ignore DNS,
// direct traffic, socket teardown and unrelated diagnostics. Queue only the tag,
// never the destination, error text or a browser address.
func failedOutbound(level, msg string) string {
	switch strings.ToLower(level) {
	case "warn", "warning", "error":
	default:
		return ""
	}
	prefix, rest, ok := strings.Cut(msg, "outbound/")
	if !ok {
		return ""
	}
	protocol, rest, ok := strings.Cut(rest, "[")
	if !ok || protocol == "direct" || protocol == "block" {
		return ""
	}
	tag, details, ok := strings.Cut(rest, "]:")
	if !ok || tag == "" {
		return ""
	}
	prefix, details = strings.ToLower(prefix), strings.ToLower(details)
	if strings.Contains(prefix, "dns:") || strings.Contains(details, "context canceled") ||
		strings.Contains(details, "closed network connection") || strings.Contains(details, "connection closed") {
		return ""
	}
	if strings.Contains(prefix, "open connection to ") || strings.Contains(prefix, "open packet connection to ") ||
		strings.Contains(details, "dial tcp") || strings.Contains(details, "dial udp") || strings.Contains(details, "handshake") {
		return strings.Clone(tag)
	}
	return ""
}

func (c *Controller) signalFailover(ctx context.Context, level, msg string) {
	tag := failedOutbound(level, msg)
	if tag == "" || ctx.Err() != nil || !c.mu.TryLock() {
		return
	}
	defer c.mu.Unlock()
	w := c.failover.worker
	if w == nil || w.events == nil || ctx.Err() != nil || w.ctx.Err() != nil {
		return
	}
	select {
	case w.events <- failoverSignal{at: time.Now(), tag: tag}:
	default:
	}
}

// Reuse the ordinary traffic snapshot, including its per-connection counters.
// Only a fresh connection with received bytes through this very server can
// clear a confirmed outage. An existing socket or a direct download cannot.
func (c *Controller) observeFailoverTrafficLocked(conns []model.LiveConnection) {
	f := &c.failover
	if f.status.State != "waiting" || f.worker == nil || f.waiting.tag == "" {
		return
	}
	for _, conn := range conns {
		if conn.Download <= 0 || !slices.Contains(conn.Chains, f.waiting.tag) {
			continue
		}
		start, err := time.Parse(time.RFC3339Nano, conn.Start)
		if err != nil || !start.After(f.waiting.at) {
			continue
		}
		select {
		case f.worker.events <- failoverSignal{at: start, tag: f.waiting.tag, recovered: true}:
		default:
		}
		return
	}
}

func (w *failoverWorker) observeRecovery(e failoverSignal) {
	c := w.ctrl
	c.mu.Lock()
	wait := c.failover.waiting
	ok := w.validLocked() && e.tag == wait.tag && e.at.After(wait.at)
	c.mu.Unlock()
	if ok {
		w.cursor, w.backoff, w.first = 0, 0, failoverSignal{}
		w.nextCheck = time.Now().Add(healthCooldown)
		w.publish("idle")
	}
}

func (w *failoverWorker) repeatedFailure(e failoverSignal) bool {
	if e.at.Before(w.nextCheck) {
		return false
	}
	if w.first.tag != e.tag || e.at.Sub(w.first.at) > 20*time.Second {
		w.first = e
		return false
	}
	if e.at.Sub(w.first.at) < 250*time.Millisecond {
		return false
	}
	w.first = failoverSignal{}
	return true
}

func (w *failoverWorker) active(ctx context.Context) (group, tag string) {
	group = configgen.TagProxySelect
	tag, err := w.clash.GetNowNode(ctx, group)
	if err == nil && tag == configgen.TagAutoBest {
		group = configgen.TagAutoBest
		tag, err = w.clash.GetNowNode(ctx, group)
	}
	if err != nil || !isServerTag(tag) {
		return "", ""
	}
	return group, tag
}

func (w *failoverWorker) probe(tag string, confirm bool) error {
	if !w.valid() || !isServerTag(tag) {
		return context.Canceled
	}
	const defaultURL = "https://cp.cloudflare.com/generate_204"
	target := w.testURL
	if u, err := url.Parse(target); err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		target = defaultURL
	}
	// A failed default test site alone should never cause a switch. Respect
	// explicit HTTPS destinations without silently contacting another site.
	if confirm && target == defaultURL {
		target = "https://www.gstatic.com/generate_204"
	}
	ctx, cancel := context.WithTimeout(w.ctx, healthProbeTimeout+time.Second)
	defer cancel()
	_, err := w.clash.TestDelay(ctx, tag, target, int(healthProbeTimeout.Milliseconds()))
	return err
}

func (w *failoverWorker) publish(state string) {
	c := w.ctrl
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failover.worker != w || w.ctx.Err() != nil || w.session != c.sessionID {
		return
	}
	if state == "idle" && w.current != "" && w.current != w.preferred {
		state = "switched"
	}
	c.failover.status.State = state
	c.failover.waiting = failoverSignal{}
	if state == "waiting" {
		c.failover.waiting = failoverSignal{at: time.Now(), tag: w.current}
	}
	c.failover.nextCheck = w.nextCheck
	c.failover.preferred = w.preferred
}

// Empty signal means an opt-in timer tick. Background checks, if enabled,
// monitor only the active outbound. Return checks require two stable samples.
func (w *failoverWorker) check(now time.Time, signal string) {
	returnDue := w.policy.AutoReturn && isServerTag(w.saved) && w.preferred == w.saved && w.current != "" &&
		w.current != w.preferred && now.Sub(w.switchedAt) >= healthInterval
	if now.Before(w.nextCheck) || signal == "" && !w.policy.BackgroundChecks && !returnDue ||
		w.policy.Mode == "manual" || !w.valid() {
		return
	}
	p, saved := w.ctrl.store.ActiveProfile()
	if p == nil || p.ID != w.profileID || saved != w.saved {
		return
	}
	ctx, cancel := context.WithTimeout(w.ctx, 1500*time.Millisecond)
	group, active := w.active(ctx)
	cancel()
	if profileNode(p, active) == nil || w.current != "" && active != w.current {
		return
	}
	if signal != "" && signal != active && signal != group && signal != configgen.TagProxySelect {
		return
	}
	if w.preferred == "" {
		w.preferred = active
		if profileNode(p, saved) != nil {
			w.preferred = saved
		}
	}
	w.current = active
	w.nextCheck = now.Add(healthCooldown)
	w.publish("checking")
	if signal == "" && returnDue {
		preferred := profileNode(p, w.preferred)
		allowed := preferred != nil
		if w.policy.Mode == "same_country" {
			country := nodeCountry(preferred)
			allowed = country != "" && country == nodeCountry(profileNode(p, active))
		}
		if allowed && w.probe(w.preferred, false) == nil {
			w.recoveries++
			if w.recoveries >= 2 && w.switchTo(p, group, w.preferred, now) {
				return
			}
		} else {
			w.recoveries = 0
		}
		if !w.policy.BackgroundChecks {
			w.publish("idle")
			return
		}
	}
	for _, confirm := range []bool{false, true} {
		err := w.probe(active, confirm)
		if !errors.Is(err, engine.ErrDelayFailed) {
			// A healthy response OR an unavailable control channel prevents
			// a switch. Only the core can confirm an outbound failure.
			w.cursor, w.backoff = 0, 0
			w.publish("idle")
			return
		}
	}
	w.recoveries = 0
	candidates := failoverCandidates(p, active, w.policy)
	if w.cursor >= len(candidates) {
		w.cursor = 0
	}
	limit := min(len(candidates), w.cursor+maxCandidatesPerCheck)
	for w.cursor < limit && w.valid() {
		tag := candidates[w.cursor]
		w.cursor++
		if err := w.probe(tag, false); err == nil {
			if w.switchTo(p, group, tag, now) {
				return
			}
			break
		} else if !errors.Is(err, engine.ErrDelayFailed) {
			break
		}
	}
	w.backoff = min(max(2*w.backoff, healthCooldown), 5*time.Minute)
	w.nextCheck = now.Add(w.backoff)
	w.publish("waiting")
}

// Probe outside opMu so a user disconnect or explicit selection can cancel
// immediately. Serialize the last comparison and selector PUT with both. This
// keeps the current TUN, system proxy, session guard and original preference.
func (w *failoverWorker) switchTo(p *model.Profile, group, target string, now time.Time) bool {
	c := w.ctrl
	c.opMu.Lock()
	defer c.opMu.Unlock()
	if !w.valid() || target == w.current {
		return false
	}
	live, saved := c.store.ActiveProfile()
	if live == nil || live.ID != w.profileID || saved != w.saved {
		return false
	}
	for _, tag := range []string{w.current, target} {
		a, b := profileNode(p, tag), profileNode(live, tag)
		if a == nil || b == nil || a.ID != b.ID || a.Protocol != b.Protocol || a.Server != b.Server || a.Port != b.Port {
			return false
		}
	}
	ctx, cancel := context.WithTimeout(w.ctx, 2*time.Second)
	defer cancel()
	if g, tag := w.active(ctx); g != group || tag != w.current || !w.valid() {
		return false
	}
	w.publish("switching")
	if err := w.clash.SelectNode(ctx, group, target); err != nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failover.worker != w || w.session != c.sessionID {
		return false
	}
	c.resetExitIPLocked()
	f := &c.failover
	f.status = model.FailoverStatus{State: "switched", From: w.current, To: target, Sequence: f.status.Sequence + 1}
	w.current, w.switchedAt, w.nextCheck = target, now, now.Add(healthCooldown)
	w.cursor, w.recoveries, w.backoff = 0, 0, 0
	f.preferred, f.switchedAt, f.nextCheck = w.preferred, w.switchedAt, w.nextCheck
	return true
}
