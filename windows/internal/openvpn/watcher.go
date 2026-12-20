package openvpn

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"time"

	"myvpn/internal/configgen"
	"myvpn/internal/model"
)

// Fingerprint includes the interface identity, even when a recreated TAP
// reuses the previous alias and addresses. JSON preserves resolver priority
// and sorts map keys. This value stays in memory and must not be logged.
func Fingerprint(st *configgen.OpenVPNRuntimeState) string {
	if st == nil {
		st = &configgen.OpenVPNRuntimeState{}
	}
	b, _ := json.Marshal(st)
	return string(b)
}

// SnapshotID compares the service's independent local view at the moment of
// arming with the view used by the client. Private names stay out of status
// messages. Gateway discovery and remembered names are desktop-only inputs.
func SnapshotID(st *configgen.OpenVPNRuntimeState) string {
	src := *st
	src.ServerIP, src.GatewayIPs, src.ReservedDomains = "", nil, nil
	sum := sha256.Sum256([]byte(Fingerprint(&src)))
	return hex.EncodeToString(sum[:])
}

type Watcher struct {
	mu          sync.Mutex
	cancel      context.CancelFunc
	detect      func(model.AppSettings) *configgen.OpenVPNRuntimeState
	revision    uint64
	lastState   *configgen.OpenVPNRuntimeState
	lastApplied string
	candidate   string
	ticks       int
	retryAfter  time.Time
	failed      string
	reconciled  string
	workZones   map[string]bool
}

func NewWatcher(detect func(model.AppSettings) *configgen.OpenVPNRuntimeState) *Watcher {
	return &Watcher{detect: detect, lastState: &configgen.OpenVPNRuntimeState{}, lastApplied: Fingerprint(nil)}
}

func (w *Watcher) CurrentState() *configgen.OpenVPNRuntimeState {
	st, _ := w.Snapshot()
	return st
}

// Snapshots are immutable after publication. The UI can distinguish a
// detected adapter from the configuration actually accepted by the core.
func (w *Watcher) Snapshot() (*configgen.OpenVPNRuntimeState, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	cp := *w.lastState
	return &cp, Fingerprint(&cp) != w.lastApplied
}

// Called by the controller serialized with connect/disconnect. An unsuccessful
// validation or service start must never acknowledge an observation.
func (w *Watcher) Applied(st *configgen.OpenVPNRuntimeState) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.lastApplied = Fingerprint(st)
	if w.lastApplied != w.reconciled {
		w.reconciled = ""
	}
	w.failed = ""
}

// A TAP can change while the elevation prompt is open, then return to its
// original state before the next sample. Request one debounced reapply per
// mismatch. A persistent discrepancy must not cause a tunnel restart loop.
func (w *Watcher) CheckGuard(id string) {
	if id == "" {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cancel == nil || w.lastApplied != Fingerprint(w.lastState) {
		return
	}
	if SnapshotID(w.lastState) == id {
		w.reconciled = ""
	} else if w.reconciled != w.lastApplied {
		w.reconciled, w.lastApplied = w.lastApplied, ""
		w.candidate, w.ticks = "", 0
	}
}

func (w *Watcher) Pending(st *configgen.OpenVPNRuntimeState) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	fp := Fingerprint(st)
	return w.cancel != nil && fp != w.lastApplied && fp == Fingerprint(w.lastState)
}

// Keep only absent, previously detected work namespaces. A short gap in
// NRPT during adapter replacement must not send a private name to public
// DNS. Forget these in-memory reservations when compatibility is disabled.
func (w *Watcher) withReservations(current *configgen.OpenVPNRuntimeState) *configgen.OpenVPNRuntimeState {
	st := *current
	st.ReservedDomains = nil
	for suffix, needsPolicy := range w.workZones {
		_, hasPolicy := st.DomainResolvers[suffix]
		if !st.AdapterUp || (!hasPolicy && (needsPolicy || !slices.Contains(st.DNSSuffixes, suffix))) {
			st.ReservedDomains = append(st.ReservedDomains, suffix)
		}
	}
	slices.Sort(st.ReservedDomains)
	return &st
}

// Remember only confirmed observations, never transient samples during 2FA.
// A missing dedicated NRPT policy cannot be replaced by a broader suffix.
func (w *Watcher) publish(st *configgen.OpenVPNRuntimeState) {
	w.lastState = st
	if !st.AdapterUp || (st.Driver != "tap" && st.Driver != "dco") {
		return
	}
	if w.workZones == nil {
		w.workZones = make(map[string]bool)
	}
	for _, suffix := range st.DNSSuffixes {
		if strings.Contains(strings.Trim(suffix, "."), ".") {
			_, policy := st.DomainResolvers[suffix]
			w.workZones[suffix] = w.workZones[suffix] || policy
		}
	}
}

type changeHandler func(context.Context, *configgen.OpenVPNRuntimeState) error

// SyncState takes an immediate snapshot for an explicit connect or settings
// change. Do not wait for a periodic sample before building the initial config.
func (w *Watcher) SyncState(getSettings func() model.AppSettings, onChanged changeHandler) *configgen.OpenVPNRuntimeState {
	settings := getSettings()
	if !settings.OpenVPN.Enabled || settings.DryRunMode {
		w.Stop()
		return &configgen.OpenVPNRuntimeState{}
	}
	now := w.detect(settings)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.revision++
	w.publish(w.withReservations(now))
	w.candidate, w.ticks = "", 0
	if w.cancel == nil {
		ctx, cancel := context.WithCancel(context.Background())
		w.cancel = cancel
		go w.loop(ctx, getSettings, onChanged)
	}
	return w.lastState
}

func (w *Watcher) Stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cancel != nil {
		w.cancel()
		w.cancel = nil
	}
	w.revision++
	w.lastState = &configgen.OpenVPNRuntimeState{}
	w.workZones, w.reconciled = nil, ""
	w.lastApplied = Fingerprint(nil)
	w.candidate, w.ticks, w.failed = "", 0, ""
}

func (w *Watcher) loop(ctx context.Context, getSettings func() model.AppSettings, onChanged changeHandler) {
	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.poll(ctx, getSettings, onChanged)
		}
	}
}

func (w *Watcher) poll(ctx context.Context, getSettings func() model.AppSettings, onChanged changeHandler) {
	w.mu.Lock()
	rev := w.revision
	w.mu.Unlock()
	settings := getSettings()
	if !settings.OpenVPN.Enabled || settings.DryRunMode || ctx.Err() != nil {
		return
	}
	raw := w.detect(settings)
	w.mu.Lock()
	if ctx.Err() != nil || rev != w.revision {
		w.mu.Unlock()
		return
	}
	st := w.withReservations(raw)
	fp := Fingerprint(st)
	if fp == w.lastApplied {
		w.candidate, w.ticks, w.failed = "", 0, ""
		w.publish(st)
		w.mu.Unlock()
		return
	}
	// Wait for three identical samples while OpenVPN installs DNS and routes.
	if fp != w.candidate {
		w.candidate, w.ticks = fp, 0
	}
	w.ticks++
	if w.ticks < 3 || (fp == w.failed && time.Now().Before(w.retryAfter)) {
		w.mu.Unlock()
		return
	}
	w.publish(st)
	w.candidate, w.ticks = "", 0
	w.mu.Unlock()

	// Serialize delivery without holding the watcher mutex. A connect in
	// progress may have observed this exact state while we were waiting.
	if onChanged != nil && onChanged(ctx, st) != nil {
		w.mu.Lock()
		if ctx.Err() == nil && fp != w.lastApplied {
			w.failed, w.retryAfter = fp, time.Now().Add(30*time.Second)
		}
		w.mu.Unlock()
	}
}
