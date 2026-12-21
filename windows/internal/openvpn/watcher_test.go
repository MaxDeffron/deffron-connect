package openvpn

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"myvpn/internal/configgen"
	"myvpn/internal/model"
)

func TestWatchAcknowledgesOnlyAppliedSnapshot(t *testing.T) {
	settings := model.DefaultSettings()
	settings.OpenVPN.Enabled = true
	get := func() model.AppSettings { return settings }
	raw := &configgen.OpenVPNRuntimeState{}
	w := NewWatcher(func(model.AppSettings) *configgen.OpenVPNRuntimeState { return raw })
	// Drive the same polling logic deterministically, without a live timer.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w.cancel = cancel
	attempts := 0
	apply := func(_ context.Context, st *configgen.OpenVPNRuntimeState) error {
		attempts++
		if !w.Pending(st) {
			t.Fatal("observation was acknowledged before successful start")
		}
		if attempts == 1 {
			return errors.New("validation failed")
		}
		w.Applied(st)
		return nil
	}
	samples := func(n int) {
		for range n {
			w.poll(ctx, get, apply)
		}
	}
	samples(4)
	if attempts != 0 {
		t.Fatal("spurious restart while down")
	}
	raw = &configgen.OpenVPNRuntimeState{AdapterUp: true, Driver: "tap", InterfaceName: "Work", InterfaceIndex: 19, InterfaceLUID: 123}
	samples(2)
	stable := *raw
	stable.DNSSuffixes = []string{".int.example.ru"}
	stable.DomainResolvers = map[string][]string{".int.example.ru": {"10.42.1.5"}}
	raw = &stable
	samples(2)
	if attempts != 0 {
		t.Fatal("restarted during push of DNS and routes")
	}
	samples(1)
	if attempts != 1 || !w.Pending(raw) {
		t.Fatal("failed reconfiguration marked applied")
	}
	samples(5)
	if attempts != 1 {
		t.Fatal("failed reconfiguration spun in a loop")
	}
	w.retryAfter = time.Time{}
	samples(1)
	if attempts != 2 || w.Pending(raw) {
		t.Fatal("unchanged failed snapshot not retried")
	}
	samples(4)
	if attempts != 2 {
		t.Fatal("applied snapshot triggered another restart")
	}
	changed := stable
	changed.InterfaceLUID++
	raw = &changed
	samples(3)
	if attempts != 3 {
		t.Fatal("LUID reuse missed")
	}
	raw = &configgen.OpenVPNRuntimeState{}
	samples(3)
	st, pending := w.Snapshot()
	if pending || attempts != 4 || st.AdapterUp || !slices.Equal(st.ReservedDomains, stable.DNSSuffixes) || len(st.DomainResolvers) != 0 {
		t.Fatal("lost DNS reservation or retained a live resolver after disconnect")
	}
	samples(4)
	if attempts != 4 {
		t.Fatal("reservations caused a reload loop")
	}
	raw = &stable
	samples(3)
	if attempts != 5 || len(w.CurrentState().ReservedDomains) != 0 {
		t.Fatal("return to a known network didn't restore DNS")
	}
	w.Stop()
	if st, pending = w.Snapshot(); st.AdapterUp || pending || len(st.ReservedDomains) != 0 {
		t.Fatal("stop retained work state")
	}
}

func TestWatchDiscardsLateScanAndCancellation(t *testing.T) {
	s := model.DefaultSettings()
	s.OpenVPN.Enabled = true
	get := func() model.AppSettings { return s }
	st := &configgen.OpenVPNRuntimeState{AdapterUp: true, Driver: "dco", InterfaceName: "Work", InterfaceLUID: 77}
	w := NewWatcher(func(model.AppSettings) *configgen.OpenVPNRuntimeState { return st })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w.cancel = cancel
	fail := func(context.Context, *configgen.OpenVPNRuntimeState) error { t.Fatal("stale callback"); return nil }
	w.poll(ctx, get, fail)
	w.poll(ctx, get, fail)
	w.detect = func(model.AppSettings) *configgen.OpenVPNRuntimeState {
		w.detect = func(model.AppSettings) *configgen.OpenVPNRuntimeState {
			return &configgen.OpenVPNRuntimeState{InterfaceLUID: 99}
		}
		w.Applied(w.SyncState(get, fail))
		return st
	}
	w.poll(ctx, get, fail)
	if snap, pending := w.Snapshot(); snap.InterfaceLUID != 99 || pending {
		t.Fatal("late sample replaced explicit sync")
	}
	w.Stop()
	w.detect = func(model.AppSettings) *configgen.OpenVPNRuntimeState {
		t.Fatal("canceled watcher read OS")
		return nil
	}
	w.poll(ctx, get, fail)
}

func TestReconcileGuardAfterTransientChange(t *testing.T) {
	s := model.DefaultSettings()
	s.OpenVPN.Enabled = true
	get := func() model.AppSettings { return s }
	raw := &configgen.OpenVPNRuntimeState{AdapterUp: true, InterfaceName: "Work", Driver: "tap", InterfaceLUID: 44, DNSSuffixes: []string{".work.test"}, GatewayIPs: []string{"192.0.2.15"}}
	w := NewWatcher(func(model.AppSettings) *configgen.OpenVPNRuntimeState { return raw })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w.cancel = cancel
	w.Applied(w.SyncState(get, nil))
	observed := *raw
	observed.GatewayIPs = nil
	observed.ReservedDomains = []string{".old.test"}
	w.CheckGuard(SnapshotID(&observed))
	if w.Pending(raw) {
		t.Fatal("desktop-only settings caused a restart")
	}
	different := observed
	different.InterfaceLUID++
	calls := 0
	run := func() {
		w.CheckGuard(SnapshotID(&different))
		for range 3 {
			w.poll(ctx, get, func(_ context.Context, st *configgen.OpenVPNRuntimeState) error { calls++; w.Applied(st); return nil })
		}
	}
	run()
	if calls != 1 {
		t.Fatal("missed temporary change during elevation")
	}
	run()
	if calls != 1 {
		t.Fatal("persistent mismatch restarted repeatedly")
	}
	w.CheckGuard(SnapshotID(&observed))
	run()
	if calls != 2 {
		t.Fatal("ignored new mismatch after recovery")
	}
	down := &configgen.OpenVPNRuntimeState{}
	raw = down
	w.Applied(w.SyncState(get, nil))
	run()
	if calls != 3 {
		t.Fatal("stale work filters persisted at resume")
	}
}

func TestRememberMissingWorkPolicyWithSameSuffix(t *testing.T) {
	w := NewWatcher(nil)
	up := &configgen.OpenVPNRuntimeState{AdapterUp: true, Driver: "tap", DNSSuffixes: []string{".corp.test", ".branch.corp.test"}, DomainResolvers: map[string][]string{".branch.corp.test": {"10.42.0.2"}}}
	w.publish(up)
	partial := *up
	partial.DomainResolvers = nil
	if got := w.withReservations(&partial); !slices.Equal(got.ReservedDomains, []string{".branch.corp.test"}) {
		t.Fatalf("forgot a dedicated resolver: %+v", got)
	}
	if got := w.withReservations(up); len(got.ReservedDomains) != 0 {
		t.Fatal("restored policy still blocked")
	}
	w.Stop()
	if got := w.withReservations(&partial); len(got.ReservedDomains) != 0 {
		t.Fatal("retained work suffixes after disabling compatibility")
	}
}
