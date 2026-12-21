package app

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"myvpn/internal/configgen"
	"myvpn/internal/model"
	"myvpn/internal/openvpn"
	"myvpn/internal/service"
)

func workSnapshot() *configgen.OpenVPNRuntimeState {
	return &configgen.OpenVPNRuntimeState{
		AdapterUp: true, InterfaceName: "Work", InterfaceIndex: 19, InterfaceLUID: 1234, Driver: "tap",
		RoutesCIDR: []string{"10.42.0.0/16"}, DNSServers: []string{"10.42.0.1"},
		DNSSuffixes:     []string{".int.example.ru"},
		DomainResolvers: map[string][]string{".int.example.ru": {"10.42.0.1", "10.42.0.2"}},
	}
}

func TestOpenVPNStatusSeparatesDiscoveryAndCommittedRules(t *testing.T) {
	s := model.DefaultSettings()
	s.OpenVPN.Enabled = true
	s.OpenVPN.CustomDomains = []string{"INT.Example.RU.", "extra.test"}
	st := workSnapshot()
	guard := model.OpenVPNGuardInfo{State: "ready", Routes: 1, DNS: 2, IfIndex: 19, IfLUID: 1234}
	got := openVPNInfo(s, st, false, true, false, guard)
	if got.Driver != "tap" || got.DNSCount != 2 || got.DomainsCount != 2 || got.GuardState != "ready" || got.GuardRoutes != 1 || got.GuardDNS != 2 {
		t.Fatalf("incorrect counts: %+v", got)
	}
	for _, tc := range []struct {
		pending, active, unknown bool
		want                     string
	}{
		{true, true, false, "updating"}, {false, true, true, "unknown"}, {false, false, false, ""},
	} {
		got := openVPNInfo(s, st, tc.pending, tc.active, tc.unknown, guard)
		if got.GuardState != tc.want || got.GuardDNS != 0 || got.GuardRoutes != 0 {
			t.Fatal("reported stale permissions", got)
		}
	}
	guard.IfLUID++
	if openVPNInfo(s, st, false, true, false, guard).GuardState != "unknown" {
		t.Fatal("reported ready on a recycled interface index")
	}
	guard.IfLUID--
	guard.DNS = 0
	if openVPNInfo(s, st, false, true, false, guard).GuardState != "unknown" {
		t.Fatal("reported ready without any DNS permissions")
	}
	guard.State = "no_dns"
	if openVPNInfo(s, st, false, true, false, guard).GuardState != "no_dns" {
		t.Fatal("missing DNS warning")
	}
	s.OpenVPN.Enabled = false
	if got := openVPNInfo(s, st, false, true, false, guard); got.AdapterUp || got.GuardState != "" || got.Driver != "" {
		t.Fatal("compatibility disabled")
	}
}

type workTestService struct {
	serviceClient
	ensure  error
	seen    []*configgen.OpenVPNRuntimeState
	onStart func()
}

func (s *workTestService) EnsureReady(context.Context, string, bool) error { return s.ensure }
func (s *workTestService) StartCore(_ context.Context, in configgen.BuildInput) (int, *bool, error) {
	s.seen = append(s.seen, in.OpenVPNState)
	if s.onStart != nil {
		s.onStart()
	}
	active := true
	return 123, &active, nil
}
func (s *workTestService) StopCore(context.Context) error { return nil }
func (s *workTestService) Status(context.Context) (*service.DaemonStatusResponse, error) {
	return &service.DaemonStatusResponse{Running: true, KillSwitchActive: true}, nil
}

func workController(t *testing.T, current *atomic.Pointer[configgen.OpenVPNRuntimeState]) (*Controller, *workTestService) {
	t.Helper()
	c := newTestController(t, t.TempDir())
	useSyntheticCore(c)
	s := &c.store.data.Settings
	s.Mode = model.ModeTUN
	s.OpenVPN.Enabled = true
	s.DirectRu, s.BlockForeignRuMirrors, s.KillSwitch = true, true, true
	s.Failover.Mode = "manual"
	svc := &workTestService{}
	c.svcClient = svc
	c.ovpnWatcher = openvpn.NewWatcher(func(model.AppSettings) *configgen.OpenVPNRuntimeState { return current.Load() })
	t.Cleanup(func() { c.ovpnWatcher.Stop(); _ = c.Disconnect(context.Background()) })
	return c, svc
}

func TestWorkFirstAndDeffronFirst(t *testing.T) {
	for _, workFirst := range []bool{true, false} {
		var current atomic.Pointer[configgen.OpenVPNRuntimeState]
		current.Store(&configgen.OpenVPNRuntimeState{})
		if workFirst {
			current.Store(workSnapshot())
		}
		c, svc := workController(t, &current)
		if err := c.Connect(t.Context()); err != nil {
			t.Fatal(err)
		}
		if len(svc.seen) != 1 || svc.seen[0].AdapterUp != workFirst {
			t.Fatal("wrong initial snapshot")
		}
		if !workFirst {
			current.Store(workSnapshot())
			st := c.SyncOpenVPNWatcher()
			svc.ensure = errors.New("synthetic service unavailable")
			if c.onOpenVPNChange(t.Context(), st) == nil || !c.ovpnWatcher.Pending(st) || !c.isConnected() {
				t.Fatal("failed reload consumed change")
			}
			svc.ensure = nil
			if err := c.onOpenVPNChange(t.Context(), st); err != nil {
				t.Fatal(err)
			}
			if len(svc.seen) != 2 || c.ovpnWatcher.Pending(st) {
				t.Fatal("lost or duplicated work restart")
			}
		}
		before := len(svc.seen)
		if err := c.onOpenVPNChange(t.Context(), current.Load()); err != nil || len(svc.seen) != before {
			t.Fatal("same adapter restarted twice")
		}
		current.Store(&configgen.OpenVPNRuntimeState{})
		st := c.SyncOpenVPNWatcher()
		if err := c.onOpenVPNChange(t.Context(), st); err != nil {
			t.Fatal(err)
		}
		if len(svc.seen) != before+1 || svc.seen[before].AdapterUp || len(svc.seen[before].ReservedDomains) != 1 {
			t.Fatal("work disconnect lost its DNS reservation")
		}
		current.Store(workSnapshot())
		st = c.SyncOpenVPNWatcher()
		if err := c.Disconnect(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := c.onOpenVPNChange(t.Context(), st); err != nil || len(svc.seen) != before+1 || c.isConnected() {
			t.Fatal("adapter event reversed a manual disconnect")
		}
	}
}

func TestWorkChangeDuringStartWaitsForOperation(t *testing.T) {
	var current atomic.Pointer[configgen.OpenVPNRuntimeState]
	current.Store(&configgen.OpenVPNRuntimeState{})
	c, svc := workController(t, &current)
	done := make(chan error, 1)
	svc.onStart = func() {
		svc.onStart = nil
		current.Store(workSnapshot())
		// The fresh observation arrives after validation, before StartCore
		// returns. Delivery must not miss it or deadlock the running start.
		st := c.SyncOpenVPNWatcher()
		go func() { done <- c.onOpenVPNChange(t.Context(), st) }()
	}
	if err := c.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil || len(svc.seen) != 2 || !svc.seen[1].AdapterUp {
			t.Fatal("work change lost", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("adapter callback deadlocked")
	}
}
