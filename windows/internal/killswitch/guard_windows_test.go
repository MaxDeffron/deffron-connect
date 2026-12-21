package killswitch

import (
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/tailscale/wf"

	"myvpn/internal/model"
)

const (
	testCore = `C:\Program Files\Deffron Connect\bin\sing-box.exe`
	testApp  = `C:\Apps\Direct App.exe`
	testSvc  = `C:\Windows\System32\svchost.exe`
)

func fakeHost() hostInfo {
	return hostInfo{serviceHost: testSvc, resolve: func(path string) (string, error) {
		if strings.Contains(path, "missing") {
			return "", errors.New("missing")
		}
		return strings.ToLower(path), nil
	}}
}

var injected = errors.New("injected failure")

// The fake only publishes staged updates on commit. A test never calls
// Guard.Arm, wf.New, wf.AppID, or any filter or interface API.
type fakeSession struct {
	t                     *testing.T
	fail                  string
	layer                 wf.SublayerID
	live, staged          map[wf.RuleID]*wf.Rule
	opens, aborts, closes int
}

func (s *fakeSession) open(o *wf.Options) (session, error) {
	s.opens++
	if !o.Dynamic || o.TransactionStartTimeout <= 0 {
		s.t.Fatal("expected a dynamic session and bounded transaction timeout")
	}
	if s.fail == "open" {
		return nil, injected
	}
	s.live = make(map[wf.RuleID]*wf.Rule)
	return s, nil
}

func (s *fakeSession) begin() (transaction, error) {
	if s.fail == "begin" {
		return nil, injected
	}
	s.staged = maps.Clone(s.live)
	return s, nil
}

func (s *fakeSession) AddSublayer(layer *wf.Sublayer) error {
	if layer.Persistent || layer.ID.IsZero() || !s.layer.IsZero() || s.staged == nil {
		s.t.Fatal("invalid sublayer creation")
	}
	s.layer = layer.ID
	if s.fail == "layer" {
		return injected
	}
	return nil
}

func (s *fakeSession) DeleteRule(id wf.RuleID) error {
	if s.staged[id] == nil {
		s.t.Fatal("deleting unowned filter")
	}
	if s.fail == "delete" {
		return injected
	}
	delete(s.staged, id)
	return nil
}

func (s *fakeSession) AddRule(r *wf.Rule) error {
	if r.ID.IsZero() || s.staged[r.ID] != nil || r.Sublayer != s.layer || r.Persistent || r.BootTime || r.HardAction != (r.Action == wf.ActionBlock) {
		s.t.Fatal("invalid rule")
	}
	if s.fail == "add" && len(s.staged) == 1 {
		return injected
	}
	s.staged[r.ID] = r
	return nil
}

func (s *fakeSession) Commit() error {
	if s.fail == "commit" {
		return injected
	}
	s.live, s.staged = s.staged, nil
	return nil
}

func (s *fakeSession) Abort() error {
	s.aborts++
	s.staged = nil
	return nil
}

func (s *fakeSession) Close() error {
	s.closes++
	s.live = nil
	if s.fail == "close" {
		return injected
	}
	return nil
}

func TestAtomicRearmAndRelease(t *testing.T) {
	var g Guard
	s := &fakeSession{t: t}
	settings := model.DefaultSettings()
	arm := func() error { return g.arm(settings, testCore, fakeHost(), s.open) }
	if g.Active() || g.Release() != nil {
		t.Fatal("zero-value guard is active")
	}
	if err := arm(); err != nil || !g.Active() || len(s.live) == 0 {
		t.Fatalf("first arm failed: %v", err)
	}
	before := maps.Clone(s.live)
	settings.BypassLAN = false
	for _, fail := range []string{"begin", "delete", "add", "commit"} {
		s.fail = fail
		if err := arm(); !errors.Is(err, injected) || !g.Active() || !maps.Equal(s.live, before) || s.staged != nil {
			t.Fatalf("failed %s changed active policy, got %v", fail, err)
		}
	}
	if s.aborts != 3 || s.closes != 0 {
		t.Fatal("unexpected cleanup during rearm")
	}
	s.fail = ""
	if err := arm(); err != nil || s.opens != 1 || len(s.live) >= len(before) || len(s.live) == 0 {
		t.Fatalf("atomic rearm failed: %v", err)
	}
	for id := range before {
		if s.live[id] != nil {
			t.Fatal("stale rule")
		}
	}
	if g.Release() != nil || g.Active() || g.Release() != nil || s.closes != 1 {
		t.Fatal("release must be idempotent")
	}
}

func TestFirstArmFailureAndCloseError(t *testing.T) {
	for _, fail := range []string{"open", "begin", "layer", "add", "commit", "close"} {
		t.Run(fail, func(t *testing.T) {
			var g Guard
			s := &fakeSession{t: t, fail: fail}
			err := g.arm(model.DefaultSettings(), testCore, fakeHost(), s.open)
			if fail == "close" {
				if err != nil || !g.Active() {
					t.Fatal(err)
				}
				err = g.Release()
			}
			if !errors.Is(err, injected) || g.Active() || s.staged != nil || (fail != "open" && s.closes != 1) {
				t.Fatalf("incorrect cleanup: %v", err)
			}
		})
	}
}

func TestRefuseInvalidArmBeforeOpeningWFP(t *testing.T) {
	settings := model.DefaultSettings()
	var g Guard
	s := &fakeSession{t: t}
	for _, path := range []string{"sing-box.exe", `C:\bad.exe`, `C:\missing\sing-box.exe`, `\\share\bin\sing-box.exe`, `C:\..\sing-box.exe`} {
		if g.arm(settings, path, fakeHost(), s.open) == nil {
			t.Fatalf("accepted core %q", path)
		}
	}
	settings.DryRunMode = true
	if g.arm(settings, testCore, fakeHost(), s.open) == nil {
		t.Fatal("accepted dry run")
	}
	settings.DryRunMode = false
	settings.Mode = model.ModeSystemProxy
	if g.arm(settings, testCore, fakeHost(), s.open) == nil || s.opens != 0 {
		t.Fatal("opened for non-TUN mode")
	}
}
