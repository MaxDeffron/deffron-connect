// Package killswitch enforces a session-scoped outbound policy with Windows
// Filtering Platform. Only the process that owns the VPN core should arm it.
package killswitch

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"

	"myvpn/internal/model"
)

const name = "Deffron Connect kill switch"

// Guard owns one dynamic WFP session. The zero value is ready for use.
// Do not copy it after first use.
type Guard struct {
	mu      sync.Mutex
	session session
	layer   wf.SublayerID
	rules   []wf.RuleID
	work    model.OpenVPNGuardInfo
}

// Active reports whether the guard owns a committed policy.
func (g *Guard) Active() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.session != nil
}

// OpenVPNStatus describes only filters in the last committed policy.
// It contains no adapter names, addresses or DNS namespaces.
func (g *Guard) OpenVPNStatus() model.OpenVPNGuardInfo {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.work
}

// Arm installs or atomically replaces the policy. The caller supplies the
// trusted path used to start the bundled core, never a path from IPC.
func (g *Guard) Arm(settings model.AppSettings, corePath string) error {
	return g.arm(settings, corePath, inspectHost(settings), openSession)
}

func (g *Guard) arm(settings model.AppSettings, corePath string, host hostInfo, open func(*wf.Options) (session, error)) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	// Resolve paths before taking WFP's global transaction lock.
	rules, work, err := policy(settings, corePath, host)
	if err != nil {
		return err
	}
	for _, r := range rules {
		id, err := windows.GenerateGUID()
		if err != nil {
			return err
		}
		r.ID = wf.RuleID(id)
	}

	s, layer := g.session, g.layer
	if s == nil {
		id, err := windows.GenerateGUID()
		if err != nil {
			return err
		}
		layer = wf.SublayerID(id)
		s, err = open(&wf.Options{Name: name, Dynamic: true, TransactionStartTimeout: 3 * time.Second})
		if err != nil {
			return fmt.Errorf("open WFP session: %w", err)
		}
	}
	if err := replace(s, layer, g.rules, rules); err != nil {
		if g.session == nil {
			err = errors.Join(err, s.Close())
		}
		return fmt.Errorf("install WFP policy: %w", err)
	}
	g.session, g.layer, g.work = s, layer, work
	g.rules = g.rules[:0]
	for _, r := range rules {
		g.rules = append(g.rules, r.ID)
	}
	return nil
}

// Release closes this guard's session only. WFP removes all its dynamic
// objects on close or process termination. The wf handle is consumed even
// on a close error, which the caller must report.
func (g *Guard) Release() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.session == nil {
		return nil
	}
	err := g.session.Close()
	g.session, g.layer, g.rules = nil, wf.SublayerID{}, nil
	g.work = model.OpenVPNGuardInfo{}
	if err != nil {
		return fmt.Errorf("close WFP session: %w", err)
	}
	return nil
}

func replace(s session, layer wf.SublayerID, old []wf.RuleID, rules []*wf.Rule) (err error) {
	tx, err := s.begin()
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, tx.Abort())
		}
	}()
	if len(old) == 0 {
		if err := s.AddSublayer(&wf.Sublayer{ID: layer, Name: name, Weight: 0xffff}); err != nil {
			return fmt.Errorf("add sublayer: %w", err)
		}
	}
	for _, id := range old {
		if err := s.DeleteRule(id); err != nil {
			return fmt.Errorf("delete previous filter: %w", err)
		}
	}
	for _, r := range rules {
		r.Sublayer = layer
		if err := s.AddRule(r); err != nil {
			return fmt.Errorf("add %s: %w", r.Name, err)
		}
	}
	return tx.Commit()
}

// Keep native WFP calls behind a narrow interface so tests never open BFE.
type transaction interface {
	Commit() error
	Abort() error
}

type session interface {
	begin() (transaction, error)
	AddSublayer(*wf.Sublayer) error
	AddRule(*wf.Rule) error
	DeleteRule(wf.RuleID) error
	Close() error
}

type nativeSession struct{ *wf.Session }

func openSession(opts *wf.Options) (session, error) {
	s, err := wf.New(opts)
	if err != nil {
		return nil, err
	}
	return nativeSession{s}, nil
}

func (s nativeSession) begin() (transaction, error) { return s.BeginTransaction() }
