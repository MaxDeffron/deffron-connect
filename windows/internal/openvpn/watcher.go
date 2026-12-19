package openvpn

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"myvpn/internal/configgen"
	"myvpn/internal/model"
)

// Fingerprint строит детерминированную сигнатуру состояния OpenVPN для отслеживания изменений.
func Fingerprint(st *configgen.OpenVPNRuntimeState) string {
	if st == nil {
		return "down"
	}
	gateway := strings.Join(append([]string{st.ServerIP}, st.GatewayIPs...), ",")
	if !st.AdapterUp {
		if gateway == "" {
			return "down"
		}
		return "down|" + gateway
	}
	policies, _ := json.Marshal(st.DomainResolvers) // JSON orders map keys and preserves per-policy priority.
	return strings.Join([]string{
		"up", gateway,
		st.InterfaceName,
		strings.Join(st.RoutesCIDR, ","),
		strings.Join(st.DNSServers, ","),
		strings.Join(st.DNSSuffixes, ","),
		string(policies),
	}, "|")
}

// Watcher отслеживает появление, отключение или переподключение адаптера OpenVPN в реальном времени.
type Watcher struct {
	mu          sync.Mutex
	cancel      context.CancelFunc
	lastApplied string
	lastState   *configgen.OpenVPNRuntimeState
}

func NewWatcher() *Watcher {
	return &Watcher{
		lastApplied: "down",
		lastState:   &configgen.OpenVPNRuntimeState{AdapterUp: false},
	}
}

func (w *Watcher) CurrentState() *configgen.OpenVPNRuntimeState {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.lastState == nil {
		return &configgen.OpenVPNRuntimeState{AdapterUp: false}
	}
	cp := *w.lastState
	return &cp
}

// SyncState сразу обновляет текущее состояние и запускает/останавливает фоновое наблюдение.
func (w *Watcher) SyncState(getSettings func() model.AppSettings, onChanged func(st *configgen.OpenVPNRuntimeState)) *configgen.OpenVPNRuntimeState {
	settings := getSettings()
	if !settings.OpenVPN.Enabled {
		w.Stop()
		w.mu.Lock()
		w.lastState = &configgen.OpenVPNRuntimeState{AdapterUp: false}
		w.lastApplied = "down"
		w.mu.Unlock()
		return &configgen.OpenVPNRuntimeState{AdapterUp: false}
	}

	nowState := DetectLiveOpenVPN(settings)
	w.mu.Lock()
	w.lastState = nowState
	w.lastApplied = Fingerprint(nowState)
	alreadyRunning := w.cancel != nil
	if !alreadyRunning {
		ctx, cancel := context.WithCancel(context.Background())
		w.cancel = cancel
		go w.loop(ctx, getSettings, onChanged)
	}
	w.mu.Unlock()
	return nowState
}

func (w *Watcher) Stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cancel != nil {
		w.cancel()
		w.cancel = nil
	}
}

func (w *Watcher) loop(ctx context.Context, getSettings func() model.AppSettings, onChanged func(st *configgen.OpenVPNRuntimeState)) {
	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()

	var pendingFP string
	var stableTicks int
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			settings := getSettings()
			if !settings.OpenVPN.Enabled {
				return
			}
			st := DetectLiveOpenVPN(settings)
			if ctx.Err() != nil {
				return
			}
			fp := Fingerprint(st)

			w.mu.Lock()
			applied := w.lastApplied
			w.mu.Unlock()

			if fp == applied {
				pendingFP = ""
				stableTicks = 0
				continue
			}

			// Ждём 3 такта (~4.5 сек) стабилизации после подключения OpenVPN Connect (2FA/SSO + push routes),
			// чтобы не дёргать ядро посреди рукопожатия!
			if pendingFP != fp {
				pendingFP = fp
				stableTicks = 1
				continue
			}
			stableTicks++
			if stableTicks < 3 {
				continue
			}

			pendingFP = ""
			stableTicks = 0
			w.mu.Lock()
			w.lastState = st
			w.lastApplied = fp
			w.mu.Unlock()

			if onChanged != nil {
				onChanged(st)
			}
		}
	}
}
