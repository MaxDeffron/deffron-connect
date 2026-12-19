package service

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"myvpn/internal/engine"
	"myvpn/internal/netguard"
)

const (
	sleepPollInterval = 2 * time.Second
	wakeJumpThreshold = 6 * time.Second
)

// SleepWakeGuardian отслеживает закрытие/открытие крышки MacBook (сон/пробуждение), смену сессии, DHCP-обновления и смену Wi-Fi сети,
// автоматически восстанавливая таблицы маршрутизации utun, системный резолвер scutil/mDNSResponder и сбрасывая зависшие сокеты.
type SleepWakeGuardian struct {
	daemon    *Daemon
	mu        sync.Mutex
	recoverMu sync.Mutex
	cancel    context.CancelFunc
}

func NewSleepWakeGuardian(d *Daemon) *SleepWakeGuardian {
	return &SleepWakeGuardian{daemon: d}
}

func (g *SleepWakeGuardian) Start() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.cancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	g.cancel = cancel
	go g.loop(ctx)
}

func (g *SleepWakeGuardian) Stop() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.cancel != nil {
		g.cancel()
		g.cancel = nil
	}
}

// DetectWallClockSleepJump возвращает true, если реальные настенные часы прыгнули вперёд сильнее порога сна
// (на macOS во время сна монотонное время замирает, а UnixNano прыгает на длительность сна).
func DetectWallClockSleepJump(prevUnixNano, nowUnixNano int64, threshold time.Duration) (bool, time.Duration) {
	if prevUnixNano <= 0 || nowUnixNano <= prevUnixNano {
		return false, 0
	}
	delta := time.Duration(nowUnixNano - prevUnixNano)
	return delta >= threshold, delta
}

func (g *SleepWakeGuardian) loop(ctx context.Context) {
	ticker := time.NewTicker(sleepPollInterval)
	defer ticker.Stop()

	lastWallNano := time.Now().UnixNano()
	lastPhysFP := PhysicalIPv4Fingerprint()
	wasOffline := lastPhysFP == ""
	var tickCount uint64

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tickCount++
			nowNano := time.Now().UnixNano()
			wokeUp, sleepDur := DetectWallClockSleepJump(lastWallNano, nowNano, wakeJumpThreshold)
			lastWallNano = nowNano

			curPhysFP := PhysicalIPv4Fingerprint()
			var netChanged bool
			if curPhysFP == "" {
				wasOffline = true
			} else {
				// Ловим как смену IP/интерфейса, так и переподключение к ТОЙ ЖЕ Wi-Fi сети с тем же DHCP IP после короткого сна/отключения!
				if wasOffline && lastPhysFP != "" {
					netChanged = true
				} else if lastPhysFP != "" && curPhysFP != lastPhysFP {
					netChanged = true
				}
				wasOffline = false
				lastPhysFP = curPhysFP
			}

			running, startedAt := g.daemon.runner.IsRunning()
			if !running {
				continue
			}

			if wokeUp {
				g.recoverTunnel(ctx, fmt.Sprintf("пробуждение MacBook после сна (%s)", sleepDur.Round(time.Second)), true)
				continue
			}
			if netChanged {
				g.recoverTunnel(ctx, fmt.Sprintf("переподключение Wi-Fi / сети (%s)", curPhysFP), true)
				continue
			}

			// Пассивный контроль целостности таблицы маршрутизации и системного DNS macOS каждые ~6 секунд
			// (защита от сброса маршрутов configd при смене сессии macOS или фоновом продлении DHCP-аренды без сна).
			if tickCount%3 == 0 && curPhysFP != "" && startedAt != nil && time.Since(*startedAt) >= 6*time.Second {
				if !IsTunnelRoutingAndDNSHealthy() {
					g.recoverTunnel(ctx, "восстановление сброшенных маршрутов utun / DNS macOS", false)
				}
			}
		}
	}
}

func (g *SleepWakeGuardian) recoverTunnel(ctx context.Context, reason string, scheduleDelayedRecheck bool) {
	g.recoverMu.Lock()
	defer g.recoverMu.Unlock()

	// 1. Ждём до 5 секунд, пока Wi-Fi (en0) получит IPv4 после открытия крышки MacBook
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if PhysicalIPv4Fingerprint() != "" {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(350 * time.Millisecond):
		}
	}

	g.ensureRoutesAndFlushSockets(ctx, reason)

	// 2. Повторная проверка через 3 секунды после пробуждения: на macOS DHCP-клиент configd часто перезаписывает
	// таблицу маршрутов и State:/Network/Global/DNS спустя 1.5–3 секунды после появления линка на en0!
	if scheduleDelayedRecheck {
		go func() {
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
			g.recoverMu.Lock()
			defer g.recoverMu.Unlock()
			running, _ := g.daemon.runner.IsRunning()
			if !running || PhysicalIPv4Fingerprint() == "" {
				return
			}
			if !IsTunnelRoutingAndDNSHealthy() {
				g.ensureRoutesAndFlushSockets(ctx, "повторная синхронизация после DHCP macOS")
			}
		}()
	}
}

func (g *SleepWakeGuardian) ensureRoutesAndFlushSockets(ctx context.Context, reason string) {
	running, _ := g.daemon.runner.IsRunning()
	if !running {
		return
	}

	// Проверяем ВСЕ 3 компонента: (1) адрес 172.20.0.1 на utun, (2) реальный маршрут в таблице ядра macOS -> utun, (3) системный DNS scutil!
	// На macOS после сна интерфейс utun обычно остаётся висеть с IP 172.20.0.1, но таблица маршрутов и DNS сбрасываются на en0!
	if !IsTunnelRoutingAndDNSHealthy() {
		if cfg := g.daemon.runner.LastConfig(); len(cfg) > 0 {
			if _, err := g.daemon.runner.Start(cfg); err == nil {
				netguard.FlushDNSCache()
				g.daemon.runner.AppendLog("info", "service", "Авто-восстановление ("+reason+"): маршруты utun и системный DNS macOS пересозданы")
				return
			}
		}
	}

	g.daemon.mu.Lock()
	port := g.daemon.clashPort
	secret := g.daemon.clashSecret
	g.daemon.mu.Unlock()

	clash := engine.NewClashClient(port, secret)
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	_ = clash.CloseAllConnections(cctx)
	cancel()

	netguard.FlushDNSCache()
	g.daemon.runner.AppendLog("info", "service", "Авто-восстановление ("+reason+"): зависшие сокеты сброшены, маршруты utun и DNS здоровы")
}

// IsTunnelRoutingAndDNSHealthy проверяет, что интерфейс utun активен, маршрут по умолчанию в ядре macOS идёт в utun, а системный DNS не затёрт роутером.
func IsTunnelRoutingAndDNSHealthy() bool {
	if !HasOurUtunAddress() {
		return false
	}
	if runtime.GOOS != "darwin" {
		return true
	}
	if !IsDarwinRouteViaUtun() {
		return false
	}
	if !IsDarwinSystemDNSHealthy() {
		return false
	}
	return true
}

// IsDarwinRouteViaUtun проверяет через `/sbin/route -n get 1.1.1.1`, что внешний трафик реально маршрутизируется в интерфейс utun*.
func IsDarwinRouteViaUtun() bool {
	if runtime.GOOS != "darwin" {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/sbin/route", "-n", "get", "1.1.1.1").Output()
	if err != nil {
		return false
	}
	iface := ParseDarwinRouteGetInterface(string(out))
	return strings.HasPrefix(strings.ToLower(iface), "utun")
}

// ParseDarwinRouteGetInterface извлекает имя интерфейса (`interface: utun4`) из вывода `route -n get`.
func ParseDarwinRouteGetInterface(output string) string {
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(strings.ToLower(line), "interface:") {
			_, val, ok := strings.Cut(line, ":")
			if ok {
				return strings.TrimSpace(val)
			}
		}
	}
	return ""
}

// IsDarwinSystemDNSHealthy проверяет через `scutil --dns`, что системный DNS macOS не был сброшен DHCP-клиентом обратно на роутер после сна.
func IsDarwinSystemDNSHealthy() bool {
	if runtime.GOOS != "darwin" {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/scutil", "--dns").Output()
	if err != nil {
		// Если scutil недоступен — не вызываем ложный рестарт, ориентируясь на route -n get
		return true
	}
	return ParseDarwinPrimaryDNSHealthy(string(out))
}

// ParseDarwinPrimaryDNSHealthy проверяет, что resolver #1 в `scutil --dns` указывает на наш туннельный DNS sing-box (172.20.0.2 / utun).
func ParseDarwinPrimaryDNSHealthy(scutilOut string) bool {
	inResolver1 := false
	foundAnyResolver := false
	for _, rawLine := range strings.Split(scutilOut, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "resolver #") {
			foundAnyResolver = true
			if line == "resolver #1" {
				inResolver1 = true
				continue
			}
			if inResolver1 {
				break
			}
		}
		if !inResolver1 {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "172.20.0.") || strings.Contains(lower, "(utun") {
			return true
		}
	}
	if !foundAnyResolver {
		return true
	}
	return false
}

// PhysicalIPv4Fingerprint строит краткий отпечаток активных физических интерфейсов (en0, en1...), исключая виртуальные туннели.
func PhysicalIPv4Fingerprint() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var parts []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		name := strings.ToLower(iface.Name)
		if strings.HasPrefix(name, "utun") || strings.HasPrefix(name, "tun") || strings.HasPrefix(name, "tap") ||
			strings.HasPrefix(name, "awdl") || strings.HasPrefix(name, "llw") || strings.HasPrefix(name, "bridge") {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
				if ip4 := ipNet.IP.To4(); ip4 != nil && !ip4.IsLinkLocalUnicast() {
					parts = append(parts, iface.Name+"="+ip4.String())
				}
			}
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

// HasOurUtunAddress проверяет, присутствует ли на одном из активных интерфейсов наш туннельный адрес 172.20.0.1.
func HasOurUtunAddress() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if strings.HasPrefix(a.String(), "172.20.0.1/") || a.String() == "172.20.0.1" {
				return true
			}
		}
	}
	return false
}
