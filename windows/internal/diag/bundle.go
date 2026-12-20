package diag

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"

	"myvpn/internal/configgen"
	"myvpn/internal/model"
	"myvpn/internal/netguard"
)

// BundleInput содержит все данные для формирования безопасного диагностического пакета.
type BundleInput struct {
	English    bool
	Status     model.RuntimeStatus
	Settings   model.AppSettings
	ConfigJSON []byte
	ConfigErr  error
	Adapters   []netguard.AdapterSummary
	RecentLogs []model.LogEntry
}

// BuildSafeDebugBundle собирает Markdown-отчёт из обезличенных данных.
func BuildSafeDebugBundle(in BundleInput) string {
	localize := func(ru, en string) string {
		if in.English {
			return en
		}
		return ru
	}
	var b strings.Builder
	st, s := in.Status, in.Settings
	b.WriteString("# Deffron Connect Safe Debug Bundle\n\n")
	fmt.Fprintf(&b, "- **Generated** `%s` | **Arch** `%s` | **Core** `%s`\n",
		time.Now().Format(time.DateTime), runtime.GOARCH, coreVersion(st.SingBoxVersion))
	fmt.Fprintf(&b, "- **State** `%s` | **Mode** `%s` | profile=%t, self_heal=%t\n",
		known(string(st.State), "disconnected", "connecting", "connected", "stopping", "error"),
		known(string(st.Mode), "tun", "system_proxy", "tun_and_proxy"), st.ActiveProfileID != "", st.SelfHealTriggered != "")
	if !s.DryRunMode {
		fmt.Fprintf(&b, "- **Windows Service** installed=%t, running=%t, app_is_admin=%t\n",
			st.Service.Installed, st.Service.Running, st.Service.IsAdmin)
		fmt.Fprintf(&b, "- **Kill Switch** armed=%t | **Failover** %s\n", st.KillSwitchActive,
			known(st.Failover.State, "idle", "checking", "switching", "waiting", "switched"))
		work := st.OpenVPN
		fmt.Fprintf(&b, "- **OpenVPN** enabled=%t, adapter_up=%t, driver=%s, routes=%d, dns_servers=%d, zones=%d\n",
			s.OpenVPN.Enabled, work.AdapterUp, known(work.Driver, "tap", "dco", "other"),
			work.RoutesCount, work.DNSCount, work.DomainsCount)
		if work.GuardState != "" {
			fmt.Fprintf(&b, "- **OpenVPN Kill Switch** state=%s, allowed_routes=%d, allowed_dns=%d\n",
				known(work.GuardState, "waiting", "unsupported", "updating", "no_routes", "no_dns", "ready", "unknown"),
				work.GuardRoutes, work.GuardDNS)
		}
		fmt.Fprintf(&b, "- **DPI** enabled=%t, available=%t, running=%t, error=%t\n",
			s.DPI.Enabled, st.DPI.Available, st.DPI.Running, st.DPI.LastError != "")
	}
	if st.LastError != "" {
		fmt.Fprintf(&b, "- **Last Error** `%s`\n", SanitizeLogText(st.LastError))
	}

	b.WriteString(localize("\n## 1. Параметры клиента\n```json\n", "\n## 1. Client settings\n```json\n"))
	b.WriteString(formatJSON(settingsSummary(s)))
	b.WriteString("\n```\n")

	b.WriteString(localize("\n## 2. Сетевые интерфейсы\n", "\n## 2. Network interfaces\n"))
	if s.DryRunMode {
		b.WriteString(localize("Сбор данных отключён в режиме Dry-Run.\n", "Adapter collection disabled in dry-run mode.\n"))
	} else {
		b.WriteString("```json\n")
		b.WriteString(formatJSON(adapterSummary(in.Adapters)))
		b.WriteString("\n```\n")
	}

	b.WriteString(localize("\n## 3. Сводка сгенерированного конфига sing-box\n", "\n## 3. Generated sing-box configuration\n"))
	if in.ConfigErr != nil {
		fmt.Fprintf(&b, localize("Ошибка генерации — `%s`\n", "Configuration error — `%s`\n"), configErrorSummary(in.ConfigErr))
	} else {
		fmt.Fprintf(&b, localize("В каждом списке показано до %d элементов.\n```json\n", "Each list shows up to %d items.\n```json\n"), maxConfigItems)
		b.WriteString(SanitizeSingConfigJSON(in.ConfigJSON))
		b.WriteString("\n```\n")
	}

	const maxLogEntries = 40
	fmt.Fprintf(&b, localize("\n## 4. Категории последних событий (до %d)\n```text\n", "\n## 4. Recent events by category (up to %d)\n```text\n"), maxLogEntries)
	if len(in.RecentLogs) == 0 {
		b.WriteString(localize("(логов пока нет)\n", "(no events yet)\n"))
	}
	for _, entry := range in.RecentLogs[max(0, len(in.RecentLogs)-maxLogEntries):] {
		stamp := "--:--:--"
		if tm, err := time.Parse(time.TimeOnly, entry.Time); err == nil {
			stamp = tm.Format(time.TimeOnly)
		}
		source := known(entry.Source, "client", "core", "service", "daemon", "dpi")
		fmt.Fprintf(&b, "[%s] [%s/%s] %s\n", stamp, source, logLevel(entry.Level), SanitizeLogText(entry.Message))
	}
	b.WriteString("```\n")
	if !in.English {
		return b.String()
	}
	// Translate only sanitized event labels. Never interpolate raw errors.
	return strings.NewReplacer(
		"нет серверов", "no servers",
		"неподдерживаемый протокол", "unsupported protocol",
		"не удалось разобрать JSON конфига для маскирования", "invalid configuration JSON",
		configgen.ErrPortConflict.Error(), "Local proxy and API ports must be different",
		configgen.ErrInvalidDNS.Error(), "Check the DNS server address and port",
	).Replace(b.String())
}

func configErrorSummary(err error) string {
	// Сохраняем известную причину ошибки без контекста, который добавил вызывающий код.
	for _, cause := range []error{configgen.ErrPortConflict, configgen.ErrInvalidDNS} {
		if errors.Is(err, cause) {
			return cause.Error()
		}
	}
	return SanitizeLogText(err.Error())
}

// Не сериализуем исходный AppSettings. Настройки содержат пользовательские пути,
// правила, имена профилей и секреты, а в будущих версиях могут появиться новые поля.
func settingsSummary(s model.AppSettings) map[string]any {
	return map[string]any{
		"kill_switch":              s.KillSwitch,
		"failover_mode":            known(s.Failover.Mode, "smart", "same_country", "priority", "manual"),
		"active_server_checks":     s.Failover.BackgroundChecks,
		"auto_return":              s.Failover.AutoReturn,
		"mixed_port":               s.MixedPort,
		"clash_api_port":           s.ClashAPIPort,
		"clash_auth":               s.ClashAPISecret != "",
		"mtu":                      s.MTU,
		"strict_route":             s.StrictRoute,
		"dry_run_mode":             s.DryRunMode,
		"remote_dns":               resolver(s.RemoteDNS),
		"direct_dns":               resolver(s.DirectDNS),
		"domain_strategy":          known(string(s.DomainStrategy), "prefer_ipv4", "prefer_ipv6", "ipv4_only", "as_is"),
		"enable_fake_dns":          s.EnableFakeDNS,
		"tls_tricks":               s.TLSTricks,
		"bypass_lan":               s.BypassLAN,
		"block_webrtc":             s.BlockWebRTC,
		"direct_ru":                s.DirectRu,
		"block_foreign_ru_mirrors": s.BlockForeignRuMirrors,
		"log_level":                logLevel(s.LogLevel),
		"use_service":              s.UseService,
		"service_autostart":        s.ServiceAutostart,
		"per_app_mode":             known(string(s.PerApp.Mode), "global", "whitelist", "blacklist"),
		"per_app_targets":          len(s.PerApp.Targets),
		"custom_rules":             len(s.CustomRules),
		"openvpn_enabled":          s.OpenVPN.Enabled,
		"openvpn_domains":          len(s.OpenVPN.CustomDomains),
		"openvpn_cidrs":            len(s.OpenVPN.CustomCIDRs),
		"dpi_enabled":              s.DPI.Enabled,
		"dpi_bypass_vpn":           s.DPI.BypassVPNForDPI,
	}
}

func adapterSummary(adapters []netguard.AdapterSummary) []map[string]any {
	out := make([]map[string]any, 0, len(adapters))
	for _, a := range adapters {
		name := strings.ToLower(a.Name)
		out = append(out, map[string]any{
			"up":                a.Up,
			"mtu":               a.MTU,
			"address_count":     len(a.Addresses),
			"looks_like_tunnel": strings.Contains(name, "tun") || strings.Contains(name, "vpn"),
		})
	}
	return out
}
