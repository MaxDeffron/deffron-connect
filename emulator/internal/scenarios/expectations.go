package scenarios

import (
	"net/netip"
	"path"
	"slices"
	"strings"

	"net-dpi-emulator/internal/myvpnaudit"
	"net-dpi-emulator/internal/sim"
)

const (
	chromePath           = `C:\Program Files\Google\Chrome\Application\chrome.exe`
	rocketLeaguePath     = `C:\Program Files (x86)\Steam\steamapps\common\rocketleague\Binaries\Win64\RocketLeague.exe`
	deadlockPath         = `C:\Games\Deadlock\game\bin\win64\project8.exe`
	firefoxPath          = `C:\Program Files\Mozilla Firefox\firefox.exe`
	discordPath          = `C:\Users\Example\AppData\Local\Discord\app-1.0.0\Discord.exe`
	expectedYouTubeBlock = "blocked_expected_when_yt_dpi_off"
)

// OptionsFromSnapshot определяет ожидания по настройкам пользователя. Выбор DNS и
// маршрутов из active-config.json проверяется независимо от этих ожиданий.
func OptionsFromSnapshot(snap *myvpnaudit.Snapshot) SuiteOptions {
	st := snap.State.Settings
	opts := SuiteOptions{
		state:            &snap.State,
		YouTubeInDPI:     st.DPI.Enabled && snap.YouTubeInDPI,
		DiscordDirectDPI: st.DPI.Enabled && snap.DiscordInDPI && st.DPI.BypassVPNForDPI,
		discordInDPI:     st.DPI.Enabled && snap.DiscordInDPI,
		gamesInDPI:       st.DPI.Enabled && snap.GamesInDPI,
		DirectRuEnabled:  st.DirectRu,
		BlockRuAIMirrors: st.DirectRu && st.BlockForeignRuMirrors,
	}
	opts.RocketLeagueInApp = opts.selected(rocketLeaguePath)
	opts.DeadlockInApp = opts.selected(deadlockPath)
	opts.FirefoxDirect = st.PerApp.Mode == "blacklist" && opts.selected(firefoxPath)
	return opts
}

// Сравниваем пути Windows независимо от ОС стенда. Название карточки приложения
// не влияет на маршрут, а папка должна совпадать по полной границе компонента.
func windowsPath(s string) string {
	return path.Clean(strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), `\`, "/")))
}

func (o SuiteOptions) selected(exe string) bool {
	apps := o.state.Settings.PerApp
	if apps.Mode != "blacklist" && apps.Mode != "whitelist" {
		return false
	}
	exe = windowsPath(exe)
	for _, t := range apps.Targets {
		if !t.Enabled || strings.TrimSpace(t.Value) == "" {
			continue
		}
		v := windowsPath(t.Value)
		if t.Kind == "folder" {
			if strings.HasPrefix(exe, v+"/") {
				return true
			}
		} else if v == exe || v == path.Base(exe) {
			return true
		} else if dir := path.Dir(v); strings.HasPrefix(path.Base(dir), "app-") && strings.HasPrefix(exe, path.Dir(dir)+"/") {
			return true
		}
	}
	return false
}

func suffixMatch(domain, suffix string) bool {
	suffix = strings.TrimSpace(strings.ToLower(suffix))
	if strings.HasPrefix(suffix, ".") {
		return strings.HasSuffix(domain, suffix)
	}
	return domain == suffix || strings.HasSuffix(domain, "."+suffix)
}

func (o SuiteOptions) disabled(group, item string) bool {
	return slices.ContainsFunc(o.state.Settings.RuleOverrides.DisabledBuiltins[group], func(s string) bool {
		return strings.EqualFold(strings.TrimSpace(s), item)
	})
}

func (o SuiteOptions) disabledDomain(group, domain string) bool {
	return slices.ContainsFunc(o.state.Settings.RuleOverrides.DisabledBuiltins[group], func(s string) bool {
		return suffixMatch(domain, strings.TrimPrefix(s, "^"))
	})
}

func (o SuiteOptions) category(f sim.FlowRequest) (active, autoDirect, forceVPN bool) {
	st := o.state.Settings
	switch {
	case suffixMatch(f.Domain, "googlevideo.com"), suffixMatch(f.Domain, "youtube.com"):
		active = o.YouTubeInDPI && !o.disabledDomain("dpi_youtube", f.Domain)
		autoDirect = active && st.DPI.BypassVPNForDPI
	case f.ProcessPath == discordPath || f.Domain == "discord.com":
		disabled := o.disabledDomain("dpi_discord", f.Domain)
		active = o.discordInDPI && !disabled
		autoDirect = o.DiscordDirectDPI && active
		forceVPN = o.DiscordDirectDPI && disabled
	case f.ProcessPath == rocketLeaguePath:
		active = o.gamesInDPI && (f.Domain == "" && st.DPI.GameFilter != "tcp" || f.Domain != "" && !o.disabled("dpi_games", f.Domain))
	}
	if st.DPI.Enabled && st.DPI.BypassVPNForDPI && f.Domain != "" {
		for _, list := range [][]string{st.DPI.CustomDomains, st.RuleOverrides.AddedItems["dpi_web"]} {
			for _, d := range list {
				if suffixMatch(f.Domain, strings.TrimLeft(d, "^.")) {
					return true, true, forceVPN
				}
			}
		}
	}
	return active, autoDirect, forceVPN
}

// Пользовательское правило по IP не меняет выбор DNS. Правила доменов
// задают оба решения, и в каждом списке побеждает первое совпадение.
func (o SuiteOptions) customTargets(f sim.FlowRequest) (route, dns string) {
	for _, block := range []bool{true, false} {
		for _, r := range o.state.Settings.CustomRules {
			v := strings.TrimSpace(r.Value)
			if !r.Enabled || v == "" || (r.Outbound == "block") != block {
				continue
			}
			match := false
			switch r.Match {
			case "domain":
				match = strings.EqualFold(f.Domain, v)
			case "domain_suffix":
				match = suffixMatch(f.Domain, v)
			case "ip_cidr":
				// HTTP CONNECT supplies the host name before the peer IP is known.
				if f.MixedInbound != "" && f.Domain != "" {
					continue
				}
				ip, _ := netip.ParseAddr(f.DestIPv4)
				prefix, err := netip.ParsePrefix(v)
				match = v == f.DestIPv4 || (err == nil && prefix.Contains(ip))
			}
			if !match {
				continue
			}
			outbound, server := "vpn", "dns-remote"
			switch r.Outbound {
			case "block":
				outbound, server = "reject", "reject"
			case "direct":
				outbound, server = "direct", "dns-direct"
			}
			if route == "" {
				route = outbound
			}
			if r.Match != "ip_cidr" {
				return route, server
			}
		}
	}
	return route, ""
}

func (o SuiteOptions) applyExpectations(f *sim.FlowRequest) {
	st := o.state.Settings
	active, autoDirect, forceVPN := o.category(*f)
	selected := o.selected(f.ProcessPath)
	custom, customDNS := o.customTargets(*f)
	whitelist := st.PerApp.Mode == "whitelist"
	ruDomain := strings.HasSuffix(f.Domain, ".ru")
	ruDirect := st.DirectRu && (ruDomain && !o.disabled("ru_direct_domains", ".ru") ||
		f.Domain == "mail.yandex.ru" && (!o.disabled("ru_direct_domains", "yandex.ru") || !o.disabled("ru_direct_domains", f.Domain)))
	ruCIDR := st.DirectRu && f.MixedInbound == "" && f.Domain == "mail.yandex.ru" && !o.disabled("ru_direct_cidrs", "77.88.0.0/18")

	// Системный резолвер Windows не наследует маршрут процесса.
	switch {
	case f.Domain == "":
		f.ExpectDNS = ""
	case customDNS != "":
		f.ExpectDNS = customDNS
	case f.Domain == "openai.ru" && o.BlockRuAIMirrors && !o.disabled("ai_ru_block", f.Domain):
		f.ExpectDNS = "reject"
	case ruDirect || ruDomain && !st.DirectRu && whitelist:
		f.ExpectDNS = "dns-ru"
	case active && f.ProcessPath == rocketLeaguePath, autoDirect:
		f.ExpectDNS = "dns-direct"
		if st.DPI.UseRemoteDNS {
			f.ExpectDNS = "dns-remote"
			f.RemoteDNSForDPI = true
		}
	case forceVPN:
		f.ExpectDNS = "dns-remote"
	case st.EnableFakeDNS && !st.DPI.Enabled && !whitelist && st.PerApp.Mode != "blacklist":
		f.ExpectDNS = "dns-fake"
	default:
		f.ExpectDNS = "dns-remote"
	}

	// Порядок слоёв в MyVPN. Отклонённый DNS-запрос завершается до выбора маршрута.
	switch {
	case f.ExpectDNS == "reject":
		f.ExpectPath = "reject"
	case custom != "":
		f.ExpectPath = custom
	case st.PerApp.Mode == "blacklist" && selected, ruDirect || ruCIDR:
		f.ExpectPath = "direct"
	case whitelist && selected, forceVPN:
		f.ExpectPath = "vpn"
	case autoDirect, whitelist && !selected:
		f.ExpectPath = "direct"
	default:
		f.ExpectPath = "vpn"
	}
	if f.ExpectPath == "direct" {
		switch {
		case active:
			f.ExpectPath = "direct+dpi"
		case f.ProcessPath == firefoxPath && f.Domain == "www.youtube.com":
			f.ExpectPath = expectedYouTubeBlock
		}
	}
	f.ExpectZeroDPI = f.ExpectPath != "direct+dpi" && !(f.ProcessPath == deadlockPath && o.gamesInDPI)
}
