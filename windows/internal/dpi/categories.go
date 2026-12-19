package dpi

import (
	"strings"

	"myvpn/internal/rulescatalog"
)

// YouTubeDomains, DiscordDomains и GamingDomains ссылаются на единый каталог правил rulescatalog.
var (
	YouTubeDomains = rulescatalog.BuiltinDPIYouTubeDomains
	DiscordDomains = rulescatalog.BuiltinDPIDiscordDomains
	GamingDomains  = rulescatalog.BuiltinDPIGamingDomains
)

func isDiscordDomainLine(line string) bool {
	s := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(line), "^"))
	return strings.Contains(s, "discord") || s == "dis.gd"
}

func isYouTubeDomainLine(line string) bool {
	s := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(line), "^"))
	if isDiscordDomainLine(s) {
		return false
	}
	return strings.Contains(s, "youtube") || strings.Contains(s, "youtu.be") ||
		strings.Contains(s, "googlevideo") || strings.Contains(s, "ytimg") ||
		strings.Contains(s, "ggpht") || strings.HasPrefix(s, "yt3.") ||
		strings.HasPrefix(s, "yt4.") || strings.HasPrefix(s, "jnn-pa.")
}

// filterWinwsProfilesAndFooling адаптирует массив аргументов winws.exe под включённые категории DPI и режим TCP Timestamps ОС.
func filterWinwsProfilesAndFooling(args []string, enableGames, enableDiscord, enableWeb, adaptTS bool) ([]string, bool) {
	var globalArgs []string
	var blocks [][]string
	var cur []string
	inProfiles := false

	for _, a := range args {
		if a == "--new" {
			if len(cur) > 0 {
				blocks = append(blocks, cur)
				cur = nil
			}
			inProfiles = true
			continue
		}
		if !inProfiles && strings.HasPrefix(a, "--wf-") {
			if !enableDiscord && strings.HasPrefix(a, "--wf-udp=") {
				a = removePortTokenCSV(a, "19294-19344", "50000-50100")
			}
			globalArgs = append(globalArgs, a)
			continue
		}
		inProfiles = true
		cur = append(cur, a)
	}
	if len(cur) > 0 {
		blocks = append(blocks, cur)
	}

	var kept [][]string
	adaptedAnyTS := false

	for _, blk := range blocks {
		joined := strings.ToLower(strings.Join(blk, " "))
		// 1. Отключаем профили голоса и медиа Discord, если категория Discord выключена
		if !enableDiscord && (strings.Contains(joined, "filter-l7=discord") || strings.Contains(joined, "hostlist-domains=discord.media")) {
			continue
		}
		// 2. Отключаем игровые блоки с портом-заглушкой 12, если категория Игр выключена
		if !enableGames && (strings.Contains(joined, "--filter-tcp=12 ") || strings.HasSuffix(joined, "--filter-tcp=12") ||
			strings.Contains(joined, "--filter-udp=12 ") || strings.HasSuffix(joined, "--filter-udp=12")) {
			continue
		}
		// 3. Если выключена категория общих веб-сайтов/CDN — пропускаем широкие ipset-all блоки на 80/443 (не трогая игровые 1024-65535!)
		if !enableWeb && strings.Contains(joined, "ipset-all.txt") &&
			(strings.Contains(joined, "--filter-tcp=80,443") || strings.Contains(joined, "--filter-udp=443")) {
			continue
		}

		if adaptTS {
			for i, tok := range blk {
				if strings.HasPrefix(tok, "--dpi-desync-fooling=") {
					fixed, changed := replaceFoolingTSToken(strings.TrimPrefix(tok, "--dpi-desync-fooling="))
					if changed {
						blk[i] = "--dpi-desync-fooling=" + fixed
						adaptedAnyTS = true
					}
				}
			}
		}
		kept = append(kept, blk)
	}

	out := append([]string{}, globalArgs...)
	for i, blk := range kept {
		if i > 0 {
			out = append(out, "--new")
		}
		out = append(out, blk...)
	}
	return out, adaptedAnyTS
}

func replaceFoolingTSToken(csv string) (string, bool) {
	parts := strings.Split(csv, ",")
	changed := false
	seen := map[string]bool{}
	var out []string
	for _, p := range parts {
		t := strings.TrimSpace(p)
		if t == "" {
			continue
		}
		if strings.EqualFold(t, "ts") {
			t = "badseq"
			changed = true
		}
		low := strings.ToLower(t)
		if !seen[low] {
			seen[low] = true
			out = append(out, t)
		}
	}
	return strings.Join(out, ","), changed
}

func removePortTokenCSV(arg string, drop ...string) string {
	k, v, ok := strings.Cut(arg, "=")
	if !ok {
		return arg
	}
	dropSet := map[string]bool{}
	for _, d := range drop {
		dropSet[d] = true
	}
	var kept []string
	for _, item := range strings.Split(v, ",") {
		t := strings.TrimSpace(item)
		if t != "" && !dropSet[t] {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		kept = []string{"443"}
	}
	return k + "=" + strings.Join(kept, ",")
}
