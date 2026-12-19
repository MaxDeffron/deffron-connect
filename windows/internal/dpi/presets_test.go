package dpi

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAllBundledZapretStrategiesParseCleanly(t *testing.T) {
	zapretRoot := filepath.Join("..", "..", "bin", "zapret")
	if _, err := os.Stat(filepath.Join(zapretRoot, "bin", "winws.exe")); err != nil {
		t.Skipf("bin/zapret ещё не подготовлен: %v", err)
	}

	presets, err := ListPresets(zapretRoot)
	if err != nil {
		t.Fatalf("ListPresets error: %v", err)
	}
	if len(presets) < 15 {
		t.Fatalf("ожидалось не менее 15 стратегий Zapret, найдено %d", len(presets))
	}
	if presets[0].ID != "general" {
		t.Fatalf("первой стратегией должна идти 'general', получено %q", presets[0].ID)
	}

	tmpRuntime := t.TempDir()
	for _, p := range presets {
		exe, args, err := PrepareCommand(zapretRoot, tmpRuntime, LaunchSpec{
			PresetID:         p.ID,
			GameFilter:       "all",
			IPSetMode:        "loaded",
			CustomDomains:    []string{"my-custom-game.net"},
			ExcludeServerIPs: []string{"198.51.100.44"},
			PhysicalIfIdx:    12,
		})
		if err != nil {
			t.Fatalf("стратегия %q не распарсилась: %v", p.ID, err)
		}
		if !strings.HasSuffix(strings.ToLower(exe), "winws.exe") {
			t.Fatalf("неожиданный путь winws.exe: %s", exe)
		}
		joined := strings.Join(args, " ")
		if args[0] != "--wf-iface=12" {
			t.Fatalf("ожидался --wf-iface=12 первым аргументом в %q, получено %q", p.ID, args[0])
		}
		if strings.Contains(joined, "%BIN%") || strings.Contains(joined, "%LISTS%") || strings.Contains(joined, "%GameFilter") {
			t.Fatalf("в стратегии %q остались нераскрытые переменные .bat: %s", p.ID, joined)
		}
		if strings.Contains(joined, "^!") {
			t.Fatalf("в стратегии %q остался неэкранированный символ ^!: %s", p.ID, joined)
		}
		if !strings.Contains(joined, "1024-65535") {
			t.Fatalf("в стратегии %q при GameFilter=all должен присутствовать диапазон 1024-65535: %s", p.ID, joined)
		}
		// Проверяем, что все ссылки на файлы .bin и .txt реально существуют на диске
		for _, a := range args {
			eq := strings.Index(a, "=")
			if eq < 0 {
				continue
			}
			val := a[eq+1:]
			if strings.HasSuffix(strings.ToLower(val), ".bin") || strings.HasSuffix(strings.ToLower(val), ".txt") {
				if _, statErr := os.Stat(val); statErr != nil {
					t.Fatalf("стратегия %q ссылается на несуществующий файл %s: %v", p.ID, val, statErr)
				}
			}
		}
	}

	// Проверяем файлы исключений и игровых доменов
	exclBytes, err := os.ReadFile(filepath.Join(tmpRuntime, "dpi", "lists", "ipset-exclude-user.txt"))
	if err != nil {
		t.Fatalf("не найден ipset-exclude-user.txt: %v", err)
	}
	if !strings.Contains(string(exclBytes), "198.51.100.44/32") || !strings.Contains(string(exclBytes), "172.20.0.0/30") {
		t.Fatalf("в ipset-exclude-user.txt отсутствуют исключения VPN/TUN:\n%s", string(exclBytes))
	}

	userDomBytes, _ := os.ReadFile(filepath.Join(tmpRuntime, "dpi", "lists", "list-general-user.txt"))
	if !strings.Contains(string(userDomBytes), "rocketleague.com") || !strings.Contains(string(userDomBytes), "my-custom-game.net") {
		t.Fatalf("в list-general-user.txt отсутствуют игровые/пользовательские домены:\n%s", string(userDomBytes))
	}

	// Проверяем режим GameFilter=off -> порт-заглушка 12 без висячих запятых
	_, offArgs, err := PrepareCommand(zapretRoot, tmpRuntime, LaunchSpec{
		PresetID:   "general",
		GameFilter: "off",
		IPSetMode:  "none",
	})
	if err != nil {
		t.Fatalf("PrepareCommand(GameFilter=off) ошибка: %v", err)
	}
	for _, a := range offArgs {
		if strings.HasSuffix(a, ",") || strings.Contains(a, ",,") || strings.HasSuffix(a, "=") {
			t.Fatalf("некорректный аргумент при выключенном GameFilter: %q", a)
		}
	}

	// Проверяем выборочное отключение YouTube в DPI + авто-фикс fooling=ts на ALT13
	_, hybArgs, err := PrepareCommand(zapretRoot, tmpRuntime, LaunchSpec{
		PresetID:             "general (ALT13)",
		GameFilter:           "all",
		IPSetMode:            "loaded",
		PhysicalIfIdx:        11,
		CategoriesConfigured: true,
		EnableGames:          true,
		EnableDiscord:        true,
		EnableYouTube:        false,
		EnableWeb:            true,
		AutoFixFoolingTS:     true,
	})
	if err != nil {
		t.Fatalf("PrepareCommand(ALT13 без YouTube) ошибка: %v", err)
	}
	googleBody, _ := os.ReadFile(filepath.Join(tmpRuntime, "dpi", "lists", "list-google.txt"))
	if strings.Contains(string(googleBody), "youtube.com") || strings.Contains(string(googleBody), "googlevideo.com") {
		t.Fatalf("при EnableYouTube=false в list-google.txt не должно оставаться YouTube:\n%s", string(googleBody))
	}
	if !strings.Contains(string(googleBody), "discordapp.net") {
		t.Fatalf("при EnableDiscord=true в list-google.txt должен сохраняться stable.dl2.discordapp.net:\n%s", string(googleBody))
	}
	exclUserBody, _ := os.ReadFile(filepath.Join(tmpRuntime, "dpi", "lists", "list-exclude-user.txt"))
	if !strings.Contains(string(exclUserBody), "youtube.com") || !strings.Contains(string(exclUserBody), "googlevideo.com") {
		t.Fatalf("при EnableYouTube=false домены YouTube обязаны попадать в list-exclude-user.txt:\n%s", string(exclUserBody))
	}
	hybJoined := strings.Join(hybArgs, " ")
	if strings.Contains(hybJoined, "fooling=ts") {
		t.Fatalf("при AutoFixFoolingTS=true fooling=ts должен заменяться на badseq: %s", hybJoined)
	}
}
