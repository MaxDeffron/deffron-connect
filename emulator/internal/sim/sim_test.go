package sim_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"net-dpi-emulator/internal/sim"
)

func TestDetectorNaiveVsGatewayAware(t *testing.T) {
	host := sim.DefaultUserPCTopology()
	if got := sim.SimulateNaivePhysicalDetector(host); got != 0 {
		t.Fatalf("ожидался баг наивного детектора (0 при наличии OpenVPN TAP с MAC), получено %d", got)
	}
	if got := sim.SimulateGatewayAwarePhysicalDetector(host); got != host.PhysicalIfIdx {
		t.Fatalf("шлюзовой детектор должен находить IfIdx=%d, получено %d", host.PhysicalIfIdx, got)
	}
}

func TestCollisionAndCleanSeparation(t *testing.T) {
	tmp := t.TempDir()
	mustWrite := func(name, body string) string {
		p := filepath.Join(tmp, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	googleList := mustWrite("list-google.txt", "youtube.com\ngooglevideo.com\n")
	genList := mustWrite("list-general.txt", "discord.com\ndiscord.gg\npsynet.gg\n")
	exclList := mustWrite("list-exclude.txt", "yandex.ru\n")
	ipsetAll := mustWrite("ipset-all.txt", "104.18.0.0/16\n172.64.0.0/13\n")
	ipsetExcl := mustWrite("ipset-exclude.txt", "127.0.0.0/8\n172.20.0.0/30\n")

	cfgJSON := `{
		"dns": {
			"servers": [{"tag":"dns-remote"},{"tag":"dns-direct"},{"tag":"dns-ru"}],
			"rules": [
				{"domain":["openai.ru"],"action":"reject"},
				{"domain_suffix":["yandex.ru"],"server":"dns-ru","strategy":"ipv4_only"},
				{"domain_suffix":["psynet.gg","discord.com"],"server":"dns-direct","strategy":"ipv4_only"}
			],
			"final": "dns-remote",
			"strategy": "ipv4_only"
		},
		"inbounds": [{"type":"tun","address":["172.20.0.1/30","fdfe:dcba:9875::1/126"]}],
		"route": {
			"rules": [
				{"ip_version":6,"action":"reject"},
				{"action":"sniff"},
				{"domain":["openai.ru"],"action":"reject"},
				{"process_name":["RocketLeague.exe"],"outbound":"direct"},
				{"domain_suffix":["discord.com"],"outbound":"direct"},
				{"domain_suffix":["yandex.ru"],"outbound":"direct"}
			],
			"final": "proxy-select"
		}
	}`

	sb, err := sim.LoadSingBoxFromJSON([]byte(cfgJSON), "")
	if err != nil {
		t.Fatalf("LoadSingBoxFromJSON: %v", err)
	}
	host := sim.DefaultUserPCTopology()

	// 1. Плохой режим: без --wf-iface + fooling=ts + YouTube включён в DPI
	badArgs := []string{
		"--wf-tcp=80,443,1024-65535",
		"--wf-udp=443,1024-65535",
		"--filter-tcp=443",
		"--hostlist=" + googleList,
		"--dpi-desync=fake,multisplit",
		"--dpi-desync-fooling=ts",
		"--new",
		"--filter-tcp=443",
		"--hostlist=" + genList,
		"--hostlist-exclude=" + exclList,
		"--ipset-exclude=" + ipsetExcl,
		"--dpi-desync=fake,multisplit",
		"--dpi-desync-fooling=ts",
	}
	badWinws, err := sim.LoadWinwsFromArgs("general (ALT13)", badArgs)
	if err != nil {
		t.Fatal(err)
	}

	badEng := &sim.Engine{Host: host, SingBox: sb, Winws: badWinws}

	ytFlow := sim.FlowRequest{
		Name:          "Chrome -> YouTube",
		ProcessName:   "chrome.exe",
		Network:       "tcp",
		Domain:        "rr1.googlevideo.com",
		DestIPv4:      "142.250.74.14",
		DestPort:      443,
		L7Proto:       "tls",
		ExpectPath:    "vpn",
		ExpectZeroDPI: true,
	}
	trYT := badEng.TraceFlow(ytFlow)
	if !trYT.TunCapturedByDPI || trYT.DeliveredOK {
		t.Fatalf("эмулятор обязан ловить TUN_DPI_COLLISION без --wf-iface, получено: %+v", trYT)
	}

	rlFlow := sim.FlowRequest{
		Name:        "Rocket League -> PsyNet",
		ProcessName: "RocketLeague.exe",
		Network:     "tcp",
		Domain:      "psynet.gg",
		DestIPv4:    "104.18.10.20",
		DestPort:    443,
		L7Proto:     "tls",
		ExpectPath:  "direct+dpi",
	}
	trRL := badEng.TraceFlow(rlFlow)
	if trRL.DeliveredOK || !strings.Contains(strings.Join(trRL.Issues, " "), "FOOLING_TS_WITHOUT_OS_TIMESTAMPS") {
		t.Fatalf("эмулятор обязан ловить FOOLING_TS_WITHOUT_OS_TIMESTAMPS на ALT13, получено: %+v", trRL)
	}

	// 2. Исправленный режим (v2): --wf-iface=11 + YouTube в exclude + стратегия без ts (md5sig/badseq)
	exclWithYT := mustWrite("list-exclude-yt.txt", "yandex.ru\nyoutube.com\ngooglevideo.com\nyoutu.be\n")
	emptyGoogle := mustWrite("list-google-off.txt", "domain.example.abc\n")
	goodArgs := []string{
		"--wf-iface=11",
		"--wf-tcp=80,443,1024-65535",
		"--wf-udp=443,1024-65535",
		"--filter-tcp=443",
		"--hostlist=" + emptyGoogle,
		"--hostlist-exclude=" + exclWithYT,
		"--dpi-desync=fake,multisplit",
		"--dpi-desync-fooling=md5sig",
		"--new",
		"--filter-tcp=443",
		"--hostlist=" + genList,
		"--hostlist-exclude=" + exclWithYT,
		"--ipset=" + ipsetAll,
		"--ipset-exclude=" + ipsetExcl,
		"--dpi-desync=fake,multisplit",
		"--dpi-desync-fooling=md5sig",
	}
	goodWinws, err := sim.LoadWinwsFromArgs("general", goodArgs)
	if err != nil {
		t.Fatal(err)
	}
	goodEng := &sim.Engine{Host: host, SingBox: sb, Winws: goodWinws}

	trYTGood := goodEng.TraceFlow(ytFlow)
	if !trYTGood.DeliveredOK || trYTGood.TunCapturedByDPI || len(trYTGood.Issues) > 0 {
		t.Fatalf("в исправленном режиме YouTube должен чисто идти через VPN без DPI: %+v", trYTGood)
	}

	trRLGood := goodEng.TraceFlow(rlFlow)
	if !trRLGood.DeliveredOK || !trRLGood.PhysicalMatchedDPI || len(trRLGood.Issues) > 0 {
		t.Fatalf("в исправленном режиме Rocket League должна пробивать ТСПУ напрямую через DPI: %+v", trRLGood)
	}

	yaFlow := sim.FlowRequest{
		Name:          "Chrome -> mail.yandex.ru",
		ProcessName:   "chrome.exe",
		Network:       "tcp",
		Domain:        "mail.yandex.ru",
		DestIPv4:      "77.88.21.37",
		DestIPv6:      "2a02:6b8:a::a",
		DestPort:      443,
		L7Proto:       "tls",
		ExpectPath:    "direct",
		ExpectZeroDPI: true,
	}
	trYa := goodEng.TraceFlow(yaFlow)
	if !trYa.DeliveredOK || trYa.SelectedIPFamily != 4 || len(trYa.Issues) > 0 {
		t.Fatalf("Яндекс Почта должна мгновенно фоллбэчиться на IPv4 direct без потерь: %+v", trYa)
	}
}
