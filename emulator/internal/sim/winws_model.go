package sim

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// PortRange описывает одиночный порт или диапазон p1-p2 (с поддержкой инверсии ~).
type PortRange struct {
	Negate bool
	From   uint16
	To     uint16
}

// DesyncProfile представляет один блок между `--new` в аргументах winws.exe.
type DesyncProfile struct {
	Index           int
	FilterTCP       []PortRange
	FilterUDP       []PortRange
	FilterL3        []string
	FilterL7        []string // например ["discord", "stun"]
	HasHostlist     bool
	Hostlists       []string // загруженные домены из --hostlist и --hostlist-domains
	HostlistExclude []string
	IPSets          []*net.IPNet
	IPSetAny        bool // в zapret пустой файл ipset-all.txt (0 байт) означает совпадение с ЛЮБЫМ IP!
	IPSetExclude    []*net.IPNet
	DesyncModes     string // например "fake,multisplit" или "fake,hostfakesplit"
	Fooling         string // например "ts", "badseq", "md5sig"
}

// WinwsModel описывает поддерживаемые фильтры WinDivert и профили winws.exe.
type WinwsModel struct {
	Enabled       bool
	PresetName    string
	FilterIfIdx   int // 0 = перехватывает ВСЕ интерфейсы ПК (включая виртуальный Wintun!)
	FilterLAN     bool
	ExcludeSrcTun bool // доп. защита через --wf-raw-part (ip.SrcAddr != 172.20.0.1)
	WFTCP         []PortRange
	WFUDP         []PortRange
	Profiles      []DesyncProfile
}

// LoadWinwsFromArgs разбирает аргументы запуска и локальные файлы списков.
func LoadWinwsFromArgs(presetName string, args []string) (*WinwsModel, error) {
	return parseWinwsArgs(presetName, args, os.ReadFile)
}

// InspectWinwsArgs проверяет только метаданные .bat, без загрузки списков.
func InspectWinwsArgs(presetName string, args []string) (*WinwsModel, error) {
	return parseWinwsArgs(presetName, args, nil)
}

// LoadWinwsFromLists использует исключительно копии списков проверяемого снимка.
// Манифест, перенесённый с другой машины, может содержать старые абсолютные пути.
func LoadWinwsFromLists(presetName string, args []string, dir string) (*WinwsModel, error) {
	readList := func(name string) ([]byte, error) {
		base := filepath.Base(strings.ReplaceAll(name, `\`, "/"))
		if !filepath.IsLocal(base) || base == "." || strings.Contains(base, ":") {
			return nil, fmt.Errorf("некорректное имя списка DPI")
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			return nil, err
		}
		defer root.Close()
		return root.ReadFile(base)
	}
	return parseWinwsArgs(presetName, args, readList)
}

func parseWinwsArgs(presetName string, args []string, readList func(string) ([]byte, error)) (*WinwsModel, error) {
	m := &WinwsModel{
		Enabled:    true,
		PresetName: presetName,
		FilterLAN:  true,
	}

	var cur *DesyncProfile
	ensureCur := func() *DesyncProfile {
		if cur == nil {
			m.Profiles = append(m.Profiles, DesyncProfile{Index: len(m.Profiles) + 1})
			cur = &m.Profiles[len(m.Profiles)-1]
		}
		return cur
	}

	for i, raw := range args {
		arg := strings.TrimSpace(raw)
		if arg == "--new" {
			if cur == nil || i == len(args)-1 {
				return nil, fmt.Errorf("пустой профиль --new")
			}
			cur = nil
			continue
		}
		k, v, hasVal := strings.Cut(arg, "=")
		if !strings.HasPrefix(k, "--") || !hasVal || strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("некорректный аргумент winws #%d", i+1)
		}
		switch k {
		case "--wf-iface":
			idx, err := strconv.ParseUint(v, 10, 32)
			if err != nil || idx == 0 || m.FilterIfIdx != 0 {
				return nil, fmt.Errorf("некорректный или повторный --wf-iface")
			}
			m.FilterIfIdx = int(idx)
		case "--wf-filter-lan":
			if v != "0" && v != "1" {
				return nil, fmt.Errorf("некорректный --wf-filter-lan")
			}
			m.FilterLAN = v != "0"
		case "--wf-tcp", "--wf-udp", "--filter-tcp", "--filter-udp":
			ports := parsePortRanges(v)
			if len(ports) != strings.Count(v, ",")+1 {
				return nil, fmt.Errorf("некорректный диапазон портов %s", k)
			}
			switch k {
			case "--wf-tcp":
				m.WFTCP = append(m.WFTCP, ports...)
			case "--wf-udp":
				m.WFUDP = append(m.WFUDP, ports...)
			case "--filter-tcp":
				p := ensureCur()
				p.FilterTCP = append(p.FilterTCP, ports...)
			case "--filter-udp":
				p := ensureCur()
				p.FilterUDP = append(p.FilterUDP, ports...)
			}
		case "--filter-l3", "--filter-l7", "--hostlist-domains", "--hostlist-exclude-domains":
			p := ensureCur()
			for _, item := range strings.Split(v, ",") {
				t := strings.ToLower(strings.TrimSpace(item))
				if t == "" {
					return nil, fmt.Errorf("пустой элемент %s", k)
				}
				switch k {
				case "--filter-l3":
					p.FilterL3 = append(p.FilterL3, t)
				case "--filter-l7":
					p.FilterL7 = append(p.FilterL7, t)
				case "--hostlist-domains":
					p.HasHostlist = true
					p.Hostlists = append(p.Hostlists, t)
				case "--hostlist-exclude-domains":
					p.HostlistExclude = append(p.HostlistExclude, t)
				}
			}
		case "--hostlist", "--hostlist-exclude", "--ipset", "--ipset-exclude":
			p := ensureCur()
			if readList == nil {
				continue
			}
			b, err := readList(v)
			if err != nil {
				return nil, fmt.Errorf("чтение списка %s: %w", k, err)
			}
			switch k {
			case "--hostlist":
				p.HasHostlist = true
				p.Hostlists = append(p.Hostlists, parseDomainList(b)...)
			case "--hostlist-exclude":
				p.HostlistExclude = append(p.HostlistExclude, parseDomainList(b)...)
			default:
				nets, isAny, err := parseIPSet(b)
				if err != nil {
					return nil, err
				}
				if k == "--ipset" {
					p.IPSetAny = p.IPSetAny || isAny
					p.IPSets = append(p.IPSets, nets...)
				} else {
					p.IPSetExclude = append(p.IPSetExclude, nets...)
				}
			}
		case "--dpi-desync":
			if ensureCur().DesyncModes != "" {
				return nil, fmt.Errorf("повторный --dpi-desync")
			}
			// Модель охватывает режимы, встречающиеся в стратегиях MyVPN.
			for _, mode := range strings.Split(v, ",") {
				switch mode {
				case "fake", "fakedsplit", "hostfakesplit", "multidisorder", "multisplit", "syndata":
				default:
					return nil, fmt.Errorf("неподдерживаемый режим --dpi-desync")
				}
			}
			cur.DesyncModes = v
		case "--dpi-desync-fooling":
			ensureCur().Fooling = v
		default:
			// Параметры содержимого пакета не участвуют в выборе профиля.
			if !strings.HasPrefix(k, "--dpi-desync-") && k != "--ip-id" {
				return nil, fmt.Errorf("неподдерживаемый аргумент winws #%d", i+1)
			}
		}
	}
	if len(m.WFTCP)+len(m.WFUDP) == 0 || len(m.Profiles) == 0 {
		return nil, fmt.Errorf("в запуске winws отсутствуют фильтры или профили")
	}
	for _, p := range m.Profiles {
		if p.DesyncModes == "" || len(p.FilterTCP)+len(p.FilterUDP)+len(p.FilterL7) == 0 {
			return nil, fmt.Errorf("неполный профиль winws #%d", p.Index)
		}
	}
	return m, nil
}

// KernelFilterMatches проверяет, перехватит ли ядерный драйвер WinDivert исходящий пакет на адаптере ifIdx.
func (m *WinwsModel) KernelFilterMatches(ifIdx int, srcIP, dstIP string, network string, dstPort uint16) bool {
	if m == nil || !m.Enabled {
		return false
	}
	if m.FilterIfIdx > 0 && m.FilterIfIdx != ifIdx {
		return false
	}
	if m.ExcludeSrcTun && strings.HasPrefix(srcIP, "172.20.0.") {
		return false
	}
	if m.FilterLAN {
		ip := net.ParseIP(dstIP)
		if ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
			return false
		}
	}
	if network == "tcp" {
		return matchPortList(m.WFTCP, dstPort)
	}
	if network == "udp" {
		return matchPortList(m.WFUDP, dstPort)
	}
	return false
}

// MatchDesyncProfile находит первый профиль `--new`, который сработает в user-space winws.exe после перехвата WinDivert.
func (m *WinwsModel) MatchDesyncProfile(network string, dstIP string, dstPort uint16, domain string, l7 string) *DesyncProfile {
	if m == nil || !m.Enabled {
		return nil
	}
	parsedIP := net.ParseIP(dstIP)
	cleanDom := strings.ToLower(strings.TrimSpace(domain))
	cleanL7 := strings.ToLower(strings.TrimSpace(l7))

	if network != "tcp" && network != "udp" {
		return nil
	}
	for i := range m.Profiles {
		p := &m.Profiles[i]
		if len(p.FilterTCP)+len(p.FilterUDP) > 0 {
			if network == "tcp" && !matchPortList(p.FilterTCP, dstPort) || network == "udp" && !matchPortList(p.FilterUDP, dstPort) {
				continue
			}
		}
		if len(p.FilterL3) > 0 {
			family := "ipv6"
			if parsedIP.To4() != nil {
				family = "ipv4"
			}
			if parsedIP == nil || !sliceContains(p.FilterL3, family) {
				continue
			}
		}
		if len(p.FilterL7) > 0 && !sliceContains(p.FilterL7, cleanL7) {
			continue
		}
		if parsedIP != nil && ipInNets(parsedIP, p.IPSetExclude) {
			continue
		}
		if cleanDom != "" && domainMatchesZapretList(cleanDom, p.HostlistExclude) {
			continue
		}
		if p.HasHostlist || len(p.Hostlists) > 0 {
			if cleanDom == "" || !domainMatchesZapretList(cleanDom, p.Hostlists) {
				continue
			}
		}
		if p.IPSetAny || len(p.IPSets) > 0 {
			if !p.IPSetAny && (parsedIP == nil || !ipInNets(parsedIP, p.IPSets)) {
				continue
			}
		}
		return p
	}
	return nil
}

func parsePortRanges(spec string) []PortRange {
	var out []PortRange
	for _, part := range strings.Split(spec, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}
		neg := strings.HasPrefix(s, "~")
		if neg {
			s = s[1:]
		}
		if a, b, ok := strings.Cut(s, "-"); ok {
			p1, e1 := strconv.ParseUint(a, 10, 16)
			p2, e2 := strconv.ParseUint(b, 10, 16)
			if e1 == nil && e2 == nil && p1 > 0 && p1 <= p2 {
				out = append(out, PortRange{Negate: neg, From: uint16(p1), To: uint16(p2)})
			}
			continue
		}
		if p, err := strconv.ParseUint(s, 10, 16); err == nil && p > 0 {
			out = append(out, PortRange{Negate: neg, From: uint16(p), To: uint16(p)})
		}
	}
	return out
}

func matchPortList(ranges []PortRange, port uint16) bool {
	positive, matched := false, false
	for _, r := range ranges {
		inRange := port >= r.From && port <= r.To
		if r.Negate && inRange {
			return false
		}
		if !r.Negate {
			positive = true
			matched = matched || inRange
		}
	}
	return matched || (!positive && len(ranges) > 0)
}

func parseDomainList(b []byte) []string {
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		s := strings.ToLower(strings.TrimSpace(line))
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		out = append(out, s)
	}
	return out
}

func parseIPSet(b []byte) ([]*net.IPNet, bool, error) {
	trimmed := strings.TrimSpace(string(b))
	if trimmed == "" {
		return nil, true, nil // пустой ipset-all.txt в zapret = режим "any" (все IP)
	}
	var nets []*net.IPNet
	for _, line := range strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if !strings.Contains(s, "/") {
			if strings.Contains(s, ":") {
				s += "/128"
			} else {
				s += "/32"
			}
		}
		if _, n, pErr := net.ParseCIDR(s); pErr == nil {
			nets = append(nets, n)
		} else {
			return nil, false, fmt.Errorf("некорректная запись в ipset")
		}
	}
	if len(nets) == 0 {
		return nil, false, fmt.Errorf("в ipset отсутствуют подсети")
	}
	return nets, false, nil
}

func domainMatchesZapretList(domain string, entries []string) bool {
	for _, entry := range entries {
		if strings.HasPrefix(entry, "^") {
			exact := strings.TrimPrefix(entry, "^")
			if domain == exact {
				return true
			}
			continue
		}
		clean := strings.TrimPrefix(entry, ".")
		if domain == clean || strings.HasSuffix(domain, "."+clean) {
			return true
		}
	}
	return false
}

func ipInNets(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func sliceContains(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}
