package dpi

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"myvpn/internal/integrity"
)

var presetName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9 _()+.-]{0,127}$`)

func ValidPresetID(id string) bool {
	return presetName.MatchString(id) && !strings.HasPrefix(strings.ToLower(id), "service") &&
		!strings.HasSuffix(id, ".") && id == strings.TrimSpace(id) && filepath.IsLocal(id) && filepath.IsLocal(id+".bat")
}

func shippedPreset(preset string) bool {
	return slices.ContainsFunc(integrity.Files(integrity.DPI), func(f string) bool {
		return strings.EqualFold(f, "zapret/strategies/"+preset+".bat")
	})
}

// HoldKit checks the exact kit containing the selected strategy. It is used
// independently by the preflight and by the process that launches winws.
func HoldKit(root, preset string) (func(), error) {
	if preset == "" {
		preset = "general"
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || !strings.EqualFold(filepath.Base(root), "zapret") ||
		!ValidPresetID(preset) || !shippedPreset(preset) {
		return nil, errors.New("Неизвестная стратегия DPI")
	}
	return integrity.Hold(filepath.Dir(root), integrity.DPI)
}

func ValidateLaunchSpec(s LaunchSpec) error {
	if s.PresetID != "" && !ValidPresetID(s.PresetID) {
		return errors.New("недопустимое имя стратегии DPI")
	}
	switch s.GameFilter {
	case "", "off", "all", "udp", "tcp":
	default:
		return errors.New("недопустимый фильтр игр")
	}
	switch s.IPSetMode {
	case "", "loaded", "any", "none":
	default:
		return errors.New("недопустимый режим IPSet")
	}
	for _, value := range s.ExcludeServerIPs {
		ip, err := netip.ParseAddr(value)
		if err == nil && ip.Zone() == "" {
			continue
		}
		if _, err := netip.ParsePrefix(value); err != nil {
			return errors.New("недопустимый IP-адрес в исключениях DPI")
		}
	}
	// The runner writes line-oriented lists. Never allow extra records.
	check := func(values []string) error {
		for _, value := range values {
			if len(value) > 255 || strings.ContainsAny(value, "\x00\r\n") {
				return errors.New("недопустимая строка в списке DPI")
			}
		}
		return nil
	}
	if err := check(s.CustomDomains); err != nil {
		return err
	}
	for _, group := range []map[string][]string{s.RuleOverrides.AddedItems, s.RuleOverrides.DisabledBuiltins} {
		for _, values := range group {
			if err := check(values); err != nil {
				return err
			}
		}
	}
	return nil
}

// Strategies are data, never shell commands. Only allow packet-filter options,
// generated lists, and binary samples from the installed kit. In particular,
// file output, service control and arbitrary response files are unsupported.
func checkStrategyArgs(args []string, bin, lists string) error {
	inDir := func(value, dir, ext string) bool {
		base := filepath.Base(value)
		return filepath.IsLocal(base) && value == filepath.Join(dir, base) && strings.EqualFold(filepath.Ext(base), ext)
	}
	for _, arg := range args {
		key, value, _ := strings.Cut(arg, "=")
		switch key {
		case "--hostlist", "--hostlist-exclude", "--ipset", "--ipset-exclude":
			if !inDir(value, lists, ".txt") {
				return errors.New("недопустимый путь списка DPI")
			}
			continue
		case "--dpi-desync-fake-discord", "--dpi-desync-fake-http", "--dpi-desync-fake-quic",
			"--dpi-desync-fake-stun", "--dpi-desync-fake-tls", "--dpi-desync-fake-unknown",
			"--dpi-desync-fake-unknown-udp", "--dpi-desync-fakedsplit-pattern",
			"--dpi-desync-split-seqovl-pattern":
			if inDir(value, bin, ".bin") {
				continue
			}
		case "--new", "--wf-tcp", "--wf-udp", "--wf-filter-lan",
			"--filter-tcp", "--filter-udp", "--filter-l3", "--filter-l7",
			"--hostlist-domains", "--hostlist-exclude-domains", "--ip-id", "--dpi-desync",
			"--dpi-desync-any-protocol", "--dpi-desync-badseq-increment", "--dpi-desync-cutoff",
			"--dpi-desync-fake-tls-mod", "--dpi-desync-fooling", "--dpi-desync-hostfakesplit-mod",
			"--dpi-desync-repeats", "--dpi-desync-split-pos", "--dpi-desync-split-seqovl":
		default:
			return fmt.Errorf("недопустимая опция стратегии DPI: %s", key)
		}
		if strings.ContainsAny(value, "\\/\x00\r\n") {
			return errors.New("недопустимое значение стратегии DPI")
		}
	}
	return nil
}
