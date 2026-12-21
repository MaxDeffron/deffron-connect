package main

import (
	"errors"
	"regexp"
	"strings"

	"net-dpi-emulator/internal/sim"
)

// Reports deliberately omit raw state, server names, process paths and checker output.
type report struct {
	Schema     int         `json:"schema"`
	IPv6       bool        `json:"isp_ipv6"`
	Timestamps bool        `json:"tcp_timestamps"`
	Passed     int         `json:"passed"`
	Failed     int         `json:"failed"`
	Issues     int         `json:"snapshot_issues"`
	Errors     int         `json:"incomplete"`
	Cases      []auditCase `json:"cases"`
}
type auditCase struct {
	Name          string       `json:"name"`
	Checked       bool         `json:"core_checked"`
	DPI           bool         `json:"dpi_enabled"`
	PhysicalIndex int          `json:"physical_if_index"`
	FilterIndex   int          `json:"filter_if_index"`
	Issues        []string     `json:"issues"`
	Error         string       `json:"error,omitempty"`
	Flows         []flowResult `json:"flows"`
}
type flowResult struct {
	Name         string   `json:"scenario"`
	Passed       bool     `json:"passed"`
	Expected     string   `json:"expected"`
	ExpectedDNS  string   `json:"expected_dns,omitempty"`
	DNS          string   `json:"dns"`
	IP           int      `json:"ip_version"`
	Rule         string   `json:"rule"`
	Outbound     string   `json:"outbound"`
	ViaWorkRoute bool     `json:"via_work_route,omitempty"`
	DPI          bool     `json:"dpi_match"`
	Issues       []string `json:"issues"`
	Warnings     []string `json:"warnings,omitempty"`
}

func (r *report) add(item auditCase) {
	if item.Error != "" || len(item.Flows) == 0 {
		r.Errors++
	}
	for _, f := range item.Flows {
		if f.Passed {
			r.Passed++
		} else {
			r.Failed++
		}
	}
	r.Issues += len(item.Issues)
	r.Cases = append(r.Cases, item)
}
func errorCode(err error) string {
	switch {
	case errors.Is(err, sim.ErrCheckUnavailable):
		return "CORE_UNAVAILABLE"
	case errors.Is(err, sim.ErrInvalidConfig):
		return "CONFIG_REJECTED"
	case errors.Is(err, sim.ErrCheckTimeout):
		return "CORE_TIMEOUT"
	default:
		if code := issueCode(err.Error()); code == "STALE_LAUNCH" || code == "LAUNCH_IFACE_MISMATCH" {
			return code
		}
		return "INVALID_SNAPSHOT"
	}
}

var codePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{2,63}$`)

func issueCode(s string) string {
	key, _, _ := strings.Cut(s, ":")
	if codePattern.MatchString(key) {
		return key
	}
	return "SNAPSHOT_CONFLICT"
}
func safeTag(tag string) string {
	switch tag {
	case "", "direct", "reject", "proxy-select", "dns-direct", "dns-ru", "dns-remote", "dns-fake", "isp-dns", "auto", "dns-local", "direct-ovpn", "dns-ovpn", "dns-ovpn-2", "dns-ovpn-3", "dns-ovpn-4":
		return tag
	}
	return "other"
}

var rulePattern = regexp.MustCompile(`^(rule#[0-9]+|dns-reject|route-exclude-address|final)`)

func summarize(tr sim.FlowTrace, ok bool) flowResult {
	row := flowResult{
		Name: tr.Flow.Name, Passed: ok, Expected: tr.Flow.ExpectPath,
		ExpectedDNS: safeTag(tr.Flow.ExpectDNS), DNS: safeTag(tr.DNSServerUsed),
		IP: tr.SelectedIPFamily, Rule: rulePattern.FindString(tr.SingBoxRuleMatch),
		Outbound: safeTag(tr.SingBoxOutbound), DPI: tr.PhysicalMatchedDPI || tr.TunCapturedByDPI,
		ViaWorkRoute: tr.ViaWorkRoute,
		Issues:       []string{},
	}
	for _, s := range tr.Warnings {
		row.Warnings = append(row.Warnings, issueCode(s))
	}
	if !ok {
		if tr.Flow.ExpectPath == "proxy-select" && tr.SingBoxOutbound == "direct" {
			row.Issues = append(row.Issues, "IP_CHECK_DIRECT")
		}
		for _, s := range tr.Issues {
			row.Issues = append(row.Issues, issueCode(s))
		}
		if len(row.Issues) == 0 {
			row.Issues = append(row.Issues, "UNEXPECTED_ROUTE")
		}
	}
	return row
}
