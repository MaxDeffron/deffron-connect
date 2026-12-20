package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"myvpn/internal/configgen"
	"myvpn/internal/model"
)

// ExternalIPInfo содержит внешний IP выхода и код страны.
type ExternalIPInfo struct {
	IP      string `json:"ip"`
	Country string `json:"country,omitempty"`
	ViaVPN  bool   `json:"via_vpn"`
}

type exitIPProbe func(context.Context, http.RoundTripper) ExternalIPInfo

type exitIPCheck struct {
	state  model.ConnectionState
	cancel context.CancelFunc
}

func (c *Controller) handleExternalIP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeErr(w, http.StatusMethodNotAllowed, fmt.Errorf("ожидался GET или POST"))
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	via := query.Get("via")
	if !query.Has("via") {
		// Запоздавший запрос без указания маршрута не должен раскрывать IP провайдера.
		via = "vpn"
	}
	if err != nil || len(query["via"]) > 1 || (via != "vpn" && via != "direct") {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("укажите via=vpn или via=direct"))
		return
	}
	writeJSON(w, http.StatusOK, c.checkExternalIP(r.Context(), via, r.Method == http.MethodPost))
}

// Смена выхода и повторная проверка отменяют предыдущий запрос, включая запасные сервисы.
func (c *Controller) clearExitIPLocked() {
	if c.activeExitIP != nil {
		c.activeExitIP.cancel()
		c.activeExitIP = nil
	}
	c.cachedExitIP = ExternalIPInfo{}
}

func (c *Controller) resetExitIPLocked() {
	c.clearExitIPLocked()
	c.exitIPGeneration++
	c.exitIPNode = ""
}

// В режиме auto ядро может переключить узел без вызова SelectNode.
func (c *Controller) observeExitNode(generation uint64, node string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != model.StateConnected || generation != c.exitIPGeneration || node == "" {
		return
	}
	if c.exitIPNode != "" && c.exitIPNode != node {
		c.resetExitIPLocked()
	}
	c.exitIPNode = node
}

func (c *Controller) checkExternalIP(ctx context.Context, via string, refresh bool) ExternalIPInfo {
	// Во время смены узла или настроек сохранённый порт может не совпадать с активным.
	if ctx.Err() != nil || !c.opMu.TryLock() {
		return ExternalIPInfo{}
	}
	settings := c.store.GetSettings()
	c.mu.Lock()
	c.opMu.Unlock()

	vpn := via == "vpn" && c.state == model.StateConnected
	direct := via == "direct" && c.state == model.StateDisconnected && !c.servicePending && !c.serviceGuard
	if c.shuttingDown || settings.DryRunMode || (!vpn && !direct) ||
		(vpn && (c.coreWarning != "" || c.failover.status.State == "waiting" || c.failover.status.State == "switching" || settings.MixedPort == 0 || settings.MixedPort == settings.ClashAPIPort)) {
		c.mu.Unlock()
		return ExternalIPInfo{}
	}
	if !refresh && c.cachedExitIP.IP != "" && c.cachedExitIP.ViaVPN == vpn {
		cached := c.cachedExitIP
		c.mu.Unlock()
		return cached
	}

	c.clearExitIPLocked()
	ctx, cancel := context.WithCancel(ctx)
	check := &exitIPCheck{state: c.state, cancel: cancel}
	c.activeExitIP = check
	c.mu.Unlock()
	defer cancel()

	transport := &http.Transport{}
	if vpn {
		proxy := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", settings.MixedPort)}
		transport.Proxy = http.ProxyURL(proxy)
	}
	result := c.probeExitIP(ctx, transport)

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.activeExitIP != check {
		return ExternalIPInfo{}
	}
	c.activeExitIP = nil
	if ctx.Err() != nil || c.shuttingDown || c.state != check.state || result.IP == "" {
		return ExternalIPInfo{}
	}
	result.ViaVPN = vpn
	c.cachedExitIP = result
	return result
}

func probeExitIP(ctx context.Context, transport http.RoundTripper) ExternalIPInfo {
	client := &http.Client{
		Transport: transport,
		Timeout:   4 * time.Second,
		// Перенаправление может увести запрос с разрешённых правилом доменов.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()

	hosts := configgen.ExitIPHosts()
	endpoints := []struct {
		url    string
		isJSON bool
	}{
		{"https://" + hosts[0] + "/", true},
		{"https://" + hosts[1] + "?format=json", true},
		{"https://" + hosts[2], false},
	}
	const maxBody = 4096
	for _, ep := range endpoints {
		if ctx.Err() != nil {
			break
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep.url, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "curl/8.5.0")
		req.Header.Set("Cache-Control", "no-cache")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || len(body) > maxBody {
			continue
		}
		if info := parseExitIP(body, ep.isJSON); info.IP != "" {
			return info
		}
	}
	return ExternalIPInfo{}
}

func parseExitIP(body []byte, isJSON bool) ExternalIPInfo {
	ip, country := string(body), ""
	if isJSON {
		var parsed struct {
			IP          string `json:"ip"`
			CountryCode string `json:"country_code"`
			Success     *bool  `json:"success"`
		}
		if json.Unmarshal(body, &parsed) != nil || (parsed.Success != nil && !*parsed.Success) {
			return ExternalIPInfo{}
		}
		ip = parsed.IP
		cc := strings.ToUpper(strings.TrimSpace(parsed.CountryCode))
		if len(cc) == 2 && cc[0] >= 'A' && cc[0] <= 'Z' && cc[1] >= 'A' && cc[1] <= 'Z' {
			country = cc
		}
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || addr.Zone() != "" || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return ExternalIPInfo{}
	}
	return ExternalIPInfo{IP: addr.Unmap().String(), Country: country}
}
