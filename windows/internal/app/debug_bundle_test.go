package app

import (
	"strings"
	"testing"

	"myvpn/internal/model"
)

func TestDebugBundleReportsMissingProfileWithoutChangingState(t *testing.T) {
	c := newTestController(t, t.TempDir())
	settings := c.store.GetSettings()
	settings.DryRunMode = true
	settings.OpenVPN.Enabled = true
	settings.OpenVPN.GatewayHost = "private-gateway.example"
	if err := c.store.UpdateSettings(settings); err != nil {
		t.Fatal(err)
	}
	c.lastError = "dial tcp private-gateway.example:443: i/o timeout"
	c.localRunner.AppendLog("warn", "client", "GET https://private-gateway.example/private-token")
	en := c.buildDebugBundle(t.Context(), true)
	if !strings.Contains(en, "# Deffron Connect Safe Debug Bundle") || !strings.Contains(en, "no servers") || !strings.Contains(en, "Client settings") || strings.Contains(en, "private-") {
		t.Fatal("English report missing localized, redacted diagnostics")
	}
	bundle := c.BuildDebugBundle(t.Context())
	if strings.Contains(bundle, "private-") || strings.Contains(bundle, settings.ClashAPISecret) {
		t.Fatal("bundle contains sensitive context")
	}
	if !strings.Contains(bundle, "нет серверов") || !strings.Contains(bundle, "timeout") || !strings.Contains(bundle, "Dry-Run") {
		t.Fatal("bundle omitted missing profile, last error or dry-run context")
	}
	if c.state != model.StateDisconnected || c.lastError == "" || len(c.localRunner.RecentLogs()) != 1 {
		t.Fatal("collecting diagnostics changed the runtime state")
	}
}
