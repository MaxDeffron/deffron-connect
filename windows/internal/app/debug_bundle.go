package app

import (
	"context"

	"myvpn/internal/configgen"
	"myvpn/internal/diag"
	"myvpn/internal/netguard"
)

func (c *Controller) BuildDebugBundle(ctx context.Context) string {
	return c.buildDebugBundle(ctx, false)
}

func (c *Controller) buildDebugBundle(ctx context.Context, english bool) string {
	settings := c.store.GetSettings()
	// Для отчёта достаточно последнего снимка. Не перезапускаем монитор OpenVPN.
	var ovpnState *configgen.OpenVPNRuntimeState
	var adapters []netguard.AdapterSummary
	if !settings.DryRunMode {
		if settings.OpenVPN.Enabled {
			ovpnState = c.ovpnWatcher.CurrentState()
		}
		adapters = netguard.CollectSafeAdapters()
	}
	cfgBytes, err := c.buildConfigBytesFromState(settings, ovpnState)
	return diag.BuildSafeDebugBundle(diag.BundleInput{
		English:    english,
		Status:     c.Status(ctx),
		Settings:   settings,
		ConfigJSON: cfgBytes,
		ConfigErr:  err,
		Adapters:   adapters,
		RecentLogs: c.RecentLogs(ctx),
	})
}
