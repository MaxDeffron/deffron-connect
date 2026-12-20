package diag

import (
	"strings"
	"testing"

	"myvpn/internal/configgen"
	"myvpn/internal/model"
)

func TestSanitizerRedactsAllSecretsAndPreservesStructure(t *testing.T) {
	settings := model.DefaultSettings()
	settings.ClashAPISecret = "my-super-clash-secret"
	settings.DeviceHWID = "secret-device-hwid-0123456789abcdef"

	nodes := []model.Node{
		{
			ID:       "1",
			Tag:      "SecretNode",
			Name:     "SecretNode",
			Protocol: model.ProtoVLESS,
			Server:   "secret-vless-host.example.org",
			Port:     443,
			UUID:     "00000000-0000-4000-8000-000000000855",
			Flow:     "xtls-rprx-vision",
			TLS: model.TLSConfig{
				Enabled:        true,
				ServerName:     "sni-secret.example.org",
				RealityEnabled: true,
				RealityPubKey:  "PUBKEY_SECRET_XYZ_999",
				RealityShortID: "01020304",
			},
		},
		{
			ID:       "2",
			Tag:      "WGSecret",
			Name:     "WGSecret",
			Protocol: model.ProtoWireGuard,
			Server:   "203.0.113.99",
			Port:     51820,
			WG: model.WireGuardSpecific{
				LocalAddresses: []string{"10.66.66.2/32"},
				PrivateKey:     "WG_PRIVATE_KEY_TOP_SECRET",
				PeerPublicKey:  "WG_PEER_PUB_KEY_SECRET",
				PreSharedKey:   "WG_PSK_SECRET",
			},
		},
	}

	cfgBytes, err := configgen.BuildJSON(configgen.BuildInput{
		Settings: settings,
		Nodes:    nodes,
	})
	if err != nil {
		t.Fatalf("BuildJSON error: %v", err)
	}

	bundle := BuildSafeDebugBundle(BundleInput{
		Status:     model.RuntimeStatus{State: model.StateDisconnected, Mode: model.ModeTUN, SingBoxVersion: "1.14.4"},
		Settings:   settings,
		ConfigJSON: cfgBytes,
		RecentLogs: []model.LogEntry{
			{Time: "12:00:00", Level: "error", Source: "core", Message: "dial tcp 203.0.113.99:443 uuid 00000000-0000-4000-8000-000000000855 failed"},
		},
	})

	leaks := []string{
		"secret-vless-host.example.org",
		"00000000-0000-4000-8000-000000000855",
		"sni-secret.example.org",
		"PUBKEY_SECRET_XYZ_999",
		"deadbeef",
		"203.0.113.99",
		"WG_PRIVATE_KEY_TOP_SECRET",
		"WG_PEER_PUB_KEY_SECRET",
		"WG_PSK_SECRET",
		"my-super-clash-secret",
		"secret-device-hwid-0123456789abcdef",
	}
	for _, secret := range leaks {
		if strings.Contains(bundle, secret) {
			t.Errorf("УТЕЧКА СЕКРЕТА в Safe Debug Bundle: найдена строка %q\nBundle:\n%s", secret, bundle)
		}
	}

	// При этом структура и публичные DNS должны сохраниться для отладки
	mustKeep := []string{"8.8.8.8", "1.1.1.1", "deffron-tun", "xtls-rprx-vision", "172.20.0.1/30"}
	for _, keep := range mustKeep {
		if !strings.Contains(bundle, keep) {
			t.Errorf("В диагностике потеряно важное несекретное поле %q", keep)
		}
	}
}
