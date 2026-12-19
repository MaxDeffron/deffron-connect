package model

// TunnelMode определяет режим перехвата трафика.
type TunnelMode string

const (
	ModeTUN         TunnelMode = "tun"
	ModeSystemProxy TunnelMode = "system_proxy"
	ModeTUNAndProxy TunnelMode = "tun_and_proxy"
)

// DomainStrategy определяет приоритет IPv4 / IPv6 при DNS-резолве и исходящих соединениях.
type DomainStrategy string

const (
	StrategyPreferIPv4 DomainStrategy = "prefer_ipv4"
	StrategyIPv4Only   DomainStrategy = "ipv4_only"
	StrategyPreferIPv6 DomainStrategy = "prefer_ipv6"
	StrategyAsIs       DomainStrategy = "as_is"
)

// PerAppMode задаёт режим маршрутизации приложений.
type PerAppMode string

const (
	PerAppGlobal    PerAppMode = "global"    // Весь трафик Mac через VPN
	PerAppWhitelist PerAppMode = "whitelist" // Только выбранные .app/папки через VPN
	PerAppBlacklist PerAppMode = "blacklist" // Всё через VPN, кроме выбранных .app/папок
)

// AppTargetRule описывает одно приложение (.app / бинарник) или целую папку программы/игры.
type AppTargetRule struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
	Kind    string `json:"kind"`  // "app" | "exe" | "folder"
	Name    string `json:"name"`  // Человекочитаемое имя (например "Yandex Telemost" или "Google Chrome")
	Value   string `json:"value"` // Путь к .app бандлу, бинарнику, имя процесса или папка
}

// PerAppPreset хранит именованный пресет списка приложений и его режима.
type PerAppPreset struct {
	ID      string          `json:"id"`
	Name    string          `json:"name"`
	Mode    PerAppMode      `json:"mode"`
	Targets []AppTargetRule `json:"targets"`
}

// PerAppSettings — конфигурация Per-App Split Tunneling.
type PerAppSettings struct {
	Mode           PerAppMode      `json:"mode"`
	Targets        []AppTargetRule `json:"targets"`
	Presets        []PerAppPreset  `json:"presets"`
	ActivePresetID string          `json:"active_preset_id,omitempty"`
}

// OpenVPNSettings — настройки совместимости с корпоративным OpenVPN (OpenVPN Connect / Tunnelblick).
type OpenVPNSettings struct {
	Enabled       bool     `json:"enabled"`
	GatewayHost   string   `json:"gateway_host"` // например vpn.example.org (пусто = автопоиск из профилей OpenVPN)
	AdapterName   string   `json:"adapter_name"` // например utun4 (пусто = автопоиск)
	CustomDomains []string `json:"custom_domains"`
	CustomCIDRs   []string `json:"custom_cidrs"`
}

// RuleOverrides хранит точечные переопределения встроенных списков маршрутизации:
// отключение любого встроенного домена/подсети чекбоксом и добавление своих элементов в любую группу.
type RuleOverrides struct {
	DisabledBuiltins map[string][]string `json:"disabled_builtins,omitempty"`
	AddedItems       map[string][]string `json:"added_items,omitempty"`
}

// CustomRule описывает пользовательское правило по домену или подсети.
type CustomRule struct {
	ID       string `json:"id"`
	Enabled  bool   `json:"enabled"`
	Match    string `json:"match"`    // "domain_suffix" | "domain" | "ip_cidr"
	Value    string `json:"value"`    // например "example.com" или "192.0.2.0/24"
	Outbound string `json:"outbound"` // "proxy" | "direct" | "block"
}

// AppSettings хранит все типизированные настройки macOS-клиента.
type AppSettings struct {
	Mode                  TunnelMode     `json:"mode"`
	MixedPort             uint16         `json:"mixed_port"`
	ClashAPIPort          uint16         `json:"clash_api_port"`
	ClashAPISecret        string         `json:"clash_api_secret"`
	TunName               string         `json:"tun_name"` // пусто = авто-выделение свободного utunN ядром macOS
	MTU                   uint32         `json:"mtu"`
	StrictRoute           bool           `json:"strict_route"`
	RemoteDNS             string         `json:"remote_dns"`
	DirectDNS             string         `json:"direct_dns"`
	EnableFakeDNS         bool           `json:"enable_fake_dns"`
	DomainStrategy        DomainStrategy `json:"domain_strategy"`
	TLSTricks             bool           `json:"tls_tricks"`
	BypassLAN             bool           `json:"bypass_lan"`
	BlockWebRTC           bool           `json:"block_webrtc"`
	DirectRu              bool           `json:"direct_ru"`
	BlockForeignRuMirrors bool           `json:"block_foreign_ru_mirrors"`
	LogLevel              string         `json:"log_level"`
	LatencyTestURL        string         `json:"latency_test_url"`
	UseService            bool           `json:"use_service"`
	LaunchOnStartup       bool           `json:"launch_on_startup"`
	ServiceAutostart      bool           `json:"service_autostart"`
	DryRunMode            bool           `json:"dry_run_mode"`
	DeviceHWID            string         `json:"device_hwid,omitempty"`

	OpenVPN       OpenVPNSettings `json:"openvpn"`
	PerApp        PerAppSettings  `json:"per_app"`
	RuleOverrides RuleOverrides   `json:"rule_overrides"`
	CustomRules   []CustomRule    `json:"custom_rules"`
}

// DefaultSettings возвращает дефолтные настройки macOS-клиента.
func DefaultSettings() AppSettings {
	return AppSettings{
		Mode:                  ModeTUN,
		MixedPort:             20808,
		ClashAPIPort:          29090,
		ClashAPISecret:        "",
		TunName:               "", // На macOS ядро Darwin само выдаёт свободный utunN
		MTU:                   9000,
		StrictRoute:           true,
		RemoteDNS:             "8.8.8.8",
		DirectDNS:             "1.1.1.1",
		EnableFakeDNS:         false,
		DomainStrategy:        StrategyPreferIPv4,
		TLSTricks:             false,
		BypassLAN:             true,
		BlockWebRTC:           true,
		DirectRu:              false,
		BlockForeignRuMirrors: true,
		LogLevel:              "info",
		LatencyTestURL:        "https://cp.cloudflare.com/generate_204",
		UseService:            true,
		LaunchOnStartup:       false,
		ServiceAutostart:      false,
		DryRunMode:            false,
		OpenVPN: OpenVPNSettings{
			Enabled:       false,
			CustomDomains: []string{},
			CustomCIDRs:   []string{},
		},
		PerApp: PerAppSettings{
			Mode:    PerAppGlobal,
			Targets: []AppTargetRule{},
			Presets: DefaultPerAppPresets(),
		},
		CustomRules: []CustomRule{},
	}
}

// DefaultPerAppPresets создаёт стартовые шаблоны пресетов для macOS.
func DefaultPerAppPresets() []PerAppPreset {
	return []PerAppPreset{
		{
			ID:   "preset-direct-yandex",
			Name: "Яндекс Браузер и Телемост мимо VPN",
			Mode: PerAppBlacklist,
			Targets: []AppTargetRule{
				{ID: "def-telemost", Enabled: true, Kind: "app", Name: "Yandex Telemost", Value: "/Applications/Yandex Telemost.app"},
				{ID: "def-yandex", Enabled: true, Kind: "app", Name: "Yandex Browser", Value: "/Applications/Yandex.app"},
			},
		},
		{
			ID:   "preset-ai-work-vpn",
			Name: "Только Chrome и AI-клиенты в VPN",
			Mode: PerAppWhitelist,
			Targets: []AppTargetRule{
				{ID: "def-chrome", Enabled: true, Kind: "app", Name: "Google Chrome", Value: "/Applications/Google Chrome.app"},
				{ID: "def-chatgpt", Enabled: true, Kind: "app", Name: "ChatGPT", Value: "/Applications/ChatGPT.app"},
				{ID: "def-claude", Enabled: true, Kind: "app", Name: "Claude", Value: "/Applications/Claude.app"},
				{ID: "def-cursor", Enabled: true, Kind: "app", Name: "Cursor", Value: "/Applications/Cursor.app"},
			},
		},
	}
}
