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

// PerAppMode задаёт режим маршрутизации приложений (Этап 3).
type PerAppMode string

const (
	PerAppGlobal    PerAppMode = "global"    // Весь трафик ПК через VPN
	PerAppWhitelist PerAppMode = "whitelist" // Только выбранные программы/папки через VPN
	PerAppBlacklist PerAppMode = "blacklist" // Всё через VPN, кроме выбранных программ/папок
)

// AppTargetRule описывает одно приложение (.exe) или целую папку игры/программы.
type AppTargetRule struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
	Kind    string `json:"kind"`  // "exe" | "folder"
	Name    string `json:"name"`  // Человекочитаемое имя (например "Deadlock" или "Discord")
	Value   string `json:"value"` // Полный путь к .exe, имя процесса или путь к папке игры
}

// PerAppPreset хранит именованный пресет списка приложений и его режима.
type PerAppPreset struct {
	ID      string          `json:"id"`
	Name    string          `json:"name"`
	Mode    PerAppMode      `json:"mode"`
	Targets []AppTargetRule `json:"targets"`
}

// PerAppSettings — конфигурация Per-App Split Tunneling (Этап 3).
type PerAppSettings struct {
	Mode           PerAppMode      `json:"mode"`
	Targets        []AppTargetRule `json:"targets"`
	Presets        []PerAppPreset  `json:"presets"`
	ActivePresetID string          `json:"active_preset_id,omitempty"`
}

// OpenVPNSettings — настройки совместимости с OpenVPN (Этап 2).
type OpenVPNSettings struct {
	Enabled       bool     `json:"enabled"`
	GatewayHost   string   `json:"gateway_host"` // например vpn.example.org (пусто = автопоиск из профилей OpenVPN)
	AdapterName   string   `json:"adapter_name"`
	CustomDomains []string `json:"custom_domains"`
	CustomCIDRs   []string `json:"custom_cidrs"`
}

// RuleOverrides хранит точечные переопределения встроенных списков маршрутизации и DPI:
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

// DPISettings хранит настройки встроенного модуля обхода DPI (Zapret / winws.exe).
type DPISettings struct {
	UseRemoteDNS      bool     `json:"use_remote_dns,omitempty"` // Only DNS lookups covered by DPI rules, independent of the app route.
	Enabled           bool     `json:"enabled"`
	Preset            string   `json:"preset"`               // имя стратегии, напр. "general" или "general (ALT13)"
	GameFilter        string   `json:"game_filter"`          // "all" (TCP+UDP 1024-65535), "udp", "tcp", "off"
	IPSetMode         string   `json:"ipset_mode"`           // "loaded" (подсети РКН/Cloudflare/AWS), "any" (все IP), "none" (только домены)
	ApplyToVPNServers bool     `json:"apply_to_vpn_servers"` // пробивать ли DPI также на соединении до самих VPN-серверов
	BypassVPNForDPI   bool     `json:"bypass_vpn_for_dpi"`   // автоматически пускать активные категории DPI (Discord/YouTube/домены) мимо VPN напрямую
	AutoFixFoolingTS  bool     `json:"auto_fix_fooling_ts"`  // авто-замена fooling=ts -> badseq, если в Windows выключены TCP Timestamps
	EnableGames       bool     `json:"enable_games"`         // категория DPI: Игры (Rocket League / порты 1024-65535)
	EnableDiscord     bool     `json:"enable_discord"`       // категория DPI: Discord (чат + голосовые каналы)
	EnableYouTube     bool     `json:"enable_youtube"`       // категория DPI: YouTube (выкл = YouTube идёт чисто через VPN без DPI)
	EnableWeb         bool     `json:"enable_web"`           // категория DPI: Сайты Cloudflare / CDN / пользовательские домены
	CustomDomains     []string `json:"custom_domains"`       // доп. домены для DPI (например игровые/голосовые)
}

// AppSettings хранит все типизированные настройки клиента.
type AppSettings struct {
	KillSwitch            bool             `json:"kill_switch"`
	Failover              FailoverSettings `json:"failover"`
	Mode                  TunnelMode       `json:"mode"`
	MixedPort             uint16           `json:"mixed_port"`
	ClashAPIPort          uint16           `json:"clash_api_port"`
	ClashAPISecret        string           `json:"clash_api_secret"`
	TunName               string           `json:"tun_name"`
	MTU                   uint32           `json:"mtu"`
	StrictRoute           bool             `json:"strict_route"`
	RemoteDNS             string           `json:"remote_dns"`
	DirectDNS             string           `json:"direct_dns"`
	EnableFakeDNS         bool             `json:"enable_fake_dns"`
	DomainStrategy        DomainStrategy   `json:"domain_strategy"`
	TLSTricks             bool             `json:"tls_tricks"`
	BypassLAN             bool             `json:"bypass_lan"`
	BlockWebRTC           bool             `json:"block_webrtc"`
	DirectRu              bool             `json:"direct_ru"`
	BlockForeignRuMirrors bool             `json:"block_foreign_ru_mirrors"`
	LogLevel              string           `json:"log_level"`
	LatencyTestURL        string           `json:"latency_test_url"`
	UseService            bool             `json:"use_service"`
	LaunchOnStartup       bool             `json:"launch_on_startup"`
	ServiceAutostart      bool             `json:"service_autostart"`
	DryRunMode            bool             `json:"dry_run_mode"`
	DeviceHWID            string           `json:"device_hwid,omitempty"`

	OpenVPN       OpenVPNSettings `json:"openvpn"`
	PerApp        PerAppSettings  `json:"per_app"`
	DPI           DPISettings     `json:"dpi"`
	RuleOverrides RuleOverrides   `json:"rule_overrides"`
	CustomRules   []CustomRule    `json:"custom_rules"`
}

// DefaultSettings возвращает дефолтные настройки клиента.
func DefaultSettings() AppSettings {
	return AppSettings{
		KillSwitch:            true,
		Failover:              DefaultFailoverSettings(),
		Mode:                  ModeTUN,
		MixedPort:             20808,
		ClashAPIPort:          29090,
		ClashAPISecret:        "",
		TunName:               "deffron-tun",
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
		DPI:         DefaultDPISettings(),
		CustomRules: []CustomRule{},
	}
}

// DefaultDPISettings возвращает оптимальные дефолтные настройки гибридного обхода DPI:
// Игры + Discord + Cloudflare через прямой DPI с низким пингом, а YouTube по умолчанию остаётся в VPN без вмешательства DPI.
func DefaultDPISettings() DPISettings {
	return DPISettings{
		Enabled:           false,
		Preset:            "general",
		GameFilter:        "all",
		IPSetMode:         "loaded",
		ApplyToVPNServers: false,
		BypassVPNForDPI:   true,
		AutoFixFoolingTS:  true,
		EnableGames:       true,
		EnableDiscord:     true,
		EnableYouTube:     false,
		EnableWeb:         true,
		CustomDomains:     []string{},
	}
}

// DefaultPerAppPresets создаёт стартовые шаблоны пресетов для быстрого старта.
func DefaultPerAppPresets() []PerAppPreset {
	return []PerAppPreset{
		{
			ID:   "preset-direct-browser",
			Name: "Прямой браузер (Edge) и игры мимо VPN",
			Mode: PerAppBlacklist,
			Targets: []AppTargetRule{
				{ID: "def-edge", Enabled: true, Kind: "exe", Name: "Microsoft Edge (Прямой РФ)", Value: "msedge.exe"},
			},
		},
		{
			ID:   "preset-discord-browser",
			Name: "Только Discord и Chrome в VPN",
			Mode: PerAppWhitelist,
			Targets: []AppTargetRule{
				{ID: "def-discord", Enabled: true, Kind: "exe", Name: "Discord", Value: "Discord.exe"},
				{ID: "def-chrome", Enabled: true, Kind: "exe", Name: "Google Chrome", Value: "chrome.exe"},
			},
		},
	}
}
