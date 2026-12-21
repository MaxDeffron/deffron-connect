package configgen

// SingConfig описывает корневую структуру конфига sing-box v1.14+.
type SingConfig struct {
	Log          *LogConfig          `json:"log,omitempty"`
	DNS          *DNSConfig          `json:"dns,omitempty"`
	Inbounds     []Inbound           `json:"inbounds,omitempty"`
	Endpoints    []Endpoint          `json:"endpoints,omitempty"`
	Outbounds    []map[string]any    `json:"outbounds,omitempty"`
	Route        *RouteConfig        `json:"route,omitempty"`
	Experimental *ExperimentalConfig `json:"experimental,omitempty"`
}

type LogConfig struct {
	Disabled  bool   `json:"disabled,omitempty"`
	Level     string `json:"level,omitempty"`
	Output    string `json:"output,omitempty"`
	Timestamp bool   `json:"timestamp"`
}

type DNSConfig struct {
	Servers  []map[string]any `json:"servers"`
	Rules    []DNSRule        `json:"rules,omitempty"`
	Final    string           `json:"final,omitempty"`
	Strategy string           `json:"strategy,omitempty"`
}

type DNSRule struct {
	MatchResponse bool     `json:"match_response,omitempty"`
	ResponseCode  string   `json:"response_rcode,omitempty"`
	Timeout       string   `json:"timeout,omitempty"`
	Domain        []string `json:"domain,omitempty"`
	DomainSuffix  []string `json:"domain_suffix,omitempty"`
	DomainRegex   []string `json:"domain_regex,omitempty"`
	ProcessName   []string `json:"process_name,omitempty"`
	ProcessPath   []string `json:"process_path,omitempty"`
	Action        string   `json:"action"` // "route" | "reject"
	Server        string   `json:"server,omitempty"`
	Strategy      string   `json:"strategy,omitempty"`
	DisableCache  bool     `json:"disable_cache,omitempty"`
}

type Inbound struct {
	Type                string   `json:"type"`
	Tag                 string   `json:"tag"`
	InterfaceName       string   `json:"interface_name,omitempty"`
	Address             []string `json:"address,omitempty"`
	MTU                 uint32   `json:"mtu,omitempty"`
	AutoRoute           bool     `json:"auto_route,omitempty"`
	StrictRoute         bool     `json:"strict_route,omitempty"`
	RouteExcludeAddress []string `json:"route_exclude_address,omitempty"`
	Listen              string   `json:"listen,omitempty"`
	ListenPort          uint16   `json:"listen_port,omitempty"`
	SetSystemProxy      bool     `json:"set_system_proxy,omitempty"`
}

type Endpoint struct {
	Type       string          `json:"type"`
	Tag        string          `json:"tag"`
	Address    []string        `json:"address"`
	PrivateKey string          `json:"private_key"`
	MTU        uint32          `json:"mtu,omitempty"`
	Peers      []WireGuardPeer `json:"peers"`
}

type WireGuardPeer struct {
	Address      string   `json:"address"`
	Port         uint16   `json:"port"`
	PublicKey    string   `json:"public_key"`
	PreSharedKey string   `json:"pre_shared_key,omitempty"`
	AllowedIPs   []string `json:"allowed_ips"`
	Reserved     []uint8  `json:"reserved,omitempty"`
}

type DomainResolverRef struct {
	Server   string `json:"server"`
	Strategy string `json:"strategy,omitempty"`
}

type RouteConfig struct {
	AutoDetectInterface   bool               `json:"auto_detect_interface,omitempty"`
	FindProcess           bool               `json:"find_process,omitempty"`
	DefaultDomainResolver *DomainResolverRef `json:"default_domain_resolver,omitempty"`
	Rules                 []RouteRule        `json:"rules,omitempty"`
	Final                 string             `json:"final,omitempty"`
}

type RouteRule struct {
	Inbound          []string `json:"inbound,omitempty"`
	Protocol         []string `json:"protocol,omitempty"`
	IPVersion        int      `json:"ip_version,omitempty"`
	IPIsPrivate      bool     `json:"ip_is_private,omitempty"`
	IPCIDR           []string `json:"ip_cidr,omitempty"`
	Domain           []string `json:"domain,omitempty"`
	DomainSuffix     []string `json:"domain_suffix,omitempty"`
	DomainRegex      []string `json:"domain_regex,omitempty"`
	ProcessName      []string `json:"process_name,omitempty"`
	ProcessPath      []string `json:"process_path,omitempty"`
	ProcessPathRegex []string `json:"process_path_regex,omitempty"`
	Port             []uint16 `json:"port,omitempty"`
	Action           string   `json:"action"` // "sniff" | "hijack-dns" | "resolve" | "route" | "reject"
	Outbound         string   `json:"outbound,omitempty"`
}

type ExperimentalConfig struct {
	CacheFile *CacheFileConfig `json:"cache_file,omitempty"`
	ClashAPI  *ClashAPIConfig  `json:"clash_api,omitempty"`
}

type CacheFileConfig struct {
	Enabled     bool   `json:"enabled"`
	Path        string `json:"path,omitempty"`
	CacheID     string `json:"cache_id,omitempty"`
	StoreFakeIP bool   `json:"store_fakeip,omitempty"`
}

type ClashAPIConfig struct {
	ExternalController string `json:"external_controller"`
	Secret             string `json:"secret,omitempty"`
}

// OpenVPNRuntimeState передаёт динамически обнаруженные параметры адаптера OpenVPN (для Этапа 2).
type OpenVPNRuntimeState struct {
	AdapterUp      bool
	InterfaceName  string
	InterfaceIndex uint32
	InterfaceLUID  uint64
	Driver         string
	GatewayIPs     []string // Внешние IP/32 самого сервера OpenVPN (исключаются из TUN заранее!)
	RoutesCIDR     []string
	DNSServers     []string
	DNSSuffixes    []string
	// Work zones learned in this process while OpenVPN was up. Never
	// persist these in preferences or use them to infer new resolvers.
	ReservedDomains []string            `json:",omitempty"`
	DomainResolvers map[string][]string // NRPT suffix to ordered, dedicated resolvers.
	ServerIP        string
}

// BuildContext хранит промежуточное состояние конвейера слоёв при генерации конфига.
type BuildContext struct {
	DNSServers          []map[string]any
	DNSRules            []DNSRule
	RouteRules          []RouteRule
	ExtraOutbounds      []map[string]any
	RouteExcludeAddress []string
	DisableStrictRoute  bool
}
