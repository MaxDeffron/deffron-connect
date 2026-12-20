package model

import "time"

// ConnectionState отражает статус VPN-клиента.
type ConnectionState string

const (
	StateDisconnected ConnectionState = "disconnected"
	StateConnecting   ConnectionState = "connecting"
	StateConnected    ConnectionState = "connected"
	StateStopping     ConnectionState = "stopping"
	StateError        ConnectionState = "error"
)

// ServiceStatus показывает состояние фоновой службы Windows.
type ServiceStatus struct {
	Installed bool   `json:"installed"`
	Running   bool   `json:"running"`
	IsAdmin   bool   `json:"is_admin"`
	Message   string `json:"message,omitempty"`
}

// TrafficSample содержит текущую скорость и суммарный трафик из Clash API.
type TrafficSample struct {
	UpBps     int64 `json:"up_bps"`
	DownBps   int64 `json:"down_bps"`
	UpTotal   int64 `json:"up_total"`
	DownTotal int64 `json:"down_total"`
}

// OpenVPNGuardInfo describes committed filters only. The helper derives it
// from its own Windows snapshot, independently of the desktop's IPC input.
type OpenVPNGuardInfo struct {
	State      string `json:"state"`
	Routes     int    `json:"routes"`
	DNS        int    `json:"dns"`
	IfIndex    uint32 `json:"if_index"`
	IfLUID     uint64 `json:"if_luid"`
	SnapshotID string `json:"snapshot_id,omitempty"`
}

// OpenVPNLiveInfo передаёт в UI живой статус обнаруженного адаптера OpenVPN.
type OpenVPNLiveInfo struct {
	Enabled       bool     `json:"enabled"`
	AdapterUp     bool     `json:"adapter_up"`
	InterfaceName string   `json:"interface_name,omitempty"`
	RoutesCount   int      `json:"routes_count"`
	DNSServers    []string `json:"dns_servers,omitempty"`
	DNSSuffixes   []string `json:"dns_suffixes,omitempty"`
	Driver        string   `json:"driver,omitempty"`
	DNSCount      int      `json:"dns_count"`
	DomainsCount  int      `json:"domains_count"`
	GuardState    string   `json:"guard_state,omitempty"`
	GuardRoutes   int      `json:"guard_routes"`
	GuardDNS      int      `json:"guard_dns"`
}

// DPIPresetInfo описывает доступный профиль стратегии Zapret (.bat).
type DPIPresetInfo struct {
	ID            string `json:"id"`
	Label         string `json:"label"`
	FileName      string `json:"file_name"`
	UsesFoolingTS bool   `json:"uses_fooling_ts"`
}

// DPILiveInfo передаёт в UI живой статус модуля обхода DPI (winws.exe / WinDivert).
type DPILiveInfo struct {
	Available     bool   `json:"available"`
	Running       bool   `json:"running"`
	ActivePreset  string `json:"active_preset,omitempty"`
	GameFilter    string `json:"game_filter,omitempty"`
	IPSetMode     string `json:"ipset_mode,omitempty"`
	PhysicalIfIdx int    `json:"physical_if_idx,omitempty"`
	AdaptedTS     bool   `json:"adapted_ts,omitempty"`
	LastError     string `json:"last_error,omitempty"`
}

// LiveConnection представляет активное соединение из Clash API (/connections).
type LiveConnection struct {
	ID          string   `json:"id"`
	Network     string   `json:"network"`
	Type        string   `json:"type"`
	Host        string   `json:"host"`
	DestIP      string   `json:"dest_ip"`
	DestPort    string   `json:"dest_port"`
	Process     string   `json:"process"`
	ProcessPath string   `json:"process_path"`
	Rule        string   `json:"rule"`
	RulePayload string   `json:"rule_payload"`
	Chains      []string `json:"chains"`
	Upload      int64    `json:"upload"`
	Download    int64    `json:"download"`
	Start       string   `json:"start"`
}

// LogEntry — одна строка лога ядра или клиента.
type LogEntry struct {
	Time    string `json:"time"`
	Level   string `json:"level"`
	Source  string `json:"source"` // "core" | "client" | "service"
	Message string `json:"message"`
}

// RuleCatalogItem описывает один элемент внутри группы инспектора списков (домен, подсеть или процесс).
type RuleCatalogItem struct {
	Value   string `json:"value"`
	Builtin bool   `json:"builtin"`
	Enabled bool   `json:"enabled"`
	Kind    string `json:"kind"` // "domain" | "cidr" | "process"
	Note    string `json:"note,omitempty"`
}

// RuleCatalogGroup описывает раскрываемую группу правил в инспекторе маршрутов и DPI.
type RuleCatalogGroup struct {
	ID             string            `json:"id"`
	Title          string            `json:"title"`
	Description    string            `json:"description"`
	Layer          string            `json:"layer"`           // "dpi" | "direct" | "vpn" | "block"
	EffectiveRoute string            `json:"effective_route"` // "direct_dpi" | "direct" | "vpn" | "block" | "inactive"
	RouteLabel     string            `json:"route_label"`
	GroupEnabled   bool              `json:"group_enabled"`
	ToggleSetting  string            `json:"toggle_setting"`
	ItemKind       string            `json:"item_kind"` // "domain" | "cidr"
	ExtraNotes     []string          `json:"extra_notes,omitempty"`
	TotalCount     int               `json:"total_count"`
	ActiveCount    int               `json:"active_count"`
	ModifiedCount  int               `json:"modified_count"`
	Items          []RuleCatalogItem `json:"items"`
}

// RuntimeStatus возвращается во фронтенд для отрисовки главного экрана.
type RuntimeStatus struct {
	KillSwitchUnknown bool            `json:"kill_switch_unknown"`
	KillSwitchActive  bool            `json:"kill_switch_active"`
	Failover          FailoverStatus  `json:"failover"`
	State             ConnectionState `json:"state"`
	ActiveProfileID   string          `json:"active_profile_id"`
	SelectedNodeTag   string          `json:"selected_node_tag"`
	CurrentResolved   string          `json:"current_resolved"`
	Mode              TunnelMode      `json:"mode"`
	StartedAt         *time.Time      `json:"started_at,omitempty"`
	LastError         string          `json:"last_error,omitempty"`
	CoreWarning       string          `json:"core_warning,omitempty"`
	ProxyWarning      string          `json:"proxy_warning,omitempty"`
	Traffic           TrafficSample   `json:"traffic"`
	Service           ServiceStatus   `json:"service"`
	OpenVPN           OpenVPNLiveInfo `json:"openvpn"`
	DPI               DPILiveInfo     `json:"dpi"`
	SingBoxVersion    string          `json:"sing_box_version"`
	SelfHealTriggered string          `json:"self_heal_triggered,omitempty"`
}
