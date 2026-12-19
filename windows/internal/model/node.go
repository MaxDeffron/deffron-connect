package model

import "time"

// ProtocolType перечисляет поддерживаемые типы прокси-протоколов.
type ProtocolType string

const (
	ProtoVLESS       ProtocolType = "vless"
	ProtoVMess       ProtocolType = "vmess"
	ProtoTrojan      ProtocolType = "trojan"
	ProtoShadowsocks ProtocolType = "shadowsocks"
	ProtoHysteria2   ProtocolType = "hysteria2"
	ProtoTUIC        ProtocolType = "tuic"
	ProtoWireGuard   ProtocolType = "wireguard"
	ProtoSOCKS       ProtocolType = "socks"
	ProtoHTTP        ProtocolType = "http"
)

// TransportConfig описывает транспортный слой (ws, grpc, http, httpupgrade).
type TransportConfig struct {
	Type                string            `json:"type,omitempty"` // "", "ws", "grpc", "http", "httpupgrade"
	Path                string            `json:"path,omitempty"`
	Host                string            `json:"host,omitempty"`
	Headers             map[string]string `json:"headers,omitempty"`
	ServiceName         string            `json:"service_name,omitempty"`
	MaxEarlyData        int               `json:"max_early_data,omitempty"`
	EarlyDataHeaderName string            `json:"early_data_header_name,omitempty"`
}

// TLSConfig описывает параметры TLS / Reality / uTLS.
type TLSConfig struct {
	Enabled         bool     `json:"enabled"`
	ServerName      string   `json:"server_name,omitempty"`
	Insecure        bool     `json:"insecure,omitempty"`
	ALPN            []string `json:"alpn,omitempty"`
	UTLSFingerprint string   `json:"utls_fingerprint,omitempty"`
	RealityEnabled  bool     `json:"reality_enabled,omitempty"`
	RealityPubKey   string   `json:"reality_public_key,omitempty"`
	RealityShortID  string   `json:"reality_short_id,omitempty"`
}

// WireGuardSpecific хранит поля, специфичные для WireGuard endpoint.
type WireGuardSpecific struct {
	LocalAddresses []string `json:"local_addresses,omitempty"`
	PrivateKey     string   `json:"private_key,omitempty"`
	PeerPublicKey  string   `json:"peer_public_key,omitempty"`
	PreSharedKey   string   `json:"pre_shared_key,omitempty"`
	Reserved       []uint8  `json:"reserved,omitempty"`
	MTU            uint32   `json:"mtu,omitempty"`
}

// Node описывает один распарсенный прокси-сервер внутри профиля.
type Node struct {
	ID       string       `json:"id"`
	Tag      string       `json:"tag"`
	Name     string       `json:"name"`
	Protocol ProtocolType `json:"protocol"`
	Server   string       `json:"server"`
	Port     uint16       `json:"port"`
	RawURI   string       `json:"raw_uri,omitempty"`

	// Авторизация / протокольные поля
	UUID             string `json:"uuid,omitempty"`
	Flow             string `json:"flow,omitempty"`
	Security         string `json:"security,omitempty"` // шифр VMess
	AlterID          int    `json:"alter_id,omitempty"`
	PacketEncoding   string `json:"packet_encoding,omitempty"`
	Password         string `json:"password,omitempty"`
	Username         string `json:"username,omitempty"`
	Method           string `json:"method,omitempty"` // шифр Shadowsocks
	Plugin           string `json:"plugin,omitempty"`
	PluginOpts       string `json:"plugin_opts,omitempty"`
	ObfsType         string `json:"obfs_type,omitempty"` // Hysteria2 salamander
	ObfsPassword     string `json:"obfs_password,omitempty"`
	UpMbps           int    `json:"up_mbps,omitempty"`
	DownMbps         int    `json:"down_mbps,omitempty"`
	CongestionCtrl   string `json:"congestion_control,omitempty"` // TUIC
	UDPRelayMode     string `json:"udp_relay_mode,omitempty"`
	ZeroRTTHandshake bool   `json:"zero_rtt_handshake,omitempty"`

	TLS       TLSConfig         `json:"tls"`
	Transport TransportConfig   `json:"transport"`
	WG        WireGuardSpecific `json:"wg,omitempty"`

	// Runtime-метрики (заполняются при пинге)
	LastPingMs int       `json:"last_ping_ms"` // -1 = ошибка/таймаут, 0 = не проверялся
	ResolvedIP string    `json:"resolved_ip,omitempty"`
	TestedAt   time.Time `json:"tested_at,omitempty"`
}

// SubscriptionInfo хранит данные квоты из заголовка Subscription-Userinfo.
type SubscriptionInfo struct {
	UploadBytes   int64 `json:"upload_bytes"`
	DownloadBytes int64 `json:"download_bytes"`
	TotalBytes    int64 `json:"total_bytes"`
	ExpireUnix    int64 `json:"expire_unix"`
}

// SubClientMode задаёт профиль эмуляции заголовков клиента (User-Agent + x-hwid) при загрузке подписки.
type SubClientMode string

const (
	SubClientAuto     SubClientMode = "auto"     // Автоподбор: Hiddify+HWID -> авто-повтор через Happ / v2RayTun при заглушке
	SubClientHapp     SubClientMode = "happ"     // Эмуляция Happ (Windows + x-hwid)
	SubClientV2RayTun SubClientMode = "v2raytun" // Эмуляция v2RayTun (Windows + x-hwid)
	SubClientHiddify  SubClientMode = "hiddify"  // Стандартный HiddifyNext (+ x-hwid)
	SubClientMihomo   SubClientMode = "mihomo"   // Clash Meta / Mihomo
)

// Profile объединяет подписку (или ручной набор ссылок) и список её нод.
type Profile struct {
	ID             string           `json:"id"`
	Name           string           `json:"name"`
	URL            string           `json:"url,omitempty"` // пусто для локального профиля
	ClientMode     SubClientMode    `json:"client_mode,omitempty"`
	ResolvedClient string           `json:"resolved_client,omitempty"`
	RawContent     string           `json:"raw_content,omitempty"`
	UpdatedAt      time.Time        `json:"updated_at"`
	UpdateInterval int              `json:"update_interval_hours,omitempty"`
	SubInfo        SubscriptionInfo `json:"sub_info"`
	Nodes          []Node           `json:"nodes"`
}
