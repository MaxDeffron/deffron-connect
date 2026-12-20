package sim

// NIC описывает сетевой интерфейс эмулируемой Windows-машины.
type NIC struct {
	IfIdx          int
	Name           string
	HasPhysicalMAC bool
	IPv4           string
	HasIPv6        bool
	HasGateway     bool // Реальный шлюз роутера (например 192.168.42.1) есть только у физической карты интернета
	IsVirtualTUN   bool
}

// HostEnv моделирует сетевой стек тестового ПК (несколько адаптеров + настройки Windows TCP/ISP).
type HostEnv struct {
	NICs                 []NIC
	PhysicalIfIdx        int
	OpenVPNTapIfIdx      int
	OpenVPNRoutes        []string // Independent synthetic Windows routes, not sing-box rules.
	MyVPNTunIfIdx        int
	ISPSupportsIPv6      bool // У большинства региональных провайдеров РФ IPv6 отсутствует
	TCPTimestampsEnabled bool // В Windows 10/11 по умолчанию RFC1323 timestamps = disabled!
}

// DefaultUserPCTopology задаёт тестовую топологию:
// физическая карта с роутером + виртуальный адаптер OpenVPN с MAC-адресом + виртуальный Wintun deffron-tun.
func DefaultUserPCTopology() HostEnv {
	return HostEnv{
		NICs: []NIC{
			{
				IfIdx:          11,
				Name:           "Ethernet",
				HasPhysicalMAC: true,
				IPv4:           "192.168.42.50",
				HasIPv6:        false,
				HasGateway:     true,
				IsVirtualTUN:   false,
			},
			{
				IfIdx:          24,
				Name:           "Local Area Connection (TAP-Windows Adapter V9)",
				HasPhysicalMAC: true, // Ловушка: у TAP-адаптера тоже 6-байтный MAC, но нет шлюза интернета!
				IPv4:           "10.99.0.2",
				HasIPv6:        false,
				HasGateway:     false,
				IsVirtualTUN:   false,
			},
			{
				IfIdx:          42,
				Name:           "deffron-tun",
				HasPhysicalMAC: false,
				IPv4:           "172.20.0.1",
				HasIPv6:        true,
				HasGateway:     false,
				IsVirtualTUN:   true,
			},
		},
		PhysicalIfIdx:        11,
		OpenVPNTapIfIdx:      24,
		MyVPNTunIfIdx:        42,
		ISPSupportsIPv6:      false,
		TCPTimestampsEnabled: false,
	}
}

// SimulateNaivePhysicalDetector воспроизводит старую эвристику DetectPhysicalInterfaceIndex (по MAC без проверки шлюза),
// которая при наличии второго адаптера с MAC (например TAP-Windows Adapter) возвращала 0!
func SimulateNaivePhysicalDetector(env HostEnv) int {
	var candidates []int
	for _, nic := range env.NICs {
		if !nic.HasPhysicalMAC || nic.IsVirtualTUN {
			continue
		}
		candidates = append(candidates, nic.IfIdx)
	}
	if len(candidates) == 1 {
		return candidates[0]
	}
	return 0
}

// SimulateGatewayAwarePhysicalDetector находит физический адаптер строго по наличию реального IPv4-шлюза роутера.
func SimulateGatewayAwarePhysicalDetector(env HostEnv) int {
	for _, nic := range env.NICs {
		if nic.HasPhysicalMAC && nic.HasGateway && !nic.IsVirtualTUN {
			return nic.IfIdx
		}
	}
	return 0
}

// FlowRequest описывает симулируемое сетевое обращение конкретного приложения или игры.
type FlowRequest struct {
	Name         string
	ProcessName  string
	ProcessPath  string
	MixedInbound string // тег локального прокси для CONNECT, пусто для TUN
	PreResolved  bool   // для TUN адрес уже известен, Domain доступен только при sniff
	Network      string // "tcp" | "udp"
	Domain       string // например "youtube.com", "mail.yandex.ru", "psynet.gg" (пусто для чистого IP UDP-матча)
	DestIPv4     string
	DestIPv6     string // если сайт dual-stack (например mail.yandex.ru -> 2a02:6b8:a::a)
	DestPort     uint16
	L7Proto      string // "tls", "http", "quic", "discord", "stun", "game_udp"

	// Ожидания сценария для автоматического вердикта PASS / FAIL
	ExpectDNS       string // пусто для обращения без DNS
	RemoteDNSForDPI bool   // для этого домена пользователь явно выбрал DNS через VPN при прямом маршруте
	ExpectPath      string // "vpn" | "proxy-select" | "direct" | "direct+dpi" | "reject"
	ExpectZeroDPI   bool   // true, если DPI категорически не должен трогать этот поток (напр. YouTube при выкл YouTube в DPI)
}

// FlowTrace содержит полный пошаговый след прохождения пакета через Windows -> sing-box -> WinDivert -> ТСПУ -> Интернет.
type FlowTrace struct {
	Flow               FlowRequest
	DNSServerUsed      string
	DNSReturnedIPv6    bool
	SelectedIPFamily   int // 4 или 6, 0 для CONNECT по имени без выбора IP клиентом
	SingBoxRuleMatch   string
	SingBoxOutbound    string // "proxy-select" | "direct" | "reject"
	EgressIfIdx        int
	ViaWorkRoute       bool // Windows selected the work interface for a TUN exclusion.
	TunCapturedByDPI   bool // КРИТИЧНЫЙ БАГ: WinDivert перехватил пакет внутри виртуального deffron-tun!
	PhysicalMatchedDPI bool
	DPIProfileMatched  int // Номер сработавшего профиля --new (0 = не сработал)
	DPIDesyncMode      string
	DPIFoolingMode     string
	TSPUBypassed       bool
	DeliveredOK        bool
	Issues             []string
	Warnings           []string
}
