package killswitch

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"myvpn/internal/model"
	"myvpn/internal/openvpn"
)

// Only the local service derives these values. Failed lookups result in
// fewer exceptions, never in a broader permit.
type hostInfo struct {
	resolve      appIDFunc
	serviceHost  string
	openVPNPaths []string
	work         workAccess
	dnsClient    *windows.SECURITY_DESCRIPTOR
}

// The service SID for NT SERVICE\Dnscache (sc.exe showsid Dnscache).
// Only grant FWP_ACTRL_MATCH_FILTER (0x1) to tokens carrying this SID.
// A fixed SID avoids account/domain lookups when the machine is offline.
const dnsClientSDDL = "D:(A;;CC;;;S-1-5-80-859482183-879914841-863379149-1145462774-2388618682)"

func inspectHost(s model.AppSettings) hostInfo {
	h := hostInfo{resolve: localAppID}
	if dir, err := windows.GetSystemDirectory(); err == nil && strings.EqualFold(filepath.Base(dir), "System32") {
		h.serviceHost = filepath.Join(dir, "svchost.exe")
	}
	if !s.OpenVPN.Enabled {
		return h
	}

	for _, folder := range []*windows.KNOWNFOLDERID{windows.FOLDERID_ProgramFiles, windows.FOLDERID_ProgramFilesX86} {
		root, err := windows.KnownFolderPath(folder, windows.KF_FLAG_DEFAULT)
		if err != nil || root == "" {
			continue
		}
		h.openVPNPaths = append(h.openVPNPaths, openVPNPaths(root)...)
	}

	adapters, policies := openvpn.LocalSnapshot()
	h.work = inspectWork(s, adapters, policies, func(row *windows.MibIfRow2) error {
		return windows.GetIfEntry2Ex(windows.MibIfEntryNormalWithoutStatistics, row)
	})
	if adapters != nil {
		h.work.info.SnapshotID = openvpn.SnapshotID(openvpn.AnalyzeSnapshot(adapters, policies, s))
	}
	if len(h.work.dns) != 0 {
		h.dnsClient, _ = windows.SecurityDescriptorFromString(dnsClientSDDL)
	}
	return h
}

func openVPNPaths(root string) []string {
	return []string{
		filepath.Join(root, "OpenVPN", "bin", "openvpn.exe"),
		filepath.Join(root, "OpenVPN Connect", "OpenVPNConnect.exe"),
		filepath.Join(root, "OpenVPN Connect", "ovpnconnector.exe"),
		filepath.Join(root, "OpenVPN Connect", "ovpnagent.exe"),
	}
}

// Check the driver's description, never the user-renamable alias alone.
// Windows may add a numbered suffix on subsequent installations.
func isOpenVPN(row *windows.MibIfRow2, adapterName string) bool {
	const hardwareInterface = 1 // MIB_IF_ROW2.InterfaceAndOperStatusFlags.HardwareInterface
	if row.Type != virtualInterface || row.InterfaceLuid == 0 || row.OperStatus != windows.IfOperStatusUp ||
		row.InterfaceAndOperStatusFlags&hardwareInterface != 0 {
		return false
	}
	if alias := strings.TrimSpace(adapterName); alias != "" && !strings.EqualFold(alias, windows.UTF16ToString(row.Alias[:])) {
		return false
	}
	kind := openvpn.DriverKind(windows.UTF16ToString(row.Description[:]))
	return kind == "dco" || kind == "tap"
}
