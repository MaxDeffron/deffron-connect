package killswitch

import (
	"net"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"

	"myvpn/internal/model"
)

// Only the local service derives these values. Failed lookups result in
// fewer exceptions, never in a broader permit.
type hostInfo struct {
	resolve      appIDFunc
	dhcpHost     string
	openVPNPaths []string
	openVPNLUID  uint64
}

func inspectHost(s model.AppSettings) hostInfo {
	h := hostInfo{resolve: localAppID}
	if dir, err := windows.GetSystemDirectory(); err == nil {
		h.dhcpHost = filepath.Join(dir, "svchost.exe")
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

	interfaces, _ := net.Interfaces()
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		row := windows.MibIfRow2{InterfaceIndex: uint32(iface.Index)}
		if windows.GetIfEntry2Ex(windows.MibIfEntryNormalWithoutStatistics, &row) != nil ||
			!isOpenVPN(&row, s.OpenVPN.AdapterName) {
			continue
		}
		if h.openVPNLUID != 0 {
			h.openVPNLUID = 0 // Multiple candidates. Do not guess which one is corporate.
			break
		}
		h.openVPNLUID = row.InterfaceLuid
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
	desc, suffix, numbered := strings.Cut(windows.UTF16ToString(row.Description[:]), " #")
	if desc != "OpenVPN Data Channel Offload" {
		return false
	}
	if !numbered {
		return true
	}
	n, err := strconv.ParseUint(suffix, 10, 32)
	return err == nil && n > 0
}
