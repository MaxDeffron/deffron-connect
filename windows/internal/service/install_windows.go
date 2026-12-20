package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func currentSID() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// Keep existing personal installations and shortcuts working. Pin both
// supported desktop filenames to the same portable directory.
func isInstallerCaller(exe, caller string) bool {
	root := filepath.Dir(filepath.Dir(exe))
	return strings.EqualFold(caller, filepath.Join(root, "DeffronConnect.exe")) ||
		strings.EqualFold(caller, filepath.Join(root, "myvpn.exe")) || strings.EqualFold(caller, exe)
}

// UAC may use a different administrator's credentials. Read the SID from
// the initiating desktop process and verify it belongs to this installation.
func desktopSID(exe, pidText string) (string, error) {
	if pidText == "" {
		return currentSID()
	}
	pid, err := strconv.ParseUint(pidText, 10, 32)
	if err != nil {
		return "", err
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 32768)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", err
	}
	caller := windows.UTF16ToString(buf[:n])
	if !isInstallerCaller(exe, caller) {
		return "", errOtherInstall
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return "", err
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// Only the owner may query configuration/status and start the manual service.
// Changing its image, DACL or startup policy still requires elevation.
func serviceDescriptor(owner string) (*windows.SECURITY_DESCRIPTOR, error) {
	sid, err := windows.StringToSid(owner)
	if err != nil || sid.String() != owner {
		return nil, errOtherInstall
	}
	return windows.SecurityDescriptorFromString(fmt.Sprintf("D:P(A;;0x%x;;;SY)(A;;0x%x;;;BA)(A;;RC;;;OW)(A;;0x%x;;;%s)",
		windows.SERVICE_ALL_ACCESS, windows.SERVICE_ALL_ACCESS, windows.SERVICE_START|windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS, owner))
}

func restrictService(s *mgr.Service, owner string) error {
	sd, err := serviceDescriptor(owner)
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(s.Handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

func waitForState(s *mgr.Service, state svc.State) error {
	for deadline := time.Now().Add(6 * time.Second); time.Now().Before(deadline); {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == state {
			return nil
		}
		if state == svc.Running && st.State == svc.Stopped {
			return fmt.Errorf("служба не запустилась (код %d)", st.Win32ExitCode)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("истекло время ожидания службы")
}

func stopService(s *mgr.Service) error {
	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State == svc.Stopped {
		return nil
	}
	if st.State != svc.StopPending {
		if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return err
		}
	}
	return waitForState(s, svc.Stopped)
}

func startService(s *mgr.Service) error {
	if err := s.Start(); err != nil {
		return err
	}
	return waitForState(s, svc.Running)
}

// Request only what the given management operation needs on an existing
// service. Non-elevated desktop calls use the separate owner ACL.
func managementAccess(command string) uint32 {
	access := uint32(windows.SERVICE_QUERY_CONFIG | windows.SERVICE_QUERY_STATUS)
	switch command {
	case "uninstall":
		return access | windows.SERVICE_STOP | windows.DELETE
	case "install", "install-auto":
		return access | windows.SERVICE_CHANGE_CONFIG | windows.SERVICE_START | windows.SERVICE_STOP | windows.WRITE_DAC
	case "set-auto", "set-manual":
		return access | windows.SERVICE_CHANGE_CONFIG
	}
	return 0
}

// Management runs in the elevated helper. The legacy service and another
// installation's registration are never stopped, replaced or removed.
func ManageService(exe, command, callerPID string) error {
	switch command {
	case "install", "install-auto", "set-manual", "set-auto", "uninstall":
	default:
		return errors.New("неизвестная команда службы")
	}
	if !IsCurrentProcessAdmin() {
		// A manually invoked helper can only elevate its own running image.
		self, err := os.Executable()
		if err != nil || !strings.EqualFold(self, exe) {
			return errOtherInstall
		}
		return elevateHelper(self, command)
	}
	sid, err := desktopSID(exe, callerPID)
	if err != nil {
		return err
	}
	id, err := installationFor(exe, sid)
	if err != nil {
		return err
	}
	startType := uint32(mgr.StartManual)
	if command == "install-auto" || command == "set-auto" {
		startType = mgr.StartAutomatic
	}
	access := uint32(windows.SC_MANAGER_CONNECT)
	if command == "install" || command == "install-auto" {
		access |= windows.SC_MANAGER_CREATE_SERVICE
	}
	handle, err := windows.OpenSCManager(nil, nil, access)
	if err != nil {
		return err
	}
	m := &mgr.Mgr{Handle: handle}
	defer m.Disconnect()
	name, _ := windows.UTF16PtrFromString(WindowsServiceName)
	serviceHandle, err := windows.OpenService(handle, name, managementAccess(command))
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		if command == "install" || command == "install-auto" {
			return id.create(m, startType)
		}
		return nil
	}
	if err != nil {
		return err
	}
	s := &mgr.Service{Name: WindowsServiceName, Handle: serviceHandle}
	defer s.Close()
	cfg, err := s.Config()
	if err != nil {
		return err
	}
	prev, err := id.verify(cfg)
	if err != nil {
		return err
	}
	if err := prev.checkMarker(); err != nil {
		return err
	}
	switch command {
	case "set-manual", "set-auto":
		return changeService(s, startType, "")
	case "uninstall":
		if err := stopService(s); err != nil {
			return err
		}
		if err := s.Delete(); err != nil {
			return err
		}
		return os.RemoveAll(prev.root)
	default:
		return id.upgrade(s, prev, cfg.StartType, startType)
	}
}

func (id installation) create(m *mgr.Mgr, startType uint32) error {
	d, err := id.stage()
	if err != nil {
		return err
	}
	s, err := m.CreateService(WindowsServiceName, d.exe(), mgr.Config{
		DisplayName: WindowsDisplayName, StartType: startType, ServiceType: windows.SERVICE_WIN32_OWN_PROCESS,
		ServiceStartName: "LocalSystem", ErrorControl: mgr.ErrorNormal,
	}, "run", d.owner, d.hash)
	if err != nil {
		_ = os.RemoveAll(d.root)
		return err
	}
	defer s.Close()
	if err = restrictService(s, id.owner); err == nil {
		err = startService(s)
	}
	if err != nil {
		if stopService(s) == nil && s.Delete() == nil {
			_ = os.RemoveAll(d.root)
		}
	}
	return err
}

func changeService(s *mgr.Service, startType uint32, command string) error {
	var path *uint16
	if command != "" {
		p, err := windows.UTF16PtrFromString(command)
		if err != nil {
			return err
		}
		path = p
	}
	return windows.ChangeServiceConfig(s.Handle, windows.SERVICE_NO_CHANGE, startType, windows.SERVICE_NO_CHANGE, path, nil, nil, nil, nil, nil, nil)
}

func (id installation) upgrade(s *mgr.Service, prev deployment, oldType, startType uint32) error {
	d, err := id.stage()
	if err != nil {
		return err
	}
	status, err := s.Query()
	if err == nil {
		err = restrictService(s, id.owner)
	}
	if err == nil {
		err = stopService(s)
	}
	if err != nil {
		_ = os.RemoveAll(d.root)
		return err
	}
	if err = changeService(s, startType, d.command()); err == nil {
		err = startService(s)
	}
	if err == nil {
		return os.RemoveAll(prev.root)
	}
	// On a failed switch, restore the old registered image and start mode.
	// Keep both bundles if SCM cannot confirm rollback.
	if stopErr := stopService(s); stopErr != nil {
		return errors.Join(err, stopErr)
	}
	if rollbackErr := changeService(s, oldType, prev.command()); rollbackErr != nil {
		return errors.Join(err, rollbackErr)
	}
	_ = os.RemoveAll(d.root)
	if status.State == svc.Running {
		return errors.Join(err, startService(s))
	}
	return err
}

func RunInstalledService(exe, owner, hash string) error {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		return errors.New("службу запускает диспетчер служб Windows")
	}
	d := deployment{root: filepath.Dir(filepath.Dir(exe)), owner: owner, hash: hash}
	if err := d.checkMarker(); err != nil {
		return err
	}
	actual, err := fileDigest(exe)
	if err != nil || actual != hash {
		return errOtherInstall
	}
	return svc.Run(WindowsServiceName, newDaemon(d.root, d.owner))
}
