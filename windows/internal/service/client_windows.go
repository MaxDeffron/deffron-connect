package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"myvpn/internal/configgen"
	"myvpn/internal/dpi"
	"myvpn/internal/integrity"
	"myvpn/internal/model"
	"myvpn/internal/netguard"
)

var (
	ErrServiceStopped   = errors.New("служба остановлена")
	modShell32          = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteExW = modShell32.NewProc("ShellExecuteExW")
)

const (
	seeMaskNoCloseProcess = 0x00000040
	seeMaskNoAsync        = 0x00000100
)

type shellExecuteInfo struct {
	cbSize       uint32
	fMask        uint32
	hwnd         windows.Handle
	lpVerb       *uint16
	lpFile       *uint16
	lpParameters *uint16
	lpDirectory  *uint16
	nShow        int32
	hInstApp     windows.Handle
	lpIDList     uintptr
	lpClass      *uint16
	hkeyClass    windows.Handle
	dwHotKey     uint32
	hIcon        windows.Handle
	hProcess     windows.Handle
}

// Client keeps the portable installation identity separate from the
// privileged, protected copy registered with the Service Control Manager.
type Client struct {
	serviceExe string
}

func NewClient(dataDir string) *Client {
	return &Client{serviceExe: filepath.Join(filepath.Dir(dataDir), "bin", serviceBinary)}
}

func (c *Client) call(ctx context.Context, req request) (response, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var resp response
	s, _, err := openOwnedService(c.serviceExe, 0)
	if err != nil {
		return resp, err
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return resp, err
	}
	if st.State == svc.Stopped {
		return resp, ErrServiceStopped
	}
	if st.State != svc.Running || st.ProcessId == 0 {
		return resp, errors.New("служба не запущена")
	}
	pipe, err := openPipe(ctx, servicePipe, st.ProcessId)
	if err != nil {
		return resp, err
	}
	defer pipe.Close()
	stop := context.AfterFunc(ctx, func() { pipe.Close() })
	defer stop()
	if err := writeFrame(pipe, req); err != nil {
		return resp, err
	}
	if err := readFrame(pipe, &resp); err != nil {
		return resp, err
	}
	if resp.Error != "" {
		return resp, errors.New(resp.Error)
	}
	return resp, nil
}

func (c *Client) Status(ctx context.Context) (*DaemonStatusResponse, error) {
	resp, err := c.call(ctx, request{Command: "status"})
	if err == nil && resp.Status == nil {
		err = errors.New("служба не вернула статус")
	}
	return resp.Status, err
}

func (c *Client) StartCore(ctx context.Context, in configgen.BuildInput) (int, *bool, error) {
	req := &StartCoreRequest{
		Settings: in.Settings, Nodes: in.Nodes, SelectedNodeTag: in.SelectedNodeTag,
		OpenVPNState: in.OpenVPNState,
	}
	resp, err := c.call(ctx, request{Command: "start", Core: req})
	if err == nil && (resp.KillSwitchActive == nil || *resp.KillSwitchActive != in.Settings.ProtectTunnel()) {
		err = errors.New("Защита Kill Switch недоступна")
	}
	return resp.PID, resp.KillSwitchActive, err
}

func (c *Client) StopCore(ctx context.Context) error {
	_, err := c.call(ctx, request{Command: "stop"})
	return err
}

func (c *Client) StartDPI(ctx context.Context, spec dpi.LaunchSpec) (int, error) {
	resp, err := c.call(ctx, request{Command: "dpi/start", DPI: &spec})
	return resp.PID, err
}

func (c *Client) StopDPI(ctx context.Context) error {
	_, err := c.call(ctx, request{Command: "dpi/stop"})
	return err
}

func (c *Client) Heal(ctx context.Context, dryRun bool) (*netguard.HealReport, error) {
	resp, err := c.call(ctx, request{Command: "heal", DryRun: &dryRun})
	return resp.Heal, err
}

func (c *Client) QuitService(ctx context.Context) error {
	_, err := c.call(ctx, request{Command: "quit"})
	return err
}

// IPC failures must never trigger an elevated replacement. Only a missing
// service can be installed automatically, with the usual UAC prompt.
func (c *Client) EnsureReady(ctx context.Context, serviceExePath string, autostart bool) error {
	if !strings.EqualFold(c.serviceExe, serviceExePath) {
		return errOtherInstall
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	release, err := holdHelper(serviceExePath)
	if err != nil {
		return err
	}
	defer release()
	s, installed, err := openOwnedService(c.serviceExe, windows.SERVICE_START)
	switch {
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
		cmd := "install"
		if autostart {
			cmd = "install-auto"
		}
		if err := elevateHelper(serviceExePath, cmd); err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		defer s.Close()
		hash, err := fileDigest(serviceExePath)
		if err != nil {
			return err
		}
		if hash != installed.hash {
			return errors.New("обновите службу через настройки Deffron Connect")
		}
		if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return err
		}
	}
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for {
		_, err := c.Status(wait)
		if err == nil {
			return nil
		}
		select {
		case <-wait.Done():
			return fmt.Errorf("служба недоступна: %w", err)
		case <-time.After(150 * time.Millisecond):
		}
	}
}

func openOwnedService(exe string, extraAccess uint32) (*mgr.Service, deployment, error) {
	owner, err := currentSID()
	if err != nil {
		return nil, deployment{}, err
	}
	id, err := installationFor(exe, owner)
	if err != nil {
		return nil, deployment{}, err
	}
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, deployment{}, err
	}
	defer windows.CloseServiceHandle(scm)
	name, _ := windows.UTF16PtrFromString(WindowsServiceName)
	h, err := windows.OpenService(scm, name, windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS|extraAccess)
	if err != nil {
		return nil, deployment{}, err
	}
	s := &mgr.Service{Handle: h, Name: WindowsServiceName}
	cfg, err := s.Config()
	if err != nil {
		s.Close()
		return nil, deployment{}, err
	}
	installed, err := id.verify(cfg)
	if err != nil {
		s.Close()
		return nil, deployment{}, err
	}
	return s, installed, nil
}

func QueryOSServiceStatus() model.ServiceStatus {
	st := model.ServiceStatus{IsAdmin: IsCurrentProcessAdmin()}
	exe, err := os.Executable()
	if err != nil {
		return st
	}
	s, _, err := openOwnedService(filepath.Join(filepath.Dir(exe), "bin", serviceBinary), 0)
	if err != nil {
		if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			st.Message = err.Error()
		}
		return st
	}
	defer s.Close()
	st.Installed = true
	if current, err := s.Query(); err == nil {
		st.Running = current.State == svc.Running
	}
	return st
}

func holdHelper(exe string) (func(), error) {
	if !filepath.IsAbs(exe) || !strings.EqualFold(filepath.Base(exe), serviceBinary) || filepath.Clean(exe) != exe {
		return nil, errOtherInstall
	}
	return integrity.Hold(filepath.Dir(exe), integrity.Service)
}

// RunElevatedServiceCommand вызывает стандартное окно UAC (ShellExecuteExW "runas") ровно 1 раз для install/uninstall.
func RunElevatedServiceCommand(serviceExePath, subcommand string) error {
	switch subcommand {
	case "install", "install-auto", "set-manual", "set-auto", "uninstall":
	default:
		return errors.New("неверная команда службы")
	}
	release, err := holdHelper(serviceExePath)
	if err != nil {
		return err
	}
	defer release()
	return elevateHelper(serviceExePath, subcommand)
}

// Called only by the verified desktop path or the running helper itself.
func elevateHelper(serviceExePath, subcommand string) error {
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(serviceExePath)
	params, _ := syscall.UTF16PtrFromString(fmt.Sprintf("%s %d", subcommand, os.Getpid()))

	info := shellExecuteInfo{
		fMask:        seeMaskNoCloseProcess | seeMaskNoAsync,
		lpVerb:       verb,
		lpFile:       file,
		lpParameters: params,
		nShow:        windows.SW_HIDE,
	}
	info.cbSize = uint32(unsafe.Sizeof(info))

	ok, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&info)))
	if ok == 0 {
		return fmt.Errorf("запрос прав администратора отклонён: %w", callErr)
	}
	if info.hProcess == 0 {
		return errors.New("нет подтверждения запуска команды службы")
	}
	defer windows.CloseHandle(info.hProcess)
	if result, err := windows.WaitForSingleObject(info.hProcess, 30000); err != nil || result != windows.WAIT_OBJECT_0 {
		return errors.New("служба не ответила вовремя")
	}
	var exitCode uint32
	if err := windows.GetExitCodeProcess(info.hProcess, &exitCode); err != nil {
		return err
	}
	if exitCode != 0 {
		return fmt.Errorf("команда службы завершилась с кодом %d", exitCode)
	}
	return nil
}

func IsCurrentProcessAdmin() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}
