package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"myvpn/internal/dpi"
	"myvpn/internal/model"
	"myvpn/internal/netguard"
)

var (
	modShell32          = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteExW = modShell32.NewProc("ShellExecuteExW")
)

const (
	seeMaskNoCloseProcess = 0x00000040
	seeMaskNoAsync        = 0x00000100
	seeMaskNoZoneChecks   = 0x00800000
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

// Client обращается к локальной службе MyVPNService из непривилегированного UI-процесса.
type Client struct {
	dataDir    string
	httpClient *http.Client
}

func NewClient(dataDir string) *Client {
	return &Client{
		dataDir:    dataDir,
		httpClient: &http.Client{Timeout: 8 * time.Second},
	}
}

func (c *Client) token() string {
	tok, _ := EnsureIPCToken(c.dataDir)
	return tok
}

func (c *Client) postJSON(ctx context.Context, path string, in any, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+ServiceListenAddr+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token())
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("ошибка службы (%d): %s", resp.StatusCode, string(b))
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func (c *Client) Status(ctx context.Context) (*DaemonStatusResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+ServiceListenAddr+"/v1/status", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token())
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var st DaemonStatusResponse
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return nil, err
	}
	return &st, nil
}

func (c *Client) StartCore(ctx context.Context, configJSON []byte) (int, error) {
	var res StartCoreResponse
	if err := c.postJSON(ctx, "/v1/start", StartCoreRequest{ConfigJSON: configJSON}, &res); err != nil {
		return 0, err
	}
	if !res.OK {
		return 0, fmt.Errorf("%s", res.Error)
	}
	return res.PID, nil
}

func (c *Client) StopCore(ctx context.Context) error {
	return c.postJSON(ctx, "/v1/stop", nil, nil)
}

func (c *Client) StartDPI(ctx context.Context, spec dpi.LaunchSpec) (int, error) {
	var res StartCoreResponse
	if err := c.postJSON(ctx, "/v1/dpi/start", StartDPIRequest{Spec: spec}, &res); err != nil {
		return 0, err
	}
	if !res.OK {
		return 0, fmt.Errorf("%s", res.Error)
	}
	return res.PID, nil
}

func (c *Client) StopDPI(ctx context.Context) error {
	return c.postJSON(ctx, "/v1/dpi/stop", nil, nil)
}

func (c *Client) Heal(ctx context.Context, dryRun bool) (*netguard.HealReport, error) {
	var rep netguard.HealReport
	if err := c.postJSON(ctx, "/v1/heal", HealRequest{DryRun: dryRun}, &rep); err != nil {
		return nil, err
	}
	return &rep, nil
}

// QuitService просит службу остановить все процессы и выгрузиться из памяти (когда ServiceAutostart == false).
func (c *Client) QuitService(ctx context.Context) error {
	return c.postJSON(ctx, "/v1/quit", nil, nil)
}

// EnsureReady гарантирует, что служба запущена: если она установлена в ручном режиме (StartManual) и спит —
// будит её без UAC через Win32 StartService; если ещё не установлена — ставит 1 раз через UAC.
func (c *Client) EnsureReady(ctx context.Context, serviceExePath string, autostart bool) error {
	st := QueryOSServiceStatus()
	if st.Installed && st.Running {
		// Проверяем реальную доступность IPC и совпадение ipc.token (защита от запущенной старой/чужой копии службы)
		checkCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		_, err := c.Status(checkCtx)
		cancel()
		if err == nil {
			return nil
		}
	}
	if st.Installed && !st.Running {
		if StartInstalledServiceOnDemand() == nil {
			deadline := time.Now().Add(3500 * time.Millisecond)
			for time.Now().Before(deadline) {
				checkCtx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
				_, err := c.Status(checkCtx)
				cancel()
				if err == nil {
					return nil
				}
				time.Sleep(150 * time.Millisecond)
			}
		}
	}
	sub := "install"
	if autostart {
		sub = "install-auto"
	}
	return RunElevatedServiceCommand(serviceExePath, sub)
}

// StartInstalledServiceOnDemand запускает уже установленную службу в режиме StartManual без запроса UAC.
func StartInstalledServiceOnDemand() error {
	hManager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(hManager)

	namePtr, _ := syscall.UTF16PtrFromString(WindowsServiceName)
	hSvc, err := windows.OpenService(hManager, namePtr, windows.SERVICE_START|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(hSvc)

	if err := windows.StartService(hSvc, 0, nil); err != nil && err != windows.ERROR_SERVICE_ALREADY_RUNNING {
		return err
	}
	return nil
}

// QueryOSServiceStatus безопасно (read-only, без прав админа) проверяет наличие и статус службы в SCM.
func QueryOSServiceStatus() model.ServiceStatus {
	st := model.ServiceStatus{IsAdmin: checkTokenElevated()}
	hManager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		st.Message = "нет доступа к SCM"
		return st
	}
	defer windows.CloseServiceHandle(hManager)

	namePtr, _ := syscall.UTF16PtrFromString(WindowsServiceName)
	hSvc, err := windows.OpenService(hManager, namePtr, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		st.Installed = false
		return st
	}
	defer windows.CloseServiceHandle(hSvc)

	st.Installed = true
	var svcStatus windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(hSvc, &svcStatus); err == nil {
		st.Running = svcStatus.CurrentState == uint32(svc.Running)
	}
	return st
}

// RunElevatedServiceCommand вызывает стандартное окно UAC (ShellExecuteExW "runas") ровно 1 раз для install/uninstall.
func RunElevatedServiceCommand(serviceExePath, subcommand string) error {
	if _, err := os.Stat(serviceExePath); err != nil {
		return fmt.Errorf("файл службы не найден: %s", serviceExePath)
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(serviceExePath)
	params, _ := syscall.UTF16PtrFromString(subcommand)

	info := shellExecuteInfo{
		fMask:        seeMaskNoCloseProcess | seeMaskNoAsync | seeMaskNoZoneChecks,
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
	if info.hProcess != 0 {
		defer windows.CloseHandle(info.hProcess)
		_, _ = windows.WaitForSingleObject(info.hProcess, 15000)
		var exitCode uint32
		if windows.GetExitCodeProcess(info.hProcess, &exitCode) == nil && exitCode != 0 {
			return fmt.Errorf("команда службы завершилась с кодом %d", exitCode)
		}
	}
	return nil
}

// InstallAndStartService устанавливает и запускает службу Windows (вызывается внутри повышенного процесса).
// По умолчанию (autostart == false) ставится StartManual («Вручную»), чтобы служба НЕ запускалась при старте ПК!
func InstallAndStartService(exePath string, autostart ...bool) error {
	wantAuto := len(autostart) > 0 && autostart[0]
	startType := uint32(mgr.StartManual)
	if wantAuto {
		startType = mgr.StartAutomatic
	}

	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	if existing, openErr := m.OpenService(WindowsServiceName); openErr == nil {
		_, _ = existing.Control(svc.Stop)
		deadline := time.Now().Add(6 * time.Second)
		for time.Now().Before(deadline) {
			st, qErr := existing.Query()
			if qErr != nil || st.State == svc.Stopped {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		_ = existing.Delete()
		_ = existing.Close()
		// Дожидаемся фактического удаления записи из SCM во избежание ERROR_SERVICE_MARKED_FOR_DELETE (1072)
		delDeadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(delDeadline) {
			probe, pErr := m.OpenService(WindowsServiceName)
			if pErr != nil {
				break
			}
			_ = probe.Close()
			time.Sleep(150 * time.Millisecond)
		}
	}

	s, err := m.CreateService(WindowsServiceName, exePath, mgr.Config{
		DisplayName: WindowsDisplayName,
		Description: "Помощник TUN/DPI (по умолчанию запускается только по требованию клиента, без автозагрузки с Windows)",
		StartType:   startType,
	}, "run")
	if err != nil {
		return err
	}
	defer s.Close()

	// Разрешаем интерактивному пользователю Windows (IU) будить ручную службу по требованию без повторных окон UAC.
	grantInteractiveServiceStart(WindowsServiceName)
	return s.Start()
}

// UpdateInstalledServiceStartType переключает режим запуска уже установленной службы между Manual и Automatic.
func UpdateInstalledServiceStartType(autostart bool) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(WindowsServiceName)
	if err != nil {
		return nil
	}
	defer s.Close()

	cfg, err := s.Config()
	if err != nil {
		return err
	}
	want := uint32(mgr.StartManual)
	if autostart {
		want = mgr.StartAutomatic
	}
	if cfg.StartType == want {
		return nil
	}
	cfg.StartType = want
	if err := s.UpdateConfig(cfg); err != nil {
		return err
	}
	grantInteractiveServiceStart(WindowsServiceName)
	return nil
}

func grantInteractiveServiceStart(svcName string) {
	const sddl = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPWPLORC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
	c := exec.Command("sc.exe", "sdset", svcName, sddl)
	c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x08000000, HideWindow: true}
	_ = c.Run()
}

// StopAndUninstallService дожидается полной остановки службы, удаляет её из SCM и чистит все сетевые хвосты.
func StopAndUninstallService(rootDir string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	if s, openErr := m.OpenService(WindowsServiceName); openErr == nil {
		_, _ = s.Control(svc.Stop)
		deadline := time.Now().Add(6 * time.Second)
		for time.Now().Before(deadline) {
			st, qErr := s.Query()
			if qErr != nil || st.State == svc.Stopped {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		err = s.Delete()
		_ = s.Close()
	}

	// Дополнительно гарантируем зачистку нашего sing-box, адаптера myvpn-tun, NRPT и журнала
	if rootDir != "" {
		journal := netguard.NewJournalStore(filepath.Join(rootDir, "data"))
		singBoxExe := filepath.Join(rootDir, "bin", "sing-box.exe")
		netguard.EmergencyReset(journal, singBoxExe, false)
	}
	return err
}

func checkTokenElevated() bool {
	var token windows.Token
	err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token)
	if err != nil {
		return false
	}
	defer token.Close()
	return token.IsElevated()
}
