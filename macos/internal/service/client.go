package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"myvpn/internal/model"
	"myvpn/internal/netguard"
)

// Client обращается к привилегированному LaunchDaemon (com.myvpn.daemon) из непривилегированного UI-процесса.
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
		return fmt.Errorf("ошибка демона (%d): %s", resp.StatusCode, string(b))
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

func (c *Client) StartCore(ctx context.Context, configJSON []byte, clashPort uint16, clashSecret string) (int, error) {
	var res StartCoreResponse
	req := StartCoreRequest{
		ConfigJSON:   configJSON,
		ClashAPIPort: clashPort,
		ClashSecret:  clashSecret,
	}
	if err := c.postJSON(ctx, "/v1/start", req, &res); err != nil {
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

func (c *Client) Heal(ctx context.Context, dryRun bool) (*netguard.HealReport, error) {
	var rep netguard.HealReport
	if err := c.postJSON(ctx, "/v1/heal", HealRequest{DryRun: dryRun}, &rep); err != nil {
		return nil, err
	}
	return &rep, nil
}

func (c *Client) QuitService(ctx context.Context) error {
	DisarmDaemonWakeFile(c.dataDir)
	return c.postJSON(ctx, "/v1/quit", nil, nil)
}

func (c *Client) SetSystemProxy(ctx context.Context, enable bool, listenPort uint16, extraBypass []string, forceClear bool) error {
	var res SysProxyResponse
	err := c.postJSON(ctx, "/v1/sysproxy", SysProxyRequest{
		Enable:      enable,
		ListenPort:  listenPort,
		ExtraBypass: extraBypass,
		ForceClear:  forceClear,
	}, &res)
	if err != nil {
		return err
	}
	if !res.OK {
		return fmt.Errorf("%s", res.Error)
	}
	return nil
}

// DaemonWakeFilePath возвращает путь файла-триггера launchd KeepAlive.PathState для пробуждения демона без пароля.
func DaemonWakeFilePath(dataDir string) string {
	return filepath.Join(dataDir, "runtime", "daemon.wake")
}

// ArmDaemonWakeFile создаёт файл-триггер, по которому macOS launchd мгновенно поднимает установленный LaunchDaemon без запроса пароля.
func ArmDaemonWakeFile(dataDir string) error {
	wakePath := DaemonWakeFilePath(dataDir)
	dir := filepath.Dir(wakePath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	netguard.SyncOwnerToUserDir(dir, dataDir)
	if err := os.WriteFile(wakePath, []byte("1\n"), 0o644); err != nil {
		return err
	}
	netguard.SyncOwnerToUserDir(wakePath, dataDir)
	return nil
}

// DisarmDaemonWakeFile удаляет файл-триггер, чтобы после выхода из программы launchd держал 0 фоновых процессов.
func DisarmDaemonWakeFile(dataDir string) {
	if dataDir == "" {
		return
	}
	_ = os.Remove(DaemonWakeFilePath(dataDir))
}

// EnsureReady проверяет живость и токен демона: если plist уже установлен и спит — будит его через PathState без окна пароля;
// если не установлен (первый запуск) — устанавливает 1 раз через системное окно Touch ID / пароля macOS.
func (c *Client) EnsureReady(ctx context.Context, serviceExePath, binDir, dataDir string, autostart bool) error {
	st := QueryOSServiceStatus()
	if st.Running {
		checkCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		_, err := c.Status(checkCtx)
		cancel()
		if err == nil {
			return nil
		}
	}
	if st.Installed && !st.Running {
		if ArmDaemonWakeFile(dataDir) == nil {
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
	instCmd := "install"
	if autostart {
		instCmd = "install-auto"
	}
	return RunElevatedServiceCommand(serviceExePath, binDir, dataDir, instCmd)
}

// SyncMacLaunchAgent управляет пользовательским автозапуском ~/Library/LaunchAgents/com.myvpn.client.deffron.plist (по умолчанию ВЫКЛ).
func SyncMacLaunchAgent(enabled bool) error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	agentPath := filepath.Join(home, "Library", "LaunchAgents", "com.myvpn.client.deffron.plist")
	if !enabled {
		_ = os.Remove(agentPath)
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	_ = os.MkdirAll(filepath.Dir(agentPath), 0o755)
	body := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>com.myvpn.client.deffron</string>
	<key>ProgramArguments</key><array><string>%s</string></array>
	<key>RunAtLoad</key><true/>
</dict>
</plist>
`, xmlEscape(exe))
	return os.WriteFile(agentPath, []byte(body), 0o644)
}

// QueryOSServiceStatus безопасно проверяет наличие LaunchDaemon plist и доступность локального порта демона.
func QueryOSServiceStatus() model.ServiceStatus {
	st := model.ServiceStatus{IsAdmin: IsCurrentProcessAdmin()}
	if runtime.GOOS != "darwin" {
		return st
	}
	if _, err := os.Stat(MacDaemonPlist); err == nil {
		st.Installed = true
	}
	conn, err := net.DialTimeout("tcp", ServiceListenAddr, 250*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		st.Running = true
		st.Installed = true
	}
	return st
}

// RunElevatedServiceCommand запрашивает стандартное окно Touch ID / пароля macOS (osascript) ровно 1 раз для install/uninstall.
func RunElevatedServiceCommand(serviceExePath, binDir, dataDir, subcommand string) error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("установка LaunchDaemon поддерживается только на macOS")
	}
	if _, err := os.Stat(serviceExePath); err != nil {
		return fmt.Errorf("бинарник демона не найден: %s", serviceExePath)
	}

	// Заранее создаём папку данных и ipc.token от имени текущего пользователя, чтобы UI имел права чтения без root
	_, _ = EnsureIPCToken(dataDir)

	shellCmd := fmt.Sprintf("%s %s --bin %s --data %s",
		shellQuote(serviceExePath),
		shellQuote(subcommand),
		shellQuote(binDir),
		shellQuote(dataDir),
	)
	appleScript := fmt.Sprintf(`do shell script %q with administrator privileges`, shellCmd)
	out, err := exec.Command("/usr/bin/osascript", "-e", appleScript).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("запрос прав администратора macOS отклонён или завершился ошибкой: %s", msg)
	}

	if subcommand == "install" || subcommand == "install-auto" {
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if conn, dErr := net.DialTimeout("tcp", ServiceListenAddr, 200*time.Millisecond); dErr == nil {
				_ = conn.Close()
				return nil
			}
			time.Sleep(150 * time.Millisecond)
		}
	}
	return nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// BuildLaunchDaemonPlist формирует XML для /Library/LaunchDaemons/com.myvpn.daemon.plist.
// По умолчанию (autostart == false) RunAtLoad выключен (0 процессов при старте Mac!), а пробуждение работает без пароля через KeepAlive.PathState!
func BuildLaunchDaemonPlist(exePath, binDir, dataDir string, autostart ...bool) string {
	wantAuto := len(autostart) > 0 && autostart[0]
	runAtLoadTag := "<false/>"
	keepAliveBlock := fmt.Sprintf(`<dict>
		<key>PathState</key>
		<dict>
			<key>%s</key>
			<true/>
		</dict>
	</dict>`, xmlEscape(DaemonWakeFilePath(dataDir)))
	if wantAuto {
		runAtLoadTag = "<true/>"
		keepAliveBlock = "<true/>"
	}
	logPath := filepath.Join(dataDir, "runtime-daemon", "daemon.log")
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>run</string>
		<string>--bin</string>
		<string>%s</string>
		<string>--data</string>
		<string>%s</string>
	</array>
	<key>WorkingDirectory</key>
	<string>%s</string>
	<key>RunAtLoad</key>
	%s
	<key>KeepAlive</key>
	%s
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>StandardOutPath</key>
	<string>%s</string>
	<key>StandardErrorPath</key>
	<string>%s</string>
</dict>
</plist>
`, xmlEscape(MacDaemonLabel), xmlEscape(exePath), xmlEscape(binDir), xmlEscape(dataDir), xmlEscape(dataDir), runAtLoadTag, keepAliveBlock, xmlEscape(logPath), xmlEscape(logPath))
}

func xmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&apos;",
	)
	return r.Replace(s)
}

// InstallAndStartService записывает LaunchDaemon plist и регистрирует его в launchd.
func InstallAndStartService(exePath, binDir, dataDir string, autostart ...bool) error {
	if err := os.MkdirAll(filepath.Join(dataDir, "runtime"), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "runtime-daemon"), 0o755); err != nil {
		return err
	}
	_, _ = EnsureIPCToken(dataDir)
	_ = ArmDaemonWakeFile(dataDir)
	netguard.SyncTreeOwnerToUserDir(dataDir, dataDir)

	_ = exec.Command("/bin/launchctl", "bootout", "system/"+MacDaemonLabel).Run()
	time.Sleep(250 * time.Millisecond)

	plistContent := BuildLaunchDaemonPlist(exePath, binDir, dataDir, autostart...)
	if err := os.WriteFile(MacDaemonPlist, []byte(plistContent), 0o644); err != nil {
		return fmt.Errorf("не удалось записать %s: %w", MacDaemonPlist, err)
	}
	_ = exec.Command("/usr/sbin/chown", "root:wheel", MacDaemonPlist).Run()

	if out, err := exec.Command("/bin/launchctl", "bootstrap", "system", MacDaemonPlist).CombinedOutput(); err != nil {
		if out2, err2 := exec.Command("/bin/launchctl", "load", "-w", MacDaemonPlist).CombinedOutput(); err2 != nil {
			return fmt.Errorf("launchctl bootstrap error: %s / %s", strings.TrimSpace(string(out)), strings.TrimSpace(string(out2)))
		}
	}
	_ = exec.Command("/bin/launchctl", "kickstart", "-k", "system/"+MacDaemonLabel).Run()
	return nil
}

// StopAndUninstallService выгружает LaunchDaemon из launchd, удаляет plist и чистит все сетевые следы.
func StopAndUninstallService(binDir, dataDir string) error {
	DisarmDaemonWakeFile(dataDir)
	_ = exec.Command("/bin/launchctl", "bootout", "system/"+MacDaemonLabel).Run()
	_ = exec.Command("/bin/launchctl", "unload", "-w", MacDaemonPlist).Run()
	err := os.Remove(MacDaemonPlist)
	if os.IsNotExist(err) {
		err = nil
	}

	if dataDir != "" {
		journal := netguard.NewJournalStore(dataDir)
		singBoxBin := filepath.Join(binDir, "sing-box")
		netguard.EmergencyReset(journal, singBoxBin, false)
	}
	return err
}
