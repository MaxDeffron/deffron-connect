package service

import "myvpn/internal/model"

const (
	MacDaemonLabel    = "com.myvpn.daemon"
	MacDaemonPlist    = "/Library/LaunchDaemons/com.myvpn.daemon.plist"
	ServiceListenAddr = "127.0.0.1:29091"
)

type StartCoreRequest struct {
	ConfigJSON   []byte `json:"config_json"`
	ClashAPIPort uint16 `json:"clash_api_port,omitempty"`
	ClashSecret  string `json:"clash_secret,omitempty"`
}

type StartCoreResponse struct {
	OK    bool   `json:"ok"`
	PID   int    `json:"pid,omitempty"`
	Error string `json:"error,omitempty"`
}

type DaemonStatusResponse struct {
	Running        bool             `json:"running"`
	StartedAtUnix  int64            `json:"started_at_unix,omitempty"`
	LastError      string           `json:"last_error,omitempty"`
	SingBoxVersion string           `json:"sing_box_version"`
	RecentLogs     []model.LogEntry `json:"recent_logs"`
}

type HealRequest struct {
	DryRun bool `json:"dry_run"`
}

type SysProxyRequest struct {
	Enable      bool     `json:"enable"`
	ListenPort  uint16   `json:"listen_port,omitempty"`
	ExtraBypass []string `json:"extra_bypass,omitempty"`
	ForceClear  bool     `json:"force_clear,omitempty"`
}

type SysProxyResponse struct {
	OK      bool   `json:"ok"`
	Changed bool   `json:"changed,omitempty"`
	Error   string `json:"error,omitempty"`
}
