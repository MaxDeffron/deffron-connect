package service

import (
	"myvpn/internal/dpi"
	"myvpn/internal/model"
)

const (
	WindowsServiceName = "MyVPNService"
	WindowsDisplayName = "MyVPN Tunnel Helper"
	ServiceListenAddr  = "127.0.0.1:29091"
)

type StartCoreRequest struct {
	ConfigJSON []byte `json:"config_json"`
}

type StartCoreResponse struct {
	OK    bool   `json:"ok"`
	PID   int    `json:"pid,omitempty"`
	Error string `json:"error,omitempty"`
}

type StartDPIRequest struct {
	Spec dpi.LaunchSpec `json:"spec"`
}

type DaemonStatusResponse struct {
	Running        bool              `json:"running"`
	StartedAtUnix  int64             `json:"started_at_unix,omitempty"`
	LastError      string            `json:"last_error,omitempty"`
	SingBoxVersion string            `json:"sing_box_version"`
	DPI            model.DPILiveInfo `json:"dpi"`
	RecentLogs     []model.LogEntry  `json:"recent_logs"`
}

type HealRequest struct {
	DryRun bool `json:"dry_run"`
}
