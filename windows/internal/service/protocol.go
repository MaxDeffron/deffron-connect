package service

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"

	"myvpn/internal/configgen"
	"myvpn/internal/dpi"
	"myvpn/internal/model"
	"myvpn/internal/netguard"
)

const (
	WindowsServiceName = "DeffronConnectService"
	WindowsDisplayName = "Deffron Connect Tunnel Helper"
	servicePipe        = `\\.\pipe\DeffronConnect.Service.v2`
	maxFrame           = 8 << 20
)

// IPC accepts the inputs used by the application's typed generator. The
// caller cannot supply raw core configuration, file names or executable paths.
type StartCoreRequest struct {
	Settings        model.AppSettings              `json:"settings"`
	Nodes           []model.Node                   `json:"nodes"`
	SelectedNodeTag string                         `json:"selected_node_tag"`
	OpenVPNState    *configgen.OpenVPNRuntimeState `json:"openvpn_state,omitempty"`
}

type request struct {
	Command string            `json:"command"`
	Core    *StartCoreRequest `json:"core,omitempty"`
	DPI     *dpi.LaunchSpec   `json:"dpi,omitempty"`
	DryRun  *bool             `json:"dry_run,omitempty"`
}

type response struct {
	// Missing on a transport error. Never infer a successful release from a broken pipe.
	KillSwitchActive *bool                 `json:"kill_switch_active,omitempty"`
	Error            string                `json:"error,omitempty"`
	PID              int                   `json:"pid,omitempty"`
	Status           *DaemonStatusResponse `json:"status,omitempty"`
	Heal             *netguard.HealReport  `json:"heal,omitempty"`
}

type DaemonStatusResponse struct {
	OpenVPNGuard     model.OpenVPNGuardInfo `json:"openvpn_guard"`
	KillSwitchActive bool                   `json:"kill_switch_active"`
	Running          bool                   `json:"running"`
	StartedAtUnix    int64                  `json:"started_at_unix,omitempty"`
	LastError        string                 `json:"last_error,omitempty"`
	SingBoxVersion   string                 `json:"sing_box_version"`
	DPI              model.DPILiveInfo      `json:"dpi"`
	RecentLogs       []model.LogEntry       `json:"recent_logs"`
}

func writeFrame(w io.Writer, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(data) > maxFrame {
		return errors.New("слишком большое сообщение службы")
	}
	if err := binary.Write(w, binary.BigEndian, uint32(len(data))); err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

func readFrame(r io.Reader, value any) error {
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return err
	}
	if n == 0 || n > maxFrame {
		return errors.New("недопустимый размер сообщения службы")
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(value) != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("недопустимое сообщение службы")
	}
	return nil
}
