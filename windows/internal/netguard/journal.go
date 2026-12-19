package netguard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Missing records absent registry values so recovery can remove keys we created.
type proxyState struct {
	Server   string
	Override string
	Enabled  uint32
	Missing  uint8
}

// GuardJournal хранит маркер активных сетевых изменений на диске на случай внезапного сбоя ПК или процесса.
type GuardJournal struct {
	ProxyActive       bool        `json:"proxy_active"`
	OurProxyAddress   string      `json:"our_proxy_address,omitempty"`
	OurProxyOverride  string      `json:"our_proxy_override,omitempty"`
	PrevProxyMissing  uint8       `json:"prev_proxy_missing,omitempty"`
	PartialProxy      *proxyState `json:"partial_proxy,omitempty"`
	PrevProxyEnable   uint64      `json:"prev_proxy_enable"`
	PrevProxyServer   string      `json:"prev_proxy_server,omitempty"`
	PrevProxyOverride string      `json:"prev_proxy_override,omitempty"`
	TunActive         bool        `json:"tun_active"`
	TunInterfaceName  string      `json:"tun_interface_name,omitempty"`
	SingBoxPID        int         `json:"sing_box_pid,omitempty"`
	SingBoxExePath    string      `json:"sing_box_exe_path,omitempty"`
	DPIActive         bool        `json:"dpi_active,omitempty"`
	WinwsExePath      string      `json:"winws_exe_path,omitempty"`
	UpdatedAt         time.Time   `json:"updated_at"`
}

type JournalStore struct {
	mu   sync.Mutex
	path string
}

func NewJournalStore(dataDir string) *JournalStore {
	return &JournalStore{
		path: filepath.Join(dataDir, "network-guard.json"),
	}
}

func (s *JournalStore) Load() (*GuardJournal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked()
}

func (s *JournalStore) loadLocked() (*GuardJournal, error) {
	b, err := os.ReadFile(s.path)
	if err != nil {
		return nil, err
	}
	var j GuardJournal
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, err
	}
	return &j, nil
}

func (s *JournalStore) Save(j *GuardJournal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	j.UpdatedAt = time.Now()
	b, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "network-guard-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (s *JournalStore) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(s.path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
