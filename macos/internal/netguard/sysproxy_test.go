package netguard

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

// Simulate networksetup output and writes without looking at any host settings.
type syntheticNetworkSetup struct {
	proxies map[string]string
	bypass  []string
	fail    string
	writes  []string
}

func (s *syntheticNetworkSetup) run(args ...string) (string, error) {
	flag := args[0]
	if flag == s.fail {
		return "", errors.New("synthetic command failure")
	}
	switch flag {
	case "-listallnetworkservices":
		return "An asterisk (*) denotes a disabled service.\nTest\n*Disabled\n", nil
	case "-getproxybypassdomains":
		return strings.Join(s.bypass, "\n"), nil
	case "-setproxybypassdomains":
		s.writes = append(s.writes, flag)
		s.bypass = slices.Clone(args[2:])
		if slices.Equal(s.bypass, []string{"Empty"}) {
			s.bypass = nil
		}
		return "", nil
	}
	if strings.HasPrefix(flag, "-get") {
		host, port, active := strings.Cut(s.proxies[flag[4:]], ":")
		if !active {
			return "Enabled: No\nServer: \nPort: 0\n", nil
		}
		return "Enabled: Yes\nServer: " + host + "\nPort: " + port + "\n", nil
	}
	s.writes = append(s.writes, flag)
	name := strings.TrimPrefix(flag, "-set")
	if strings.HasSuffix(name, "state") {
		delete(s.proxies, strings.TrimSuffix(name, "state"))
	} else {
		s.proxies[name] = args[2] + ":" + args[3]
	}
	return "", nil
}

func TestMacProxyKeepsUserChanges(t *testing.T) {
	store := NewJournalStore(t.TempDir())
	setup := &syntheticNetworkSetup{proxies: map[string]string{"webproxy": "previous.invalid:8080"}, bypass: []string{"old.invalid"}}
	if err := enableMacProxy(store, 20808, nil, setup.run); err != nil {
		t.Fatal(err)
	}
	setup.proxies["securewebproxy"] = "manual.invalid:9999"
	delete(setup.proxies, "socksfirewallproxy")
	setup.bypass = []string{"manual.invalid"}
	setup.writes = nil
	j, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := restoreMacProxy(store, j, setup.run); err != nil || !changed {
		t.Fatalf("restore: changed=%v err=%v", changed, err)
	}
	if !slices.Equal(setup.writes, []string{"-setwebproxy"}) || setup.proxies["webproxy"] != "previous.invalid:8080" || setup.proxies["securewebproxy"] != "manual.invalid:9999" || !slices.Equal(setup.bypass, []string{"manual.invalid"}) {
		t.Fatalf("unexpected restoration: %+v", setup)
	}
}

func TestMacProxyRejectsPartialSetupAndRetainsFailedRollback(t *testing.T) {
	store := NewJournalStore(t.TempDir())
	setup := &syntheticNetworkSetup{proxies: map[string]string{}, fail: "-setsecurewebproxy"}
	if err := enableMacProxy(store, 20808, nil, setup.run); err == nil || len(setup.proxies) != 0 {
		t.Fatal("partial proxy application succeeded or was left active")
	}
	if _, err := store.Load(); !os.IsNotExist(err) {
		t.Fatalf("unexpected journal: %v", err)
	}
	setup.fail = ""
	if err := enableMacProxy(store, 20808, []string{"test.invalid"}, setup.run); err != nil {
		t.Fatal(err)
	}
	j, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	setup.fail = "-setwebproxystate"
	if _, err := restoreMacProxy(store, j, setup.run); err == nil {
		t.Fatal("rollback failure hidden")
	}
	j, err = store.Load()
	if err != nil || !j.ProxyActive || len(j.MacProxyBackups) == 0 {
		t.Fatal("lost recovery state")
	}
	setup.fail = ""
	if _, err := restoreMacProxy(store, j, setup.run); err != nil || len(setup.proxies) != 0 || len(setup.bypass) != 0 {
		t.Fatalf("retry: %v, %+v", err, setup)
	}
}

func TestMacProxyRetriesFailedBypassRestoreIndependently(t *testing.T) {
	store := NewJournalStore(t.TempDir())
	setup := &syntheticNetworkSetup{proxies: map[string]string{}, bypass: []string{"previous.invalid"}}
	if err := enableMacProxy(store, 20808, nil, setup.run); err != nil {
		t.Fatal(err)
	}
	j, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	setup.fail = "-setproxybypassdomains"
	if _, err = restoreMacProxy(store, j, setup.run); err == nil || len(setup.proxies) != 0 {
		t.Fatal("expected a bypass-only failure")
	}
	j, err = store.Load()
	if err != nil || !j.ProxyActive {
		t.Fatal("failed restoration must retain journal")
	}
	setup.fail = ""
	if _, err := restoreMacProxy(store, j, setup.run); err != nil || !slices.Equal(setup.bypass, []string{"previous.invalid"}) {
		t.Fatalf("bypass retry: %v, %+v", err, setup.bypass)
	}
}
