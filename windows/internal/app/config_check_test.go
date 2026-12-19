package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"myvpn/internal/model"
)

func TestConfigCheckDoesNotChangeSession(t *testing.T) {
	c := newTestController(t, t.TempDir())
	c.state = model.StateConnected
	c.lastError = "preserve"
	handler := NewAPIMiddleware(c, nil)(nil)
	check := func(want string) {
		t.Helper()
		before := c.store.GetSettings()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/check-config", nil))
		var got configCheck
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.Result != want || strings.Contains(rec.Body.String(), "sensitive") {
			t.Fatalf("expected %s, got HTTP %d %s", want, rec.Code, rec.Body.String())
		}
		if !reflect.DeepEqual(before, c.store.GetSettings()) || c.state != model.StateConnected || c.lastError != "preserve" {
			t.Fatal("check changed settings or session")
		}
	}
	check("empty")
	c.store.data.ActiveProfileID = "sensitive"
	c.store.data.Profiles = []model.Profile{{ID: "sensitive", Nodes: []model.Node{{ID: "test", Tag: "sensitive", Server: "192.0.2.1", Port: 443, Protocol: model.ProtoVLESS, UUID: "00000000-0000-4000-8000-000000000d1c"}}}}
	check("missing")
	c.store.data.Settings.RemoteDNS = "tls://sensitive:99999"
	check("dns")
	c.store.data.Settings.MixedPort = c.store.data.Settings.ClashAPIPort
	check("ports")
}
