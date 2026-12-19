package sim

import "testing"

func TestCorporateDNSFallback(t *testing.T) {
	cfg := `{"dns":{"final":"dns-remote","rules":[
 {"domain_suffix":["corp.test"],"action":"evaluate","server":"dns-ovpn","timeout":"2s"},
 {"action":"respond","match_response":true,"response_rcode":"NOERROR"},
 {"action":"respond","match_response":true,"response_rcode":"NXDOMAIN"},
 {"domain_suffix":["corp.test"],"action":"route","server":"dns-ovpn-2"}
 ]},"route":{"final":"direct"}}`
	m, err := LoadSingBoxFromJSON([]byte(cfg), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ domain, code, expected string }{
		{"mail.corp.test", "NOERROR", "dns-ovpn"},
		{"mail.corp.test", "NXDOMAIN", "dns-ovpn"},
		{"mail.corp.test", "SERVFAIL", "dns-ovpn-2"},
		{"public.test", "NOERROR", "dns-remote"},
	} {
		if srv, _, _ := m.resolveWithResponse(tc.domain, false, tc.code); srv != tc.expected {
			t.Fatalf("%+v via %s", tc, srv)
		}
	}
}

func TestRejectOrphanResponse(t *testing.T) {
	cfg := `{"dns":{"final":"remote","rules":[
 {"domain":["corp.test"],"action":"route","server":"corporate"},
 {"action":"respond","match_response":true,"response_rcode":"NOERROR"}
 ]},"route":{"final":"direct"}}`
	if _, err := LoadSingBoxFromJSON([]byte(cfg), ""); err == nil {
		t.Fatal("a response without a matching evaluate rule cannot be simulated")
	}
}
