package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
	"myvpn/internal/configgen"
	"myvpn/internal/model"
)

type dnsTransport func(*http.Request) (*http.Response, error)

func (f dnsTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestEncryptedServerLookup(t *testing.T) {
	server, err := configgen.DirectDNSServer("1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	tr := dnsTransport(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		if req.URL.String() != "https://1.1.1.1:443/dns-query" || req.Header.Get("Content-Type") != "application/dns-message" || req.Method != "POST" {
			return nil, fmt.Errorf("wrong endpoint")
		}
		data, _ := io.ReadAll(req.Body)
		var m dnsmessage.Message
		if err := m.Unpack(data); err != nil || len(m.Questions) != 1 {
			return nil, fmt.Errorf("bad query")
		}
		q := m.Questions[0]
		if q.Name.String() != "node.example." {
			return nil, fmt.Errorf("wrong name")
		}
		rr := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class}}
		if q.Type == dnsmessage.TypeA {
			rr.Body = &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}
		} else {
			rr.Body = &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::1").As16()}
		}
		m.Response = true
		other := rr
		other.Header.Name = dnsmessage.MustNewName("unrelated.test.")
		rr.Header.Name = dnsmessage.MustNewName("edge.example.")
		alias := dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeCNAME, Class: q.Class},
			Body:   &dnsmessage.CNAMEResource{CNAME: rr.Header.Name},
		}
		m.Answers = []dnsmessage.Resource{other, alias, rr}
		body, err := m.Pack()
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}, err
	})
	got := lookupServer(t.Context(), "node.example", server, tr)
	if calls.Load() != 2 || len(got) != 2 || got[0].String() != "192.0.2.1" || got[1].String() != "2001:db8::1" {
		t.Fatal(got, calls.Load())
	}
}

func TestServerExclusionsDryRun(t *testing.T) {
	nodes := []model.Node{{Server: "example.invalid"}, {Server: "192.0.2.5"}, {Server: "::ffff:192.0.2.5"}, {Server: "[2001:db8::1]"}}
	got, err := serverExclusions(t.Context(), nodes, "local", true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"192.0.2.5", "2001:db8::1"}) {
		t.Fatal(got)
	}
}

func TestServerLookupRejectsRedirect(t *testing.T) {
	var n atomic.Int32
	redirect := dnsTransport(func(r *http.Request) (*http.Response, error) {
		n.Add(1)
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": {"http://other.test/"}}, Body: http.NoBody}, nil
	})
	server, err := configgen.DirectDNSServer("https://[2001:db8::1]:8443/custom")
	if err != nil {
		t.Fatal(err)
	}
	if got := lookupServer(context.Background(), "node.example", server, redirect); len(got) != 0 || n.Load() != 2 {
		t.Fatal(got, n.Load())
	}
}

func TestUnsupportedLookupNeverFallsBack(t *testing.T) {
	nodes := []model.Node{{Server: "example.invalid"}}
	for _, raw := range []string{"h3://1.1.1.1", "quic://1.1.1.1", "https://dns.example"} {
		if _, err := serverExclusions(t.Context(), nodes, raw, false); err == nil {
			t.Fatalf("unexpected fallback for %s", raw)
		}
	}
}
