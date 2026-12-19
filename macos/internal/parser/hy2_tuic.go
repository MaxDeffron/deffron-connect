package parser

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"myvpn/internal/model"
)

func parseHysteria2(rawURI string) (model.Node, error) {
	u, err := url.Parse(rawURI)
	if err != nil {
		return model.Node{}, fmt.Errorf("некорректный Hysteria2 URI: %w", err)
	}
	host, port, err := splitHostPort(u.Host, 443)
	if err != nil {
		return model.Node{}, err
	}

	password := u.User.Username()
	if p, ok := u.User.Password(); ok && p != "" {
		password = password + ":" + p
	}
	q := u.Query()
	if password == "" {
		password = q.Get("auth")
	}

	insecureVal := strings.ToLower(firstNonEmpty(q.Get("insecure"), q.Get("allowInsecure")))
	tlsCfg := model.TLSConfig{
		Enabled:    true,
		ServerName: firstNonEmpty(q.Get("sni"), q.Get("peer"), host),
		Insecure:   insecureVal == "1" || insecureVal == "true",
	}
	if alpnStr := strings.TrimSpace(q.Get("alpn")); alpnStr != "" {
		for _, item := range strings.Split(alpnStr, ",") {
			if trimmed := strings.TrimSpace(item); trimmed != "" {
				tlsCfg.ALPN = append(tlsCfg.ALPN, trimmed)
			}
		}
	}

	upMbps, _ := strconv.Atoi(firstNonEmpty(q.Get("upmbps"), q.Get("up")))
	downMbps, _ := strconv.Atoi(firstNonEmpty(q.Get("downmbps"), q.Get("down")))
	obfsType := strings.TrimSpace(q.Get("obfs"))
	if strings.EqualFold(obfsType, "none") || strings.EqualFold(obfsType, "plain") {
		obfsType = ""
	}

	return model.Node{
		Name:         decodeFragment(u.EscapedFragment()),
		Protocol:     model.ProtoHysteria2,
		Server:       host,
		Port:         port,
		RawURI:       rawURI,
		Password:     password,
		ObfsType:     obfsType,
		ObfsPassword: q.Get("obfs-password"),
		UpMbps:       upMbps,
		DownMbps:     downMbps,
		TLS:          tlsCfg,
	}, nil
}

func parseTUIC(rawURI string) (model.Node, error) {
	u, err := url.Parse(rawURI)
	if err != nil {
		return model.Node{}, fmt.Errorf("некорректный TUIC URI: %w", err)
	}
	host, port, err := splitHostPort(u.Host, 443)
	if err != nil {
		return model.Node{}, err
	}

	uuid := u.User.Username()
	password, _ := u.User.Password()
	if uuid == "" {
		return model.Node{}, fmt.Errorf("в TUIC отсутствует UUID")
	}

	q := u.Query()
	insecureVal := strings.ToLower(firstNonEmpty(q.Get("allow_insecure"), q.Get("insecure"), q.Get("allowInsecure")))
	tlsCfg := model.TLSConfig{
		Enabled:    true,
		ServerName: firstNonEmpty(q.Get("sni"), host),
		Insecure:   insecureVal == "1" || insecureVal == "true",
	}
	if alpnStr := strings.TrimSpace(q.Get("alpn")); alpnStr != "" {
		for _, item := range strings.Split(alpnStr, ",") {
			if trimmed := strings.TrimSpace(item); trimmed != "" {
				tlsCfg.ALPN = append(tlsCfg.ALPN, trimmed)
			}
		}
	}

	cc := firstNonEmpty(q.Get("congestion_control"), "bbr")
	udpMode := firstNonEmpty(q.Get("udp_relay_mode"), "native")

	return model.Node{
		Name:             decodeFragment(u.EscapedFragment()),
		Protocol:         model.ProtoTUIC,
		Server:           host,
		Port:             port,
		RawURI:           rawURI,
		UUID:             uuid,
		Password:         password,
		CongestionCtrl:   cc,
		UDPRelayMode:     udpMode,
		ZeroRTTHandshake: q.Get("reduce_rtt") == "1" || q.Get("zero_rtt") == "1",
		TLS:              tlsCfg,
	}, nil
}
