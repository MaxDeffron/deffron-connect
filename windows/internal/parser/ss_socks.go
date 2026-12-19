package parser

import (
	"fmt"
	"net/url"
	"strings"

	"myvpn/internal/model"
)

func parseShadowsocks(rawURI string) (model.Node, error) {
	rest := strings.TrimSpace(rawURI[len("ss://"):])
	var name string
	if idx := strings.Index(rest, "#"); idx != -1 {
		name = decodeFragment(rest[idx+1:])
		rest = rest[:idx]
	}

	var queryStr string
	if idx := strings.Index(rest, "?"); idx != -1 {
		queryStr = rest[idx+1:]
		rest = rest[:idx]
	}
	rest = strings.TrimSuffix(rest, "/")

	// Legacy формат: всё целиком закодировано в Base64 (method:password@host:port)
	if !strings.Contains(rest, "@") {
		decoded, ok := decodeAnyBase64(rest)
		if !ok || !strings.Contains(decoded, "@") {
			return model.Node{}, fmt.Errorf("некорректный формат Shadowsocks ссылки")
		}
		rest = decoded
	}

	atIdx := strings.LastIndex(rest, "@")
	userPart := rest[:atIdx]
	hostPart := rest[atIdx+1:]

	host, port, err := splitHostPort(hostPart, 8388)
	if err != nil {
		return model.Node{}, err
	}

	method, password, err := decodeSSUserInfo(userPart)
	if err != nil {
		return model.Node{}, err
	}

	var pluginName, pluginOpts string
	if queryStr != "" {
		if q, err := url.ParseQuery(queryStr); err == nil {
			if plug := q.Get("plugin"); plug != "" {
				parts := strings.SplitN(plug, ";", 2)
				pluginName = parts[0]
				if pluginName == "obfs-local" || pluginName == "simple-obfs" {
					pluginName = "obfs-local"
				}
				if len(parts) == 2 {
					pluginOpts = parts[1]
				}
			}
		}
	}

	return model.Node{
		Name:       name,
		Protocol:   model.ProtoShadowsocks,
		Server:     host,
		Port:       port,
		RawURI:     rawURI,
		Method:     method,
		Password:   password,
		Plugin:     pluginName,
		PluginOpts: pluginOpts,
	}, nil
}

func decodeSSUserInfo(userPart string) (string, string, error) {
	if unescaped, err := url.PathUnescape(userPart); err == nil {
		userPart = unescaped
	}
	if strings.Contains(userPart, ":") {
		parts := strings.SplitN(userPart, ":", 2)
		return parts[0], parts[1], nil
	}
	if decoded, ok := decodeAnyBase64(userPart); ok && strings.Contains(decoded, ":") {
		parts := strings.SplitN(decoded, ":", 2)
		return parts[0], parts[1], nil
	}
	return "", "", fmt.Errorf("не удалось извлечь шифр и пароль Shadowsocks")
}

func parseSOCKS(rawURI string) (model.Node, error) {
	u, err := url.Parse(rawURI)
	if err != nil {
		return model.Node{}, fmt.Errorf("некорректный SOCKS URI: %w", err)
	}
	host, port, err := splitHostPort(u.Host, 1080)
	if err != nil {
		return model.Node{}, err
	}

	user := u.User.Username()
	pass, hasPass := u.User.Password()
	if user != "" && !hasPass {
		if decoded, ok := decodeAnyBase64(user); ok && strings.Contains(decoded, ":") {
			parts := strings.SplitN(decoded, ":", 2)
			user, pass = parts[0], parts[1]
		}
	}

	return model.Node{
		Name:     decodeFragment(u.EscapedFragment()),
		Protocol: model.ProtoSOCKS,
		Server:   host,
		Port:     port,
		RawURI:   rawURI,
		Username: user,
		Password: pass,
	}, nil
}

func parseHTTPProxy(rawURI string) (model.Node, error) {
	u, err := url.Parse(rawURI)
	if err != nil {
		return model.Node{}, fmt.Errorf("некорректный HTTP URI: %w", err)
	}
	defPort := uint16(8080)
	isTLS := strings.EqualFold(u.Scheme, "https")
	if isTLS {
		defPort = 443
	}
	host, port, err := splitHostPort(u.Host, defPort)
	if err != nil {
		return model.Node{}, err
	}
	pass, _ := u.User.Password()
	node := model.Node{
		Name:     decodeFragment(u.EscapedFragment()),
		Protocol: model.ProtoHTTP,
		Server:   host,
		Port:     port,
		RawURI:   rawURI,
		Username: u.User.Username(),
		Password: pass,
	}
	if isTLS {
		node.TLS = model.TLSConfig{
			Enabled:    true,
			ServerName: host,
		}
	}
	return node, nil
}
