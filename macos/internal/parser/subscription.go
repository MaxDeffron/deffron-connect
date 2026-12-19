package parser

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"myvpn/internal/model"
)

// FetchOptions задаёт режим эмуляции клиента и HWID при запросе подписки.
type FetchOptions struct {
	ClientMode model.SubClientMode
	HWID       string
}

// FetchResult содержит результат загрузки удалённой подписки.
type FetchResult struct {
	Title          string
	UpdateInterval int
	SubInfo        model.SubscriptionInfo
	RawBody        string
	Nodes          []model.Node
	ResolvedClient string
}

// NormalizeSubscriptionURL разворачивает диплинки happ://add/https://..., v2raytun://import/https://..., hiddify://import/https://...
func NormalizeSubscriptionURL(rawURL string) (cleanURL string, hintedMode model.SubClientMode) {
	s := strings.TrimSpace(rawURL)
	lower := strings.ToLower(s)

	prefixes := []struct {
		prefix string
		mode   model.SubClientMode
	}{
		{"happ://add/", model.SubClientHapp},
		{"v2raytun://import/", model.SubClientV2RayTun},
		{"hiddify://import/", model.SubClientHiddify},
	}
	for _, item := range prefixes {
		if strings.HasPrefix(lower, item.prefix) {
			rest := strings.TrimSpace(s[len(item.prefix):])
			restLower := strings.ToLower(rest)
			// Декодируем percent-encoding только если сам URL внутри диплинка был экранирован (http%3A%2F%2F...),
			// используя PathUnescape, чтобы НЕ портить символ '+' в query-параметрах ссылки!
			if strings.HasPrefix(restLower, "http%3a") || strings.HasPrefix(restLower, "https%3a") {
				if unescaped, err := url.PathUnescape(rest); err == nil && strings.HasPrefix(strings.ToLower(unescaped), "http") {
					return unescaped, item.mode
				}
			}
			return rest, item.mode
		}
	}
	return s, ""
}

// FetchSubscription скачивает подписку с авто-подбором профиля клиента и HWID.
func FetchSubscription(ctx context.Context, subURL string) (*FetchResult, error) {
	return FetchSubscriptionWithOptions(ctx, subURL, FetchOptions{ClientMode: model.SubClientAuto})
}

// FetchSubscriptionWithOptions скачивает подписку по URL с поддержкой HWID и авто-обходом заглушек Happ/Remnawave.
func FetchSubscriptionWithOptions(ctx context.Context, subURL string, opts FetchOptions) (*FetchResult, error) {
	cleanURL, hintedMode := NormalizeSubscriptionURL(subURL)
	if isHappEncryptedPayload(cleanURL) {
		return nil, fmt.Errorf("ссылка формата happ://crypt зашифрована закрытым RSA-ключом Happ — вставьте обычную https:// ссылку подписки из бота/панели")
	}

	mode := opts.ClientMode
	if mode == "" {
		mode = model.SubClientAuto
	}

	var candidates []model.SubClientMode
	if mode == model.SubClientAuto {
		if hintedMode == model.SubClientHapp {
			candidates = []model.SubClientMode{model.SubClientHapp, model.SubClientV2RayTun, model.SubClientHiddify, model.SubClientMihomo}
		} else if hintedMode == model.SubClientV2RayTun {
			candidates = []model.SubClientMode{model.SubClientV2RayTun, model.SubClientHapp, model.SubClientHiddify}
		} else {
			candidates = []model.SubClientMode{model.SubClientHiddify, model.SubClientHapp, model.SubClientV2RayTun, model.SubClientMihomo}
		}
	} else {
		candidates = []model.SubClientMode{mode}
	}

	var fallbackStubRes *FetchResult
	var lastErr error
	sawHappCrypt := false

	for _, candidate := range candidates {
		res, isStub, stubReason, err := fetchOnceWithProfile(ctx, cleanURL, candidate, opts.HWID)
		if err != nil {
			if errors.Is(err, ErrHappEncrypted) {
				sawHappCrypt = true
			}
			lastErr = err
			// Если превышен жёсткий лимит устройств по HWID — повторять под другими клиентами бессмысленно
			if strings.Contains(err.Error(), "лимит устройств (HWID)") {
				return nil, err
			}
			continue
		}
		if !isStub {
			return res, nil
		}
		// Сохраняем ответ-заглушку на случай, если ни один профиль не пробьёт фильтр панели
		if fallbackStubRes == nil {
			fallbackStubRes = res
		}
		lastErr = fmt.Errorf("панель вернула заглушку «%s»", stubReason)
	}

	if sawHappCrypt {
		return nil, fmt.Errorf("сервер отдал закрытый RSA-контейнер happ://crypt (расшифровывается только внутри закрытого клиента Happ). Попробуйте режим v2RayTun или обычную https:// ссылку без crypt")
	}
	if fallbackStubRes != nil {
		return fallbackStubRes, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("не удалось загрузить подписку")
}

func fetchOnceWithProfile(ctx context.Context, cleanURL string, clientProfile model.SubClientMode, hwid string) (*FetchResult, bool, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cleanURL, nil)
	if err != nil {
		return nil, false, "", fmt.Errorf("некорректный URL подписки: %w", err)
	}
	ApplyClientHeaders(req, clientProfile, hwid)

	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, "", fmt.Errorf("ошибка загрузки подписки: %w", err)
	}
	defer resp.Body.Close()

	if strings.EqualFold(strings.TrimSpace(resp.Header.Get("x-hwid-max-devices-reached")), "true") {
		return nil, false, "", fmt.Errorf("превышен лимит устройств (HWID) у провайдера — удалите старое устройство в боте или личном кабинете")
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, false, "", fmt.Errorf("сервер подписки вернул HTTP %d (профиль %s)", resp.StatusCode, clientProfile)
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
	if err != nil {
		return nil, false, "", fmt.Errorf("ошибка чтения ответа подписки: %w", err)
	}

	rawBody := string(bodyBytes)
	nodes, err := ParseContent(rawBody)
	if err != nil {
		return nil, false, "", err
	}

	res := &FetchResult{
		Title:          firstNonEmpty(parseProfileTitle(resp.Header.Get("Profile-Title")), parseProfileTitle(resp.Header.Get("profile-title"))),
		UpdateInterval: parseUpdateInterval(resp.Header.Get("Profile-Update-Interval")),
		SubInfo:        parseSubUserInfo(resp.Header.Get("Subscription-Userinfo")),
		RawBody:        rawBody,
		Nodes:          nodes,
		ResolvedClient: string(clientProfile),
	}
	isStub, reason := IsPlaceholderNodes(nodes)
	return res, isStub, reason, nil
}

// ParseContent разбирает текст подписки (Base64, список URI, XRAY_JSON, SINGBOX JSON или WireGuard .conf).
func ParseContent(raw string) ([]model.Node, error) {
	cleaned := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if cleaned == "" {
		return nil, fmt.Errorf("пустое содержимое подписки")
	}
	if isHappEncryptedPayload(cleaned) {
		return nil, ErrHappEncrypted
	}

	// 1. Проверяем структурированный JSON (XRAY_JSON / SINGBOX) в открытом виде
	if jsonNodes, matchedJSON, jsonErr := tryParseStructuredJSON(cleaned); matchedJSON {
		return jsonNodes, jsonErr
	}

	// 2. Если это не явный набор ссылок или конфиг, пробуем декодировать из Base64
	if !looksLikePlainContent(cleaned) {
		if decoded, ok := tryDecodeBase64(cleaned); ok {
			cleaned = strings.TrimSpace(decoded)
			if isHappEncryptedPayload(cleaned) {
				return nil, ErrHappEncrypted
			}
			if jsonNodes, matchedJSON, jsonErr := tryParseStructuredJSON(cleaned); matchedJSON {
				return jsonNodes, jsonErr
			}
		}
	}

	// 3. Проверка на текстовый конфиг WireGuard [Interface] / [Peer]
	if strings.Contains(cleaned, "[Interface]") && strings.Contains(cleaned, "[Peer]") {
		node, err := parseWireGuardConf(cleaned)
		if err != nil {
			return nil, err
		}
		return finalizeNodes([]model.Node{node}), nil
	}

	lines := strings.Split(strings.ReplaceAll(cleaned, "\r\n", "\n"), "\n")
	var nodes []model.Node
	var lastErr error

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if isHappEncryptedPayload(line) {
			return nil, ErrHappEncrypted
		}
		lowerLine := strings.ToLower(line)
		if strings.HasPrefix(lowerLine, "vpn://") || strings.HasPrefix(lowerLine, "awg://") {
			amzNodes, amzErr := parseAmneziaVPNURI(line)
			if amzErr != nil {
				lastErr = amzErr
				continue
			}
			nodes = append(nodes, amzNodes...)
			continue
		}
		// Поддержка гибридных подписок, где после строк vless:// идут однострочные Xray JSON-узлы
		if strings.HasPrefix(line, "{") || strings.HasPrefix(line, "[") {
			if jNodes, matched, jErr := tryParseStructuredJSON(line); matched {
				if jErr == nil {
					nodes = append(nodes, jNodes...)
				} else {
					lastErr = jErr
				}
				continue
			}
		}
		node, err := ParseSingleURI(line)
		if err != nil {
			lastErr = err
			continue
		}
		nodes = append(nodes, node)
	}

	if len(nodes) == 0 {
		if lastErr != nil {
			return nil, fmt.Errorf("не удалось распознать ни одного сервера (последняя ошибка: %w)", lastErr)
		}
		return nil, fmt.Errorf("не найдено поддерживаемых ссылок прокси")
	}

	return finalizeNodes(nodes), nil
}

// ParseSingleURI разбирает одну прокси-ссылку в структуру model.Node.
func ParseSingleURI(uri string) (model.Node, error) {
	lower := strings.ToLower(uri)
	switch {
	case strings.HasPrefix(lower, "vless://"):
		return parseVLESS(uri)
	case strings.HasPrefix(lower, "trojan://"):
		return parseTrojan(uri)
	case strings.HasPrefix(lower, "vmess://"):
		return parseVMess(uri)
	case strings.HasPrefix(lower, "ss://"):
		return parseShadowsocks(uri)
	case strings.HasPrefix(lower, "hysteria2://"), strings.HasPrefix(lower, "hy2://"):
		return parseHysteria2(uri)
	case strings.HasPrefix(lower, "tuic://"):
		return parseTUIC(uri)
	case strings.HasPrefix(lower, "wireguard://"), strings.HasPrefix(lower, "wg://"):
		return parseWireGuardURI(uri)
	case strings.HasPrefix(lower, "socks5://"), strings.HasPrefix(lower, "socks://"):
		return parseSOCKS(uri)
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"):
		return parseHTTPProxy(uri)
	case strings.HasPrefix(lower, "vpn://"), strings.HasPrefix(lower, "awg://"):
		amzNodes, err := parseAmneziaVPNURI(uri)
		if err != nil {
			return model.Node{}, err
		}
		return amzNodes[0], nil
	default:
		return model.Node{}, fmt.Errorf("неподдерживаемая схема ссылки")
	}
}

func looksLikePlainContent(s string) bool {
	trimmed := strings.TrimSpace(s)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return true
	}
	prefixes := []string{"vless://", "vmess://", "trojan://", "ss://", "hy2://", "hysteria2://", "tuic://", "wg://", "wireguard://", "vpn://", "awg://", "socks", "[Interface]", "happ://"}
	lower := strings.ToLower(trimmed)
	for _, p := range prefixes {
		if strings.Contains(lower, strings.ToLower(p)) {
			return true
		}
	}
	return false
}

func tryDecodeBase64(s string) (string, bool) {
	compact := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)

	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(compact); err == nil && len(b) > 0 {
			str := string(b)
			if looksLikePlainContent(str) {
				return str, true
			}
		}
	}
	return "", false
}

func finalizeNodes(nodes []model.Node) []model.Node {
	usedTags := make(map[string]int)
	for i := range nodes {
		name := strings.TrimSpace(nodes[i].Name)
		if name == "" {
			name = fmt.Sprintf("%s-%s:%d", strings.ToUpper(string(nodes[i].Protocol)), nodes[i].Server, nodes[i].Port)
		}
		if name == "auto" || name == "proxy-select" || name == "direct" {
			name = name + "-node"
		}
		nodes[i].Name = name
		tag := name
		if count, exists := usedTags[tag]; exists {
			usedTags[tag] = count + 1
			tag = fmt.Sprintf("%s #%d", name, count+1)
		} else {
			usedTags[tag] = 1
		}
		nodes[i].Tag = tag

		h := sha1.Sum([]byte(fmt.Sprintf("%s|%s|%d|%s", nodes[i].Protocol, nodes[i].Server, nodes[i].Port, tag)))
		nodes[i].ID = hex.EncodeToString(h[:8])
	}
	return nodes
}

func parseProfileTitle(hdr string) string {
	hdr = strings.TrimSpace(hdr)
	if strings.HasPrefix(strings.ToLower(hdr), "base64:") {
		if b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(hdr[7:])); err == nil {
			return strings.TrimSpace(string(b))
		}
		if b, err := base64.RawStdEncoding.DecodeString(strings.TrimSpace(hdr[7:])); err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	if decoded, err := url.QueryUnescape(hdr); err == nil && decoded != "" {
		return decoded
	}
	return hdr
}

func parseUpdateInterval(hdr string) int {
	v, _ := strconv.Atoi(strings.TrimSpace(hdr))
	return v
}

func parseSubUserInfo(hdr string) model.SubscriptionInfo {
	var info model.SubscriptionInfo
	if hdr == "" {
		return info
	}
	parts := strings.Split(hdr, ";")
	for _, part := range parts {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		val, err := strconv.ParseInt(strings.TrimSpace(kv[1]), 10, 64)
		if err != nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(kv[0])) {
		case "upload":
			info.UploadBytes = val
		case "download":
			info.DownloadBytes = val
		case "total":
			info.TotalBytes = val
		case "expire":
			info.ExpireUnix = val
		}
	}
	return info
}
