package engine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"time"

	"myvpn/internal/model"
)

// ClashClient взаимодействует с локальным Clash API внутри запущенного sing-box.exe.
type ClashClient struct {
	baseURL    string
	secret     string
	httpClient *http.Client
}

func NewClashClient(port uint16, secret string) *ClashClient {
	return &ClashClient{
		baseURL: fmt.Sprintf("http://127.0.0.1:%d", port),
		secret:  secret,
		httpClient: &http.Client{
			Timeout: 8 * time.Second,
		},
	}
}

func (c *ClashClient) doReq(ctx context.Context, method, path string, body io.Reader, client *http.Client) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, err
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if client == nil {
		client = c.httpClient
	}
	return client.Do(req)
}

// SelectNode переключает активную ноду внутри selector ("proxy-select") на лету без рестарта ядра.
func (c *ClashClient) SelectNode(ctx context.Context, selectorTag, targetTag string) error {
	payload, _ := json.Marshal(map[string]string{"name": targetTag})
	resp, err := c.doReq(ctx, http.MethodPut, "/proxies/"+url.PathEscape(selectorTag), bytes.NewReader(payload), nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("Clash API вернул %d: %s", resp.StatusCode, string(b))
	}
	return nil
}

// GetNowNode возвращает имя фактически активной ноды внутри selector.
func (c *ClashClient) GetNowNode(ctx context.Context, groupTag string) (string, error) {
	resp, err := c.doReq(ctx, http.MethodGet, "/proxies/"+url.PathEscape(groupTag), nil, nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var data struct {
		Now string `json:"now"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return "", err
	}
	return data.Now, nil
}

// ErrDelayFailed distinguishes a failed outbound HTTPS check from a broken
// control channel, bad API credentials or a missing node.
var ErrDelayFailed = errors.New("проверка задержки через сервер не удалась")

// TestDelay проверяет реальную задержку (URL-test) конкретной ноды через ядро sing-box.
func (c *ClashClient) TestDelay(ctx context.Context, nodeTag, testURL string, timeoutMs int) (int, error) {
	if testURL == "" {
		testURL = "https://cp.cloudflare.com/generate_204"
	}
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	q := url.Values{}
	q.Set("url", testURL)
	q.Set("timeout", fmt.Sprintf("%d", timeoutMs))
	path := fmt.Sprintf("/proxies/%s/delay?%s", url.PathEscape(nodeTag), q.Encode())

	resp, err := c.doReq(ctx, http.MethodGet, path, nil, nil)
	if err != nil {
		return -1, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusGatewayTimeout || resp.StatusCode == http.StatusServiceUnavailable {
		return -1, ErrDelayFailed
	}
	if resp.StatusCode >= 300 {
		return -1, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var res struct {
		Delay int `json:"delay"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return -1, err
	}
	if res.Delay <= 0 {
		return -1, errors.New("некорректный ответ API проверки задержки")
	}
	return res.Delay, nil
}

type clashConnectionsSnapshot struct {
	DownloadTotal int64 `json:"downloadTotal"`
	UploadTotal   int64 `json:"uploadTotal"`
	Connections   []struct {
		ID       string   `json:"id"`
		Upload   int64    `json:"upload"`
		Download int64    `json:"download"`
		Start    string   `json:"start"`
		Chains   []string `json:"chains"`
		Rule     string   `json:"rule"`
		Payload  string   `json:"rulePayload"`
		Metadata struct {
			Network         string `json:"network"`
			Type            string `json:"type"`
			Host            string `json:"host"`
			DestinationIP   string `json:"destinationIP"`
			DestinationPort string `json:"destinationPort"`
			Process         string `json:"process"`
			ProcessPath     string `json:"processPath"`
		} `json:"metadata"`
	} `json:"connections"`
}

// GetConnections получает снимок активных соединений и суммарного трафика.
func (c *ClashClient) GetConnections(ctx context.Context) ([]model.LiveConnection, int64, int64, error) {
	resp, err := c.doReq(ctx, http.MethodGet, "/connections", nil, nil)
	if err != nil {
		return nil, 0, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, 0, 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	var snap clashConnectionsSnapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		return nil, 0, 0, err
	}

	out := make([]model.LiveConnection, 0, len(snap.Connections))
	for _, item := range snap.Connections {
		proc := item.Metadata.Process
		if proc == "" && item.Metadata.ProcessPath != "" {
			proc = filepath.Base(item.Metadata.ProcessPath)
		}
		out = append(out, model.LiveConnection{
			ID:          item.ID,
			Network:     item.Metadata.Network,
			Type:        item.Metadata.Type,
			Host:        item.Metadata.Host,
			DestIP:      item.Metadata.DestinationIP,
			DestPort:    item.Metadata.DestinationPort,
			Process:     proc,
			ProcessPath: item.Metadata.ProcessPath,
			Rule:        item.Rule,
			RulePayload: item.Payload,
			Chains:      item.Chains,
			Upload:      item.Upload,
			Download:    item.Download,
			Start:       item.Start,
		})
	}
	return out, snap.UploadTotal, snap.DownloadTotal, nil
}

// CloseAllConnections сбрасывает все текущие соединения в ядре.
func (c *ClashClient) CloseAllConnections(ctx context.Context) error {
	resp, err := c.doReq(ctx, http.MethodDelete, "/connections", nil, nil)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// StreamTraffic читает живой поток скорости (байт/сек) из /traffic.
func (c *ClashClient) StreamTraffic(ctx context.Context, onTick func(upBps, downBps int64)) error {
	streamClient := &http.Client{Timeout: 0}
	resp, err := c.doReq(ctx, http.MethodGet, "/traffic", nil, streamClient)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		var sample struct {
			Up   int64 `json:"up"`
			Down int64 `json:"down"`
		}
		if json.Unmarshal(scanner.Bytes(), &sample) == nil {
			onTick(sample.Up, sample.Down)
		}
	}
	return scanner.Err()
}

// StreamLogs читает живой поток логов из /logs.
func (c *ClashClient) StreamLogs(ctx context.Context, level string, onLog func(lvl, msg string)) error {
	if level == "" {
		level = "info"
	}
	streamClient := &http.Client{Timeout: 0}
	resp, err := c.doReq(ctx, http.MethodGet, "/logs?level="+url.QueryEscape(level), nil, streamClient)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		var item struct {
			Type    string `json:"type"`
			Payload string `json:"payload"`
		}
		if json.Unmarshal(scanner.Bytes(), &item) == nil && item.Payload != "" {
			onLog(item.Type, item.Payload)
		}
	}
	return scanner.Err()
}
