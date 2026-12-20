package app

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"myvpn/internal/configgen"
	"myvpn/internal/engine"
	"myvpn/internal/model"
	"myvpn/internal/parser"
)

// SelectNode выбирает профиль/ноду в хранилище и бесшовно переключает активный туннель:
// - внутри текущего профиля — мгновенно через Clash API со сбросом старых сокетов;
// - при смене подписки на лету — автоматически перезагружает ядро с узлами нового профиля (как в Hiddify).
func (c *Controller) SelectNode(ctx context.Context, profileID, nodeTag string) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	prevProfileID, prevTag := c.store.Selection()
	if profileID == "" {
		profileID = prevProfileID
	}
	if nodeTag == "" {
		nodeTag = prevTag
	}
	if profileID == prevProfileID && nodeTag == prevTag {
		return nil
	}
	if err := c.store.SetSelection(profileID, nodeTag); err != nil {
		return err
	}
	c.mu.Lock()
	connected := c.state == model.StateConnected && !c.shuttingDown
	c.resetExitIPLocked()
	c.mu.Unlock()
	if !connected {
		return nil
	}
	if profileID != "" && prevProfileID != "" && profileID != prevProfileID {
		err := c.connectLocked(ctx)
		if err != nil && c.isConnected() {
			_ = c.store.SetSelection(prevProfileID, prevTag)
		}
		return err
	}
	if err := c.clash().SelectNode(ctx, configgen.TagProxySelect, nodeTag); err != nil {
		_ = c.store.SetSelection(prevProfileID, prevTag)
		return err
	}
	_ = c.clash().CloseAllConnections(ctx)
	return nil
}

// AutoRefreshStaleProfiles в фоне обновляет устаревшие URL-подписки (>6ч или с заглушкой App not supported).
func (c *Controller) AutoRefreshStaleProfiles() {
	settings := c.store.GetSettings()
	if settings.DryRunMode {
		return
	}
	profiles, _, _ := c.store.GetProfiles()
	for _, p := range profiles {
		if p.URL == "" {
			continue
		}
		intervalHours := p.UpdateInterval
		if intervalHours <= 0 || intervalHours > 12 {
			intervalHours = 6
		}
		isStub, _ := parser.IsPlaceholderNodes(p.Nodes)
		if !isStub && time.Since(p.UpdatedAt) < time.Duration(intervalHours)*time.Hour {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		updated, err := c.RefreshProfile(ctx, p.ID)
		cancel()
		if err == nil && updated != nil {
			c.localRunner.AppendLog("info", "client", fmt.Sprintf("Фоновое обновление подписки «%s»: %d узлов", updated.Name, len(updated.Nodes)))
		}
	}
}

// PingNodes проверяет задержку всех (или одной) нод профиля через Clash API (если подключено) или TCP-пинг.
func (c *Controller) PingNodes(ctx context.Context, profileID string, onlyTag string) (*model.Profile, error) {
	profiles, activeID, _ := c.store.GetProfiles()
	targetID := profileID
	if targetID == "" {
		targetID = activeID
	}
	var target *model.Profile
	for i := range profiles {
		if profiles[i].ID == targetID {
			cp := profiles[i]
			target = &cp
			break
		}
	}
	if target == nil {
		return nil, fmt.Errorf("профиль не найден")
	}

	c.mu.Lock()
	connected := c.state == model.StateConnected && target.ID == activeID
	c.mu.Unlock()

	settings := c.store.GetSettings()
	clash := c.clash()
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	var resMu sync.Mutex

	for i := range target.Nodes {
		if onlyTag != "" && target.Nodes[i].Tag != onlyTag {
			continue
		}
		nodeTag := target.Nodes[i].Tag
		nodeHost := target.Nodes[i].Server
		nodePort := target.Nodes[i].Port
		wg.Add(1)
		go func(idx int, tag, host string, port uint16) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			var ms int
			if connected {
				d, err := clash.TestDelay(ctx, tag, settings.LatencyTestURL, 5000)
				if err != nil {
					ms = -1
				} else {
					ms = d
				}
			} else {
				ms = engine.TCPPing(ctx, host, port, 4*time.Second)
			}
			now := time.Now()
			resMu.Lock()
			target.Nodes[idx].LastPingMs = ms
			target.Nodes[idx].TestedAt = now
			resMu.Unlock()
		}(i, nodeTag, nodeHost, nodePort)
	}
	wg.Wait()

	_ = c.store.UpsertProfile(*target, false)
	return target, nil
}

// ImportProfile создаёт профиль из URL подписки или вставленного набора прокси-ссылок.
func (c *Controller) ImportProfile(ctx context.Context, name, subURL, rawText string, modeOpt ...model.SubClientMode) (*model.Profile, error) {
	clientMode := model.SubClientAuto
	if len(modeOpt) > 0 && modeOpt[0] != "" {
		clientMode = modeOpt[0]
	}
	cleanURL, hintedMode := parser.NormalizeSubscriptionURL(subURL)
	if clientMode == model.SubClientAuto && hintedMode != "" {
		// Оставляем режим Auto, но NormalizeSubscriptionURL уже передаст подсказку; сохраняем чистый https:// URL
		_ = hintedMode
	}

	p := model.Profile{
		ID:         randomHex(6),
		Name:       strings.TrimSpace(name),
		URL:        cleanURL,
		ClientMode: clientMode,
		UpdatedAt:  time.Now(),
	}
	if p.URL != "" {
		settings := c.store.GetSettings()
		res, err := parser.FetchSubscriptionWithOptions(ctx, subURL, parser.FetchOptions{
			ClientMode: clientMode,
			HWID:       settings.DeviceHWID,
		})
		if err != nil {
			return nil, err
		}
		if p.Name == "" {
			p.Name = res.Title
		}
		p.UpdateInterval = res.UpdateInterval
		p.SubInfo = res.SubInfo
		p.RawContent = res.RawBody
		p.Nodes = res.Nodes
		p.ResolvedClient = res.ResolvedClient
	} else {
		nodes, err := parser.ParseContent(rawText)
		if err != nil {
			return nil, err
		}
		p.RawContent = rawText
		p.Nodes = nodes
	}
	if p.Name == "" {
		p.Name = fmt.Sprintf("Профиль (%d нод)", len(p.Nodes))
	}
	if err := c.store.UpsertProfile(p, true); err != nil {
		return nil, err
	}
	return &p, nil
}

// RefreshProfile обновляет удалённую подписку по сохранённому URL (с возможностью смены режима эмуляции клиента).
func (c *Controller) RefreshProfile(ctx context.Context, id string, modeOpt ...model.SubClientMode) (*model.Profile, error) {
	profiles, _, _ := c.store.GetProfiles()
	settings := c.store.GetSettings()
	for _, p := range profiles {
		if p.ID == id {
			if p.URL == "" {
				return nil, fmt.Errorf("локальный профиль не имеет URL подписки")
			}
			if len(modeOpt) > 0 && modeOpt[0] != "" {
				p.ClientMode = modeOpt[0]
			}
			if p.ClientMode == "" {
				p.ClientMode = model.SubClientAuto
			}
			cleanURL, _ := parser.NormalizeSubscriptionURL(p.URL)
			p.URL = cleanURL

			res, err := parser.FetchSubscriptionWithOptions(ctx, p.URL, parser.FetchOptions{
				ClientMode: p.ClientMode,
				HWID:       settings.DeviceHWID,
			})
			if err != nil {
				return nil, err
			}
			if res.Title != "" && (p.Name == "" || strings.HasPrefix(p.Name, "Профиль (")) {
				p.Name = res.Title
			}
			p.Nodes = res.Nodes
			p.SubInfo = res.SubInfo
			p.RawContent = res.RawBody
			p.ResolvedClient = res.ResolvedClient
			p.UpdatedAt = time.Now()
			if err := c.store.UpsertProfile(p, false); err != nil {
				return nil, err
			}
			return &p, nil
		}
	}
	return nil, fmt.Errorf("профиль не найден")
}
