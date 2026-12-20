package app

import (
	"context"
	"time"

	"myvpn/internal/model"
)

// startStreamsLocked запускает устойчивый опрос скорости/трафика и чтение логов ядра с авто-повтором.
// Использует снапшоты /connections раз в секунду: это работает стабильно даже если TUN стартовал >1 сек.
func (c *Controller) startStreamsLocked() {
	if c.streamCancel != nil {
		c.streamCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.streamCancel = cancel
	c.startFailoverLocked(ctx)

	go c.pollTrafficLoop(ctx)
	go c.streamLogsLoop(ctx)
}

func (c *Controller) pollTrafficLoop(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	var (
		initialized bool
		prevUp      int64
		prevDown    int64
		prevTime    time.Time
	)

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			conns, upTot, downTot, err := c.clash().GetConnections(ctx)
			if err != nil {
				// A failed traffic sample alone does not prove a core exit.
				// Ask the daemon even if dashboard polling is suspended.
				c.mu.Lock()
				checkCore := c.usingServiceCore && ctx.Err() == nil
				c.mu.Unlock()
				if checkCore {
					c.pollService(ctx, false, c.svcClient.Status)
				}
				continue
			}

			var upBps, downBps int64
			if initialized {
				dt := now.Sub(prevTime).Seconds()
				if dt > 0.2 {
					if upTot >= prevUp {
						upBps = int64(float64(upTot-prevUp) / dt)
					}
					if downTot >= prevDown {
						downBps = int64(float64(downTot-prevDown) / dt)
					}
				}
			}

			prevUp = upTot
			prevDown = downTot
			prevTime = now
			initialized = true

			c.mu.Lock()
			if ctx.Err() != nil {
				c.mu.Unlock()
				return
			}
			c.traffic = model.TrafficSample{
				UpBps:     upBps,
				DownBps:   downBps,
				UpTotal:   upTot,
				DownTotal: downTot,
			}
			c.observeFailoverTrafficLocked(conns)
			c.mu.Unlock()
		}
	}
}

func (c *Controller) streamLogsLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		lvl := c.store.GetSettings().LogLevel
		_ = c.clash().StreamLogs(ctx, lvl, func(level, msg string) {
			c.localRunner.AppendLog(level, "core", msg)
			c.signalFailover(ctx, level, msg)
		})

		select {
		case <-ctx.Done():
			return
		case <-time.After(1500 * time.Millisecond):
		}
	}
}
