package engine

import (
	"context"
	"fmt"
	"net"
	"time"
)

// TCPPing измеряет время TCP-рукопожатия до сервера ноды (используется, когда ядро VPN выключено).
func TCPPing(ctx context.Context, host string, port uint16, timeout time.Duration) int {
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	dialer := net.Dialer{Timeout: timeout}

	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return -1
	}
	_ = conn.Close()
	ms := int(time.Since(start).Milliseconds())
	if ms == 0 {
		ms = 1
	}
	return ms
}
