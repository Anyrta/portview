package scanner

import (
	"net"
	"strconv"
	"strings"
	"time"
)

func probeUDP(ip string, port int, cfg Config) probeOutcome {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	buf := make([]byte, 1024)
	for attempt := 0; attempt <= cfg.Retries; attempt++ {
		if cfg.Delay > 0 {
			time.Sleep(cfg.Delay)
		}
		conn, err := net.DialTimeout("udp", addr, cfg.Timeout)
		if err != nil {
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(cfg.Timeout))
		if _, err := conn.Write([]byte{0x00}); err == nil {
			if n, err := conn.Read(buf); err == nil && n > 0 {
				_ = conn.Close()
				line := strings.SplitN(strings.TrimSpace(string(buf[:n])), "", 2)[0]
				return probeOutcome{Port: port, Proto: "udp", IsOpen: true, Banner: trimBanner(line)}
			}
		}
		_ = conn.Close()
	}
	return probeOutcome{Port: port, Proto: "udp", IsOpen: false}
}
