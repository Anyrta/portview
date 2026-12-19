package scanner

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

func probeTCP(ip, targetLabel string, port int, cfg Config) probeOutcome {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	for attempt := 0; attempt <= cfg.Retries; attempt++ {
		if cfg.Delay > 0 {
			time.Sleep(cfg.Delay)
		}
		conn, err := net.DialTimeout("tcp", addr, cfg.Timeout)
		if err == nil {
			banner := ""
			if cfg.GrabBanner {
				banner = grabBanner(conn, targetLabel, port, cfg.BannerTimeout)
			}
			_ = conn.Close()
			return probeOutcome{Port: port, Proto: "tcp", IsOpen: true, Banner: banner}
		}
	}
	return probeOutcome{Port: port, Proto: "tcp", IsOpen: false}
}

func grabBanner(conn net.Conn, target string, port int, timeout time.Duration) string {
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if port == 443 {
		tlsConn := tls.Client(conn, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         target,
		})
		_ = tlsConn.SetDeadline(time.Now().Add(timeout))
		if err := tlsConn.Handshake(); err != nil {
			return ""
		}
		_, _ = fmt.Fprintf(tlsConn, "HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target)
		line, _ := bufio.NewReader(tlsConn).ReadString('\n')
		return trimBanner(line)
	}

	if port == 80 || port == 8080 || port == 8000 || port == 8443 {
		_, _ = fmt.Fprintf(conn, "HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target)
	} else {
		_, _ = conn.Write([]byte("\r\n"))
	}

	line, _ := bufio.NewReader(conn).ReadString('\n')
	return trimBanner(line)
}

func trimBanner(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 120 {
		return s[:120]
	}
	return s
}
