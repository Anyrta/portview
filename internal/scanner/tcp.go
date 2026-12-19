package scanner

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"html"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	reHTTPStatus = regexp.MustCompile(`(?i)^HTTP/\d\.\d\s+(\d{3})`)
	reHTTPServer = regexp.MustCompile(`(?im)^Server:\s*([^\r\n]+)`)
	reHTMLTitle  = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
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

	if port == 443 || port == 8443 {
		tlsConn := tls.Client(conn, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         target,
		})
		_ = tlsConn.SetDeadline(time.Now().Add(timeout))
		if err := tlsConn.Handshake(); err != nil {
			return ""
		}
		defer func() { _ = tlsConn.Close() }()
		return grabHTTPBanner(tlsConn, target)
	}

	if port == 80 || port == 8080 || port == 8000 {
		return grabHTTPBanner(conn, target)
	}

	_, _ = conn.Write([]byte("\r\n"))
	line, _ := bufio.NewReader(conn).ReadString('\n')
	return trimBanner(line)
}

func grabHTTPBanner(conn net.Conn, target string) string {
	_, _ = fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: PortView/1.0\r\nConnection: close\r\n\r\n", target)

	// Batasi pembacaan ke 8 KB pertama agar tetap ringan dan cepat
	data, _ := io.ReadAll(io.LimitReader(conn, 8192))
	if len(data) == 0 {
		return ""
	}

	raw := string(data)
	if parsed := parseHTTPBanner(raw); parsed != "" {
		return trimBanner(parsed)
	}

	// Fallback ke baris pertama jika respons bukan HTTP standar
	firstLine, _, _ := strings.Cut(raw, "\n")
	return trimBanner(firstLine)
}

func parseHTTPBanner(raw string) string {
	var parts []string

	if m := reHTTPStatus.FindStringSubmatch(raw); len(m) > 1 {
		parts = append(parts, m[1])
	}

	if m := reHTTPServer.FindStringSubmatch(raw); len(m) > 1 {
		server := strings.TrimSpace(m[1])
		if server != "" {
			parts = append(parts, fmt.Sprintf("Server: %s", server))
		}
	}

	if m := reHTMLTitle.FindStringSubmatch(raw); len(m) > 1 {
		title := html.UnescapeString(strings.TrimSpace(m[1]))
		title = strings.Join(strings.Fields(title), " ")
		if len(title) > 50 {
			title = title[:47] + "..."
		}
		if title != "" {
			parts = append(parts, fmt.Sprintf("Title: %q", title))
		}
	}

	return strings.Join(parts, " | ")
}

func trimBanner(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 120 {
		return s[:120]
	}
	return s
}
