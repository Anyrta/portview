package scanner

import (
	"bufio"
	"crypto/tls"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Anyrta7/portview/internal/logger"
)

var TopPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 111, 123, 135, 139, 143, 161, 389, 443, 445,
	465, 587, 636, 993, 995, 1433, 1521, 1723, 2049, 2375, 2376, 3000, 3306,
	3389, 5000, 5432, 5900, 6379, 8000, 8080, 8081, 8443, 8888, 9000, 9090,
	9200, 11211, 27017,
}

var commonServices = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
	110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc", 139: "netbios-ssn",
	143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "smb",
	465: "smtps", 587: "submission", 636: "ldaps", 993: "imaps", 995: "pop3s",
	1433: "mssql", 1521: "oracle", 1723: "pptp", 2049: "nfs", 2375: "docker",
	2376: "docker-tls", 3000: "http-alt", 3306: "mysql", 3389: "rdp",
	5000: "http-alt", 5432: "postgresql", 5900: "vnc", 6379: "redis",
	8000: "http-alt", 8080: "http-proxy", 8081: "http-alt", 8443: "https-alt",
	8888: "http-alt", 9000: "sonarqube", 9090: "prometheus", 9200: "elasticsearch",
	11211: "memcached", 27017: "mongodb",
}

type TargetSpec struct {
	Host  string
	Ports []int
}

type Config struct {
	Protocols     []string
	Threads       int
	Timeout       time.Duration
	BannerTimeout time.Duration
	GrabBanner    bool
	Retries       int
	Delay         time.Duration
	Silent        bool
	Verbose       bool
}

type OpenPortResult struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Service  string `json:"service,omitempty"`
	Banner   string `json:"banner,omitempty"`
}

type TargetResult struct {
	Target  string           `json:"target"`
	IP      string           `json:"ip"`
	Elapsed float64          `json:"elapsed"`
	Open    []OpenPortResult `json:"open"`
}

type probeTask struct {
	Port  int
	Proto string
}

type probeOutcome struct {
	Port   int
	Proto  string
	IsOpen bool
	Banner string
}

func ParsePorts(spec string) ([]int, error) {
	s := strings.ToLower(strings.TrimSpace(spec))
	if s == "all" {
		ports := make([]int, 65535)
		for i := 1; i <= 65535; i++ {
			ports[i-1] = i
		}
		return ports, nil
	}
	if s == "top" {
		out := make([]int, len(TopPorts))
		copy(out, TopPorts)
		return out, nil
	}

	seen := make(map[int]bool)
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			start, err := strconv.Atoi(strings.TrimSpace(bounds[0]))
			if err != nil {
				return nil, fmt.Errorf("invalid port start '%s'", bounds[0])
			}
			end, err := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err != nil {
				return nil, fmt.Errorf("invalid port end '%s'", bounds[1])
			}
			if start > end {
				start, end = end, start
			}
			for p := start; p <= end; p++ {
				if p >= 1 && p <= 65535 {
					seen[p] = true
				}
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil {
				return nil, fmt.Errorf("invalid port '%s'", part)
			}
			if p >= 1 && p <= 65535 {
				seen[p] = true
			}
		}
	}
	if len(seen) == 0 {
		return nil, fmt.Errorf("no valid ports in range 1-65535")
	}

	ports := make([]int, 0, len(seen))
	for p := range seen {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports, nil
}

func ExpandTargets(rawTargets []string, defaultPorts []int) ([]TargetSpec, error) {
	var specs []TargetSpec
	for _, raw := range rawTargets {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}

		hostPart := raw
		targetPorts := append([]int{}, defaultPorts...)

		if strings.Contains(raw, ":") {
			idx := strings.LastIndex(raw, ":")
			hostPart = strings.TrimSpace(raw[:idx])
			portPart := strings.TrimSpace(raw[idx+1:])
			if hostPart == "" {
				return nil, fmt.Errorf("invalid host in target '%s'", raw)
			}
			p, err := ParsePorts(portPart)
			if err != nil {
				return nil, fmt.Errorf("invalid ports for target '%s': %w", hostPart, err)
			}
			targetPorts = p
		}

		if strings.Contains(hostPart, "/") {
			ip, ipNet, err := net.ParseCIDR(hostPart)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR target '%s': %w", hostPart, err)
			}
			for curr := ip.Mask(ipNet.Mask); ipNet.Contains(curr); incIP(curr) {
				specs = append(specs, TargetSpec{Host: curr.String(), Ports: targetPorts})
			}
		} else {
			specs = append(specs, TargetSpec{Host: hostPart, Ports: targetPorts})
		}
	}
	return specs, nil
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

func guessService(port int) string {
	if s, ok := commonServices[port]; ok {
		return s
	}
	return ""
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
				line := strings.SplitN(strings.TrimSpace(string(buf[:n])), "\n", 2)[0]
				return probeOutcome{Port: port, Proto: "udp", IsOpen: true, Banner: trimBanner(line)}
			}
		}
		_ = conn.Close()
	}
	return probeOutcome{Port: port, Proto: "udp", IsOpen: false}
}

func ScanTarget(target string, ports []int, cfg Config) TargetResult {
	ips, err := net.LookupHost(target)
	if err != nil || len(ips) == 0 {
		logger.Error(fmt.Sprintf("Could not resolve target: %s", target))
		return TargetResult{Target: target, Open: []OpenPortResult{}}
	}
	ip := ips[0]

	tasks := make([]probeTask, 0, len(ports)*len(cfg.Protocols))
	for _, proto := range cfg.Protocols {
		for _, p := range ports {
			tasks = append(tasks, probeTask{Port: p, Proto: proto})
		}
	}
	total := len(tasks)

	protoLabel := strings.ToUpper(strings.Join(cfg.Protocols, ","))
	label := target
	if target != ip {
		label = fmt.Sprintf("%s (%s)", target, ip)
	}
	logger.Info(fmt.Sprintf("Target: %s", label), cfg.Silent)
	logger.Info(fmt.Sprintf("Ports: %d task(s) [%s] | Threads: %d | Timeout: %.1fs", total, protoLabel, cfg.Threads, cfg.Timeout.Seconds()), cfg.Silent)

	start := time.Now()
	logger.Progress(0, total, 0, 0.0, cfg.Silent)

	taskCh := make(chan probeTask, cfg.Threads)
	outCh := make(chan probeOutcome, cfg.Threads)

	var wg sync.WaitGroup
	workers := cfg.Threads
	if workers > total {
		workers = total
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range taskCh {
				if t.Proto == "tcp" {
					outCh <- probeTCP(ip, target, t.Port, cfg)
				} else {
					outCh <- probeUDP(ip, t.Port, cfg)
				}
			}
		}()
	}

	go func() {
		for _, t := range tasks {
			taskCh <- t
		}
		close(taskCh)
		wg.Wait()
		close(outCh)
	}()

	var openResults []OpenPortResult
	scanned := 0
	lastProg := time.Time{}

	for res := range outCh {
		scanned++
		now := time.Now()

		if res.IsOpen {
			svc := guessService(res.Port)
			openResults = append(openResults, OpenPortResult{
				Port:     res.Port,
				Protocol: res.Proto,
				Service:  svc,
				Banner:   res.Banner,
			})
			logger.OpenPort(target, res.Port, res.Proto, svc, res.Banner, cfg.Silent)
		} else if cfg.Verbose {
			state := "closed"
			if res.Proto == "udp" {
				state = "closed/filtered"
			}
			logger.Verbose(fmt.Sprintf("%d/%s -> %s (%s)", res.Port, res.Proto, target, state), true, cfg.Silent)
		}

		if res.IsOpen || cfg.Verbose || scanned == total || now.Sub(lastProg) >= 150*time.Millisecond {
			logger.Progress(scanned, total, len(openResults), now.Sub(start).Seconds(), cfg.Silent)
			lastProg = now
		}
	}

	elapsed := time.Since(start).Seconds()
	sort.Slice(openResults, func(i, j int) bool {
		if openResults[i].Protocol != openResults[j].Protocol {
			return openResults[i].Protocol < openResults[j].Protocol
		}
		return openResults[i].Port < openResults[j].Port
	})

	logger.Info(fmt.Sprintf("Done in %.1fs — found %d open port(s) on %s", elapsed, len(openResults), target), cfg.Silent)

	return TargetResult{
		Target:  target,
		IP:      ip,
		Elapsed: elapsed,
		Open:    openResults,
	}
}

func SaveResults(results []TargetResult, outputPath string) error {
	lower := strings.ToLower(outputPath)
	if strings.HasSuffix(lower, ".json") {
		data, err := json.MarshalIndent(results, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(outputPath, data, 0644)
	}
	if strings.HasSuffix(lower, ".csv") {
		f, err := os.Create(outputPath)
		if err != nil {
			return err
		}
		defer f.Close()
		w := csv.NewWriter(f)
		defer w.Flush()
		_ = w.Write([]string{"target", "ip", "port", "protocol", "service", "banner"})
		for _, entry := range results {
			for _, item := range entry.Open {
				_ = w.Write([]string{
					entry.Target,
					entry.IP,
					strconv.Itoa(item.Port),
					item.Protocol,
					item.Service,
					item.Banner,
				})
			}
		}
		return w.Error()
	}

	f, err := os.Create(outputPath)
	if err != nil {
		return err
	}
	defer f.Close()
	for _, entry := range results {
		for _, item := range entry.Open {
			_, _ = fmt.Fprintf(f, "%s:%d\n", entry.Target, item.Port)
		}
	}
	return nil
}
