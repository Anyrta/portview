package scanner

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Anyrta/portview/internal/logger"
)

// ScanTarget resolves the host and scans the given ports concurrently across configured protocols.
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
