package logger

import (
	"fmt"
	"os"
	"sync"
)

const Version = "0.1.1"

const Banner = `
  ____            _ __     ___
 |  _ \ ___  _ __| |\ \   / (_) _____      __
 | |_) / _ \| '__| __\ \ / /| |/ _ \ \ /\ / /
 |  __/ (_) | |  | |_ \ V / | |  __/\ V  V /
 |_|   \___/|_|   \__| \_/  |_|\___| \_/\_/
                                  v0.1.1 by Anyrta
  <([::])> Multi-threaded TCP/UDP scanner & banner grabber.
`

var (
	mu    sync.Mutex
	isTTY = detectTTY()
)

func detectTTY() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func clearLine() {
	if isTTY {
		fmt.Print("\r\033[K")
	}
}

func PrintBanner(silent bool) {
	if silent {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	if isTTY {
		fmt.Println(Banner)
	} else {
		fmt.Printf("PortView v%s\n\n", Version)
	}
}

func Info(msg string, silent bool) {
	if silent {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	clearLine()
	fmt.Printf("[INF] %s\n", msg)
}

func Verbose(msg string, enabled, silent bool) {
	if !enabled || silent {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	clearLine()
	fmt.Printf("[DBG] %s\n", msg)
}

func OpenPort(target string, port int, proto, service, banner string, silent bool) {
	mu.Lock()
	defer mu.Unlock()
	clearLine()
	if silent {
		fmt.Printf("%s:%d\n", target, port)
		return
	}
	svc := ""
	if service != "" {
		svc = fmt.Sprintf(" (%s)", service)
	}
	line := fmt.Sprintf("%d/%s%s -> %s", port, proto, svc, target)
	if banner != "" {
		line += " | " + banner
	}
	fmt.Printf("[OPEN] %s\n", line)
}

func Warn(msg string, silent bool) {
	if silent {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	clearLine()
	fmt.Fprintf(os.Stderr, "[WRN] %s\n", msg)
}

func Error(msg string) {
	mu.Lock()
	defer mu.Unlock()
	clearLine()
	fmt.Fprintf(os.Stderr, "[ERR] %s\n", msg)
}

func Progress(scanned, total, openCount int, elapsedSec float64, silent bool) {
	if silent || !isTTY || total == 0 {
		return
	}
	pct := float64(scanned) / float64(total) * 100.0
	mu.Lock()
	defer mu.Unlock()
	fmt.Printf("\r\033[K[INF] %d/%d (%.1f%%) | open: %d | %.1fs", scanned, total, pct, openCount, elapsedSec)
}
