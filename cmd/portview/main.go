package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Anyrta7/portview/internal/logger"
	"github.com/Anyrta7/portview/internal/scanner"
)

// reorderArgs moves all flags before positional arguments so that Go's standard
// flag package parses flags regardless of where they appear on the command line.
func reorderArgs(args []string) []string {
	var flags, positional []string
	takesValue := map[string]bool{
		"-l": true, "--list": true,
		"-p": true, "--ports": true,
		"--exclude-ports": true,
		"-t": true, "--threads": true,
		"--timeout": true,
		"--banner-timeout": true,
		"--retries": true,
		"--delay": true,
		"-o": true, "--output": true,
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flags = append(flags, arg)
			if !strings.Contains(arg, "=") && takesValue[arg] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			positional = append(positional, arg)
		}
	}
	return append(flags, positional...)
}

func main() {
	var (
		listFile      = flag.String("l", "", "Read target list from a file (one target per line)")
		portsFlag     = flag.String("p", "1-65535", "Port list or range (e.g. all, top, 22,80,443,8000-8080)")
		topPorts      = flag.Bool("top-ports", false, "Shortcut to scan the most common ports")
		excludePorts  = flag.String("exclude-ports", "", "Comma-separated ports or ranges to skip (e.g. 9100,515)")
		udpOnly       = flag.Bool("u", false, "Scan UDP ports only (default is TCP only)")
		bothProto     = flag.Bool("both", false, "Scan both TCP and UDP ports")
		threads       = flag.Int("t", 150, "Maximum worker goroutines (1-1000)")
		timeoutSec    = flag.Float64("timeout", 0.5, "Connection/read timeout in seconds")
		bannerTimeout = flag.Float64("banner-timeout", 1.5, "Banner read timeout in seconds")
		retries       = flag.Int("retries", 0, "Number of retries per port on timeout/error")
		delaySec      = flag.Float64("delay", 0.0, "Delay in seconds before each probe (rate limiting)")
		noBanner      = flag.Bool("no-banner", false, "Disable banner grabbing for faster scanning")
		outputPath    = flag.String("o", "", "Save results to file (.json, .csv, or .txt)")
		verbose       = flag.Bool("v", false, "Show closed/filtered ports during scanning")
		silent        = flag.Bool("silent", false, "Only print open host:port results (clean for piping)")
	)

	flag.StringVar(listFile, "list", "", "Alias for -l")
	flag.StringVar(portsFlag, "ports", "1-65535", "Alias for -p")
	flag.BoolVar(udpOnly, "udp", false, "Alias for -u")
	flag.IntVar(threads, "threads", 150, "Alias for -t")
	flag.StringVar(outputPath, "output", "", "Alias for -o")
	flag.BoolVar(verbose, "verbose", false, "Alias for -v")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `PortView v0.1 - Multi-threaded TCP/UDP scanner & banner grabber

Usage:
  portview [options] <targets...>
  portview <targets...> [options]

Examples:
  portview 192.168.1.10
  portview server1.local:22,80 server2.local:443,8000-8010
  portview 192.168.1.0/24 --top-ports -t 200
  portview 192.168.1.10 -u -p 53,123,161
  portview 192.168.1.10 --both -p 53,80,443,123 -o results.json
  portview -l targets.txt --silent | httpx

Options:
`)
		flag.PrintDefaults()
	}

	_ = flag.CommandLine.Parse(reorderArgs(os.Args[1:]))

	if *threads < 1 || *threads > 1000 {
		logger.Error("--threads must be between 1 and 1000.")
		os.Exit(1)
	}
	if *timeoutSec <= 0 || *bannerTimeout <= 0 {
		logger.Error("Timeouts must be greater than 0.")
		os.Exit(1)
	}
	if *retries < 0 {
		logger.Error("--retries cannot be negative.")
		os.Exit(1)
	}
	if *delaySec < 0 {
		logger.Error("--delay cannot be negative.")
		os.Exit(1)
	}
	if *udpOnly && *bothProto {
		logger.Error("Cannot use -u/--udp and --both together.")
		os.Exit(1)
	}

	rawTargets := append([]string{}, flag.Args()...)

	if *listFile != "" {
		f, err := os.Open(*listFile)
		if err != nil {
			logger.Error(fmt.Sprintf("Could not read target file '%s': %v", *listFile, err))
			os.Exit(1)
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			rawTargets = append(rawTargets, sc.Text())
		}
		f.Close()
	}

	// Read from stdin if piped
	if stat, err := os.Stdin.Stat(); err == nil && (stat.Mode()&os.ModeCharDevice) == 0 {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			rawTargets = append(rawTargets, sc.Text())
		}
	}

	hasTarget := false
	for _, t := range rawTargets {
		t = strings.TrimSpace(t)
		if t != "" && !strings.HasPrefix(t, "#") {
			hasTarget = true
			break
		}
	}
	if !hasTarget {
		logger.Error("No targets provided. Pass targets, use -l file, or pipe via stdin.")
		os.Exit(1)
	}

	var defaultPorts []int
	var err error
	if *topPorts {
		defaultPorts = append([]int{}, scanner.TopPorts...)
	} else {
		defaultPorts, err = scanner.ParsePorts(*portsFlag)
		if err != nil {
			logger.Error(fmt.Sprintf("Invalid port specification (%s): %v", *portsFlag, err))
			os.Exit(1)
		}
	}

	excludeSet := make(map[int]bool)
	if *excludePorts != "" {
		exList, err := scanner.ParsePorts(*excludePorts)
		if err != nil {
			logger.Error(fmt.Sprintf("Invalid --exclude-ports (%s): %v", *excludePorts, err))
			os.Exit(1)
		}
		for _, p := range exList {
			excludeSet[p] = true
		}
	}

	targetsToScan, err := scanner.ExpandTargets(rawTargets, defaultPorts)
	if err != nil {
		logger.Error(err.Error())
		os.Exit(1)
	}

	if len(excludeSet) > 0 {
		for i := range targetsToScan {
			filtered := make([]int, 0, len(targetsToScan[i].Ports))
			for _, p := range targetsToScan[i].Ports {
				if !excludeSet[p] {
					filtered = append(filtered, p)
				}
			}
			targetsToScan[i].Ports = filtered
		}
	}

	protocols := []string{"tcp"}
	if *bothProto {
		protocols = []string{"tcp", "udp"}
	} else if *udpOnly {
		protocols = []string{"udp"}
	}

	logger.PrintBanner(*silent)

	cfg := scanner.Config{
		Protocols:     protocols,
		Threads:       *threads,
		Timeout:       time.Duration(*timeoutSec * float64(time.Second)),
		BannerTimeout: time.Duration(*bannerTimeout * float64(time.Second)),
		GrabBanner:    !*noBanner,
		Retries:       *retries,
		Delay:         time.Duration(*delaySec * float64(time.Second)),
		Silent:        *silent,
		Verbose:       *verbose,
	}

	// Clean Ctrl+C handling
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	var allResults []scanner.TargetResult

	go func() {
		<-sigCh
		logger.Warn("Scan interrupted by user.", *silent)
		if *outputPath != "" && len(allResults) > 0 {
			_ = scanner.SaveResults(allResults, *outputPath)
		}
		os.Exit(130)
	}()

	for _, t := range targetsToScan {
		if len(t.Ports) == 0 {
			logger.Warn(fmt.Sprintf("Skipping %s: all ports excluded.", t.Host), *silent)
			continue
		}
		res := scanner.ScanTarget(t.Host, t.Ports, cfg)
		allResults = append(allResults, res)
	}

	if *outputPath != "" {
		if err := scanner.SaveResults(allResults, *outputPath); err != nil {
			logger.Error(fmt.Sprintf("Failed to save results to %s: %v", *outputPath, err))
			os.Exit(1)
		}
		logger.Info(fmt.Sprintf("Results saved to %s", *outputPath), *silent)
	}
}
