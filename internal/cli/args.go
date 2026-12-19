package cli

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

// Options holds all parsed command-line options.
type Options struct {
	ListFile      string
	PortsSpec     string
	TopPorts      bool
	ExcludePorts  string
	UDPOnly       bool
	BothProto     bool
	Threads       int
	TimeoutSec    float64
	BannerTimeout float64
	Retries       int
	DelaySec      float64
	NoBanner      bool
	OutputPath    string
	Verbose       bool
	Silent        bool
	Targets       []string
}

// reorderArgs moves all flags before positional arguments so Go's standard flag
// package parses flags regardless of where they appear on the command line.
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

// ParseArgs parses CLI arguments and validates option ranges.
func ParseArgs(rawArgs []string) (*Options, error) {
	opts := &Options{}
	fs := flag.NewFlagSet("portview", flag.ExitOnError)

	fs.StringVar(&opts.ListFile, "l", "", "Read target list from a file (one target per line)")
	fs.StringVar(&opts.ListFile, "list", "", "Alias for -l")
	fs.StringVar(&opts.PortsSpec, "p", "1-65535", "Port list or range (e.g. all, top, 22,80,443,8000-8080)")
	fs.StringVar(&opts.PortsSpec, "ports", "1-65535", "Alias for -p")
	fs.BoolVar(&opts.TopPorts, "top-ports", false, "Shortcut to scan the most common ports")
	fs.StringVar(&opts.ExcludePorts, "exclude-ports", "", "Comma-separated ports or ranges to skip (e.g. 9100,515)")
	fs.BoolVar(&opts.UDPOnly, "u", false, "Scan UDP ports only (default is TCP only)")
	fs.BoolVar(&opts.UDPOnly, "udp", false, "Alias for -u")
	fs.BoolVar(&opts.BothProto, "both", false, "Scan both TCP and UDP ports")
	fs.IntVar(&opts.Threads, "t", 150, "Maximum worker goroutines (1-1000)")
	fs.IntVar(&opts.Threads, "threads", 150, "Alias for -t")
	fs.Float64Var(&opts.TimeoutSec, "timeout", 0.5, "Connection/read timeout in seconds")
	fs.Float64Var(&opts.BannerTimeout, "banner-timeout", 1.5, "Banner read timeout in seconds")
	fs.IntVar(&opts.Retries, "retries", 0, "Number of retries per port on timeout/error")
	fs.Float64Var(&opts.DelaySec, "delay", 0.0, "Delay in seconds before each probe (rate limiting)")
	fs.BoolVar(&opts.NoBanner, "no-banner", false, "Disable banner grabbing for faster scanning")
	fs.StringVar(&opts.OutputPath, "o", "", "Save results to file (.json, .csv, or .txt)")
	fs.StringVar(&opts.OutputPath, "output", "", "Alias for -o")
	fs.BoolVar(&opts.Verbose, "v", false, "Show closed/filtered ports during scanning")
	fs.BoolVar(&opts.Verbose, "verbose", false, "Alias for -v")
	fs.BoolVar(&opts.Silent, "silent", false, "Only print open host:port results (clean for piping)")

	fs.Usage = func() {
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
		fs.PrintDefaults()
	}

	if err := fs.Parse(reorderArgs(rawArgs)); err != nil {
		return nil, err
	}

	if err := opts.Validate(); err != nil {
		return nil, err
	}

	opts.Targets = fs.Args()
	return opts, nil
}

// Validate checks for invalid option values and conflicting flags.
func (o *Options) Validate() error {
	if o.Threads < 1 || o.Threads > 1000 {
		return fmt.Errorf("--threads must be between 1 and 1000")
	}
	if o.TimeoutSec <= 0 || o.BannerTimeout <= 0 {
		return fmt.Errorf("timeouts must be greater than 0")
	}
	if o.Retries < 0 {
		return fmt.Errorf("--retries cannot be negative")
	}
	if o.DelaySec < 0 {
		return fmt.Errorf("--delay cannot be negative")
	}
	if o.UDPOnly && o.BothProto {
		return fmt.Errorf("cannot use -u/--udp and --both together")
	}
	return nil
}
