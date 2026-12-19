package cli

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Anyrta/portview/internal/logger"
	"github.com/Anyrta/portview/internal/output"
	"github.com/Anyrta/portview/internal/scanner"
	"github.com/Anyrta/portview/internal/target"
)

// Run orchestrates target loading, port parsing, scanning, signal handling, and output saving.
func Run(opts *Options) error {
	rawTargets, err := target.CollectRawTargets(opts.Targets, opts.ListFile)
	if err != nil {
		return err
	}
	if !target.HasValidTarget(rawTargets) {
		return fmt.Errorf("no targets provided. Pass targets, use -l file, or pipe via stdin")
	}

	var defaultPorts []int
	if opts.TopPorts {
		defaultPorts = append([]int{}, target.TopPorts...)
	} else {
		defaultPorts, err = target.ParsePorts(opts.PortsSpec)
		if err != nil {
			return fmt.Errorf("invalid port specification (%s): %w", opts.PortsSpec, err)
		}
	}

	targetsToScan, err := target.ExpandTargets(rawTargets, defaultPorts)
	if err != nil {
		return err
	}

	if opts.ExcludePorts != "" {
		exList, err := target.ParsePorts(opts.ExcludePorts)
		if err != nil {
			return fmt.Errorf("invalid --exclude-ports (%s): %w", opts.ExcludePorts, err)
		}
		target.ExcludePorts(targetsToScan, exList)
	}

	protocols := resolveProtocols(opts)
	cfg := scanner.Config{
		Protocols:     protocols,
		Threads:       opts.Threads,
		Timeout:       time.Duration(opts.TimeoutSec * float64(time.Second)),
		BannerTimeout: time.Duration(opts.BannerTimeout * float64(time.Second)),
		GrabBanner:    !opts.NoBanner,
		Retries:       opts.Retries,
		Delay:         time.Duration(opts.DelaySec * float64(time.Second)),
		Silent:        opts.Silent,
		Verbose:       opts.Verbose,
	}

	logger.PrintBanner(opts.Silent)

	var allResults []scanner.TargetResult
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		logger.Warn("Scan interrupted by user.", opts.Silent)
		if opts.OutputPath != "" && len(allResults) > 0 {
			_ = output.SaveResults(allResults, opts.OutputPath)
		}
		os.Exit(130)
	}()

	for _, t := range targetsToScan {
		if len(t.Ports) == 0 {
			logger.Warn(fmt.Sprintf("Skipping %s: all ports excluded.", t.Host), opts.Silent)
			continue
		}
		res := scanner.ScanTarget(t.Host, t.Ports, cfg)
		allResults = append(allResults, res)
	}

	if opts.OutputPath != "" {
		if err := output.SaveResults(allResults, opts.OutputPath); err != nil {
			return fmt.Errorf("failed to save results to %s: %w", opts.OutputPath, err)
		}
		logger.Info(fmt.Sprintf("Results saved to %s", opts.OutputPath), opts.Silent)
	}

	return nil
}

func resolveProtocols(opts *Options) []string {
	if opts.BothProto {
		return []string{"tcp", "udp"}
	}
	if opts.UDPOnly {
		return []string{"udp"}
	}
	return []string{"tcp"}
}
