package scanner

import "time"

// Config holds runtime parameters for scanning a target.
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

// OpenPortResult describes a single discovered open port.
type OpenPortResult struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Service  string `json:"service,omitempty"`
	Banner   string `json:"banner,omitempty"`
}

// TargetResult aggregates scan results for a single target host.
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
