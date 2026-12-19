# PortView (Go)

> Multi-threaded TCP/UDP scanner & banner grabber with CIDR support and clean retro monochrome CLI output. Zero external dependencies.

![Version](https://img.shields.io/badge/version-0.1-111111?style=flat-square)
![Go](https://img.shields.io/badge/go-1.22%2B-111111?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-111111?style=flat-square)

## Build & Install

```bash
git clone https://github.com/Anyrta/portview.git
cd portview
go build -o portview ./cmd/portview

# atau install langsung via go install:
go install github.com/Anyrta/portview/cmd/portview@latest
```

## Project Structure

```text
portview/
├── cmd/portview/main.go        # Thin entry point
├── internal/
│   ├── cli/
│   │   ├── args.go             # Flag parsing & reorderArgs
│   │   └── runner.go           # Scan workflow orchestration
│   ├── target/
│   │   ├── target.go           # Target expansion, file/stdin reader, CIDR
│   │   └── ports.go            # Port list/range parser & top ports
│   ├── scanner/
│   │   ├── types.go            # Shared structs & config
│   │   ├── scanner.go          # Goroutine worker pool
│   │   ├── tcp.go              # TCP probe & banner grabber
│   │   ├── udp.go              # UDP probe
│   │   └── services.go         # Common port-to-service map
│   ├── output/
│   │   └── writer.go           # JSON, CSV, TXT exporter
│   └── logger/
│       └── logger.go           # CLI banner, logs & progress bar
├── go.mod
├── README.md
└── LICENSE
```

## Usage

```bash
# Scan all TCP ports (1-65535)
./portview 192.168.1.10

# Flags work anywhere (before or after targets)
./portview 192.168.1.0/24 --top-ports -t 200

# Per-target ports
./portview server1.local:22,80 server2.local:443,8000-8010

# UDP scan only
./portview 192.168.1.10 -u -p 53,123,161

# TCP + UDP scan and export to JSON / CSV / TXT
./portview 192.168.1.10 --both -p 53,80,443,123 -o results.json

# Read targets from file or stdin
./portview -l targets.txt --silent
cat targets.txt | ./portview --top-ports --silent
```

## Disclaimer

Use this tool only on systems and networks you own or have explicit permission to test.

## License

MIT
