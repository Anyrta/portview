<div align="center">

<img src="assets/portview-banner.jpg" alt="PortView Banner" width="100%" />

# PortView

**A fast, lightweight, multi-threaded TCP/UDP port scanner and banner grabber written in Go.**

[![Version](https://img.shields.io/badge/version-1.0.0-111111?style=flat-square)](https://github.com/Anyrta/portview/releases)
[![Go Version](https://img.shields.io/badge/go-1.22%2B-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-2ea44f?style=flat-square)](#)
[![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

[Features](#features) •
[Installation](#installation) •
[Usage](#usage) •
[Examples](#examples) •
[Architecture](#architecture) •
[Contributing](#contributing)

</div>

---

## Overview

**PortView** is a zero-dependency command-line port scanner built entirely on the Go standard library. Designed for speed, minimal memory footprint, and portability (including terminal environments like Termux), it compiles down to a single static binary and outputs clean, pipeline-friendly results.

---

## Features

- **High Concurrency** — Powered by a goroutine worker pool and channels, supporting up to `1,000` concurrent threads with configurable timeouts, retries, and rate-limiting delays.
- **TCP & UDP Scanning** — Scan TCP (default), UDP (`-u`), or both protocols simultaneously (`--both`).
- **Banner Grabbing & Service Detection** — Automatically grabs banners for HTTP/HTTPS (TLS) and common TCP/UDP services, with built-in port-to-service mapping and a `--no-banner` flag for maximum speed.
- **Flexible Targets & Ports** — Supports single/multiple hosts, CIDR ranges (`192.168.1.0/24`), per-target port overrides (`host:22,80,8000-8010`), file lists (`-l`), and piped `stdin`.
- **Flexible CLI Flag Placement** — Built-in `reorderArgs` lets you place flags before or after positional target arguments.
- **Export & Pipeline Friendly** — Export results to `.json`, `.csv`, or `.txt` (`-o`), use `--silent` (`host:port`) for Unix piping, and rely on graceful `Ctrl+C` interrupt handling.
- **Zero External Dependencies** — Built strictly with Go's standard library for easy auditing, compilation, and distribution.

---

## Installation

### Using `go install` (Recommended)

Ensure Go **1.22+** is installed and `$(go env GOPATH)/bin` is in your `PATH`.

```bash
go install github.com/Anyrta/portview/cmd/portview@latest
```

To install a specific release:

```bash
go install github.com/Anyrta/portview/cmd/portview@v1.0.0
```

### Build from Source

```bash
git clone https://github.com/Anyrta/portview.git
cd portview
go build -o portview ./cmd/portview
```

---

## Usage

```bash
portview [options] <targets...>
portview <targets...> [options]
```

### CLI Options

| Flag | Alias | Default | Description |
| :--- | :--- | :--- | :--- |
| `-l` | `--list` | `""` | Read target list from a file (one target per line) |
| `-p` | `--ports` | `1-65535` | Port list or range (`all`, `top`, `22,80,443,8000-8080`) |
| `--top-ports` | — | `false` | Shortcut to scan the most common ports |
| `--exclude-ports` | — | `""` | Comma-separated ports or ranges to skip (e.g., `9100,515`) |
| `-u` | `--udp` | `false` | Scan UDP ports only (default is TCP only) |
| `--both` | — | `false` | Scan both TCP and UDP ports simultaneously |
| `-t` | `--threads` | `150` | Maximum concurrent worker goroutines (`1–1000`) |
| `--timeout` | — | `0.5` | Connection/read timeout in seconds |
| `--banner-timeout` | — | `1.5` | Banner read timeout in seconds |
| `--retries` | — | `0` | Number of retries per port on timeout/error |
| `--delay` | — | `0.0` | Delay in seconds before each probe (rate limiting) |
| `--no-banner` | — | `false` | Disable banner grabbing for faster scanning |
| `-o` | `--output` | `""` | Save results to file (`.json`, `.csv`, or `.txt`) |
| `-v` | `--verbose` | `false` | Show closed/filtered ports during scanning |
| `--silent` | — | `false` | Only print open `host:port` results (clean for piping) |

---

## Examples

### Basic & Port Range Scanning

```bash
# Scan all TCP ports (1-65535)
portview 192.168.1.10

# Scan top ports across a CIDR subnet with 200 worker goroutines
portview 192.168.1.0/24 --top-ports -t 200

# Override ports per target
portview server1.local:22,80 server2.local:443,8000-8010

# Exclude specific ports
portview 192.168.1.10 -p 1-1000 --exclude-ports 515,9100
```

### UDP & Combined TCP+UDP Scanning

```bash
# Scan UDP ports only
portview 192.168.1.10 -u -p 53,123,161

# Scan both TCP and UDP and export results to JSON
portview 192.168.1.10 --both -p 53,80,443,123 -o results.json
```

### Pipeline Integration & File Export

```bash
# Read targets from a file in silent mode
portview -l targets.txt --silent

# Pipe targets from stdin and forward open host:port results to another tool
cat targets.txt | portview --top-ports --silent | httpx
```

---

## Architecture

PortView follows a clean, modular Go layout separated by single responsibility:

```text
portview/
├── cmd/
│   └── portview/
│       └── main.go          # Thin CLI entry point
├── internal/
│   ├── cli/
│   │   ├── args.go          # Flag parsing, validation & reorderArgs
│   │   └── runner.go        # Scan workflow orchestration & signal handling
│   ├── target/
│   │   ├── target.go        # Target expansion, file/stdin reader & CIDR
│   │   └── ports.go         # Port list/range parser & top ports
│   ├── scanner/
│   │   ├── types.go         # Shared structs & scan config
│   │   ├── scanner.go       # Goroutine worker pool & channels
│   │   ├── tcp.go           # TCP probe & banner grabber (HTTP/TLS)
│   │   ├── udp.go           # UDP probe
│   │   └── services.go      # Common port-to-service map
│   ├── output/
│   │   └── writer.go        # JSON, CSV & TXT exporters
│   └── logger/
│       └── logger.go        # CLI banner, thread-safe logs & progress bar
├── go.mod
├── README.md
└── LICENSE
```

For full documentation, see the [PortView Wiki](https://github.com/Anyrta/portview/wiki).

---

## Contributing

Contributions, issues, and feature requests are welcome!

1. Fork the repository.
2. Create a new branch (`git checkout -b feat/your-feature`).
3. Commit your changes (`git commit -m "feat: add your feature"`).
4. Push to the branch (`git push origin feat/your-feature`).
5. Open a Pull Request.

---

## Disclaimer

This tool is intended strictly for educational purposes and authorized security testing. **Use PortView only on systems, devices, and networks you own or have explicit written permission to test.**

---

## License

Distributed under the MIT License. See [`LICENSE`](LICENSE)
