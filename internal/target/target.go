package target

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strings"
)

// Spec pairs a resolved target host string with the list of ports to scan.
type Spec struct {
	Host  string
	Ports []int
}

// CollectRawTargets gathers targets from CLI args, an optional file, and piped stdin.
func CollectRawTargets(cliTargets []string, listFile string) ([]string, error) {
	raw := append([]string{}, cliTargets...)

	if listFile != "" {
		f, err := os.Open(listFile)
		if err != nil {
			return nil, fmt.Errorf("could not read target file '%s': %w", listFile, err)
		}
		defer f.Close()

		sc := bufio.NewScanner(f)
		for sc.Scan() {
			raw = append(raw, sc.Text())
		}
	}

	if stat, err := os.Stdin.Stat(); err == nil && (stat.Mode()&os.ModeCharDevice) == 0 {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			raw = append(raw, sc.Text())
		}
	}

	return raw, nil
}

// HasValidTarget returns true if at least one non-empty, non-comment target exists.
func HasValidTarget(rawTargets []string) bool {
	for _, t := range rawTargets {
		t = strings.TrimSpace(t)
		if t != "" && !strings.HasPrefix(t, "#") {
			return true
		}
	}
	return false
}

// ExpandTargets parses per-target port overrides and expands CIDR ranges into individual targets.
func ExpandTargets(rawTargets []string, defaultPorts []int) ([]Spec, error) {
	var specs []Spec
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
				specs = append(specs, Spec{Host: curr.String(), Ports: targetPorts})
			}
		} else {
			specs = append(specs, Spec{Host: hostPart, Ports: targetPorts})
		}
	}
	return specs, nil
}

// ExcludePorts removes excluded ports from every target spec in place.
func ExcludePorts(specs []Spec, excluded []int) {
	excludeSet := make(map[int]bool, len(excluded))
	for _, p := range excluded {
		excludeSet[p] = true
	}
	for i := range specs {
		filtered := make([]int, 0, len(specs[i].Ports))
		for _, p := range specs[i].Ports {
			if !excludeSet[p] {
				filtered = append(filtered, p)
			}
		}
		specs[i].Ports = filtered
	}
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}
