package target

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// TopPorts contains commonly scanned TCP/UDP ports.
var TopPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 111, 123, 135, 139, 143, 161, 389, 443, 445,
	465, 587, 636, 993, 995, 1433, 1521, 1723, 2049, 2375, 2376, 3000, 3306,
	3389, 5000, 5432, 5900, 6379, 8000, 8080, 8081, 8443, 8888, 9000, 9090,
	9200, 11211, 27017,
}

// ParsePorts converts a port specification (e.g. "all", "top", "22,80,8000-8010")
// into a sorted, deduplicated slice of valid ports.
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
