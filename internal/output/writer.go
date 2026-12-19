package output

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/Anyrta/portview/internal/scanner"
)

// SaveResults writes scan results to disk as JSON, CSV, or plain host:port text.
func SaveResults(results []scanner.TargetResult, outputPath string) error {
	lower := strings.ToLower(outputPath)
	switch {
	case strings.HasSuffix(lower, ".json"):
		return writeJSON(results, outputPath)
	case strings.HasSuffix(lower, ".csv"):
		return writeCSV(results, outputPath)
	default:
		return writeText(results, outputPath)
	}
}

func writeJSON(results []scanner.TargetResult, path string) error {
	data, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

func writeCSV(results []scanner.TargetResult, path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	w := csv.NewWriter(f)
	defer w.Flush()
	_ = w.Write([]string{"target", "ip", "port", "protocol", "service", "banner"})
	for _, entry := range results {
		for _, item := range entry.Open {
			_ = w.Write([]string{
				entry.Target,
				entry.IP,
				strconv.Itoa(item.Port),
				item.Protocol,
				item.Service,
				item.Banner,
			})
		}
	}
	return w.Error()
}

func writeText(results []scanner.TargetResult, path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	for _, entry := range results {
		for _, item := range entry.Open {
			_, _ = fmt.Fprintf(f, "%s:%d", entry.Target, item.Port)
		}
	}
	return nil
}
