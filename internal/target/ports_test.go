package target

import (
	"reflect"
	"testing"
)

func TestParsePorts(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    []int
		wantErr bool
	}{
		{
			name:  "single port",
			input: "80",
			want:  []int{80},
		},
		{
			name:  "multiple ports, range, and deduplication",
			input: "443, 22, 80, 80, 8000-8002",
			want:  []int{22, 80, 443, 8000, 8001, 8002},
		},
		{
			name:  "reversed range auto-swaps",
			input: "8002-8000",
			want:  []int{8000, 8001, 8002},
		},
		{
			name:  "keyword top (case-insensitive with spaces)",
			input: "  TOP  ",
			want:  TopPorts,
		},
		{
			name:  "out of range ports filtered out when valid ones exist",
			input: "0,80,65536,443",
			want:  []int{80, 443},
		},
		{
			name:  "range clamped to 1-65535",
			input: "65534-65540",
			want:  []int{65534, 65535},
		},
		{
			name:    "only port zero returns error",
			input:   "0",
			wantErr: true,
		},
		{
			name:    "only out of range port returns error",
			input:   "65536",
			wantErr: true,
		},
		{
			name:    "empty spec returns error",
			input:   "   ",
			wantErr: true,
		},
		{
			name:    "non-numeric port returns error",
			input:   "http",
			wantErr: true,
		},
		{
			name:    "invalid range start returns error",
			input:   "abc-100",
			wantErr: true,
		},
		{
			name:    "invalid range end returns error",
			input:   "80-xyz",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParsePorts(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("ParsePorts(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
				return
			}
			if !tt.wantErr && !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ParsePorts(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestParsePortsAll(t *testing.T) {
	got, err := ParsePorts("all")
	if err != nil {
		t.Fatalf("ParsePorts(\"all\") unexpected error: %v", err)
	}
	if len(got) != 65535 {
		t.Fatalf("ParsePorts(\"all\") length = %d, want 65535", len(got))
	}
	if got[0] != 1 || got[len(got)-1] != 65535 {
		t.Errorf("ParsePorts(\"all\") bounds = [%d..%d], want [1..65535]", got[0], got[len(got)-1])
	}
}
