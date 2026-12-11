package updatecheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	data, err := os.ReadFile("testdata/server.json")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(data)
	}))
	defer server.Close()

	tests := []struct {
		name      string
		installed string
		channel   string
		available bool
		critical  bool
		major     bool
		ahead     bool
	}{
		{"rolling patch", "9.2.0", "rolling", true, true, false, false},
		{"same version", "9.3.0", "rolling", false, false, false, false},
		{"dev metadata", "9.3.0+4d139df0", "rolling", false, false, false, false},
		{"future version", "9.4.0", "rolling", false, false, false, true},
		{"major upgrade", "8.1.0", "rolling", true, true, true, false},
		{"range only", "9.1.5", "rolling", true, true, false, false},
		{"stable critical patch", "9.1.1", "stable", true, true, false, false},
		{"stable range", "7.2.5", "stable", true, true, true, false},
		{"stable noncritical", "9.1.0", "stable", true, false, false, false},
		{"stable current", "9.1.2", "stable", false, false, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := check(context.Background(), server.Client(), server.URL, tt.installed, tt.channel)
			if err != nil {
				t.Fatal(err)
			}
			if got.UpdateAvailable != tt.available || got.Critical != tt.critical || got.MajorUpgrade != tt.major || got.InstalledAhead != tt.ahead {
				t.Fatalf("unexpected result: %+v", got)
			}
		})
	}
}

func TestCheckRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name      string
		installed string
		channel   string
		code      int
		body      string
	}{
		{"dev channel", "9.3.0", "dev", 200, "{}"},
		{"invalid installed", "invalid", "rolling", 200, "{}"},
		{"HTTP failure", "9.2.0", "rolling", 503, "{}"},
		{"invalid JSON", "9.2.0", "rolling", 200, "{"},
		{"missing channel", "9.2.0", "rolling", 200, "{}"},
		{"oversized feed", "9.2.0", "rolling", 200, strings.Repeat(" ", maxFeedSize+1)},
		{"invalid version", "9.2.0", "rolling", 200, `{"channels":{"rolling":{"current_version":"unknown"}}}`},
		{"unexpected URL", "9.2.0", "rolling", 200, `{"channels":{"rolling":{"current_version":"9.3.0","url":"https://example.com"}}}`},
		{"invalid range", "9.2.0", "rolling", 200, `{"channels":{"rolling":{"current_version":"9.3.0","url":"https://github.com/opencloud-eu/opencloud/releases/tag/v9.3.0","critical_range":"invalid"}}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.code)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()
			if _, err := check(context.Background(), server.Client(), server.URL, tt.installed, tt.channel); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}
