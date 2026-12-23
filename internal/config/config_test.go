package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadMissingUsesDefaults(t *testing.T) {
	dir := t.TempDir()
	cfg, path, err := Load(dir)
	if err != nil {
		t.Fatalf("Load returned unexpected error: %v", err)
	}
	if path != filepath.Join(dir, ConfigFileName) {
		t.Fatalf("unexpected path: %s", path)
	}
	if cfg.Listen != "127.0.0.1:4400" || cfg.HubPort != 0 || cfg.AgyBin != "agy" || cfg.SessionTTLDays != 7 {
		t.Fatalf("unexpected default config: %+v", cfg)
	}
}

func TestLoadPartialJSON(t *testing.T) {
	dir := t.TempDir()
	raw := `{"listen":"127.0.0.1:4401","session_ttl_days":14,"agy_args":["--sandbox"]}`
	if err := os.WriteFile(filepath.Join(dir, ConfigFileName), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, _, err := Load(dir)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Listen != "127.0.0.1:4401" || cfg.SessionTTLDays != 14 || cfg.AgyBin != "agy" || len(cfg.AgyArgs) != 1 {
		t.Fatalf("unexpected merged config: %+v", cfg)
	}
}

func TestValidateRejectsBadValues(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"bad listen", func(c *Config) { c.Listen = "not-a-hostport" }},
		{"bad hub port", func(c *Config) { c.HubPort = 70000 }},
		{"empty agy bin", func(c *Config) { c.AgyBin = "   " }},
		{"ttl too low", func(c *Config) { c.SessionTTLDays = 0 }},
		{"ttl too high", func(c *Config) { c.SessionTTLDays = 31 }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}
