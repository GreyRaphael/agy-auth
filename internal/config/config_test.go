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
	if cfg.Listen != "127.0.0.1:4400" || cfg.HubPort != 0 || cfg.AgyBin != "agy" {
		t.Fatalf("unexpected default config: %+v", cfg)
	}
	if cfg.SessionTTLDays != 7 || cfg.CookieSecure != CookieSecureAuto {
		t.Fatalf("unexpected session/cookie defaults: %+v", cfg)
	}
	if cfg.RequireAuthLocal {
		t.Fatalf("expected RequireAuthLocal=false by default")
	}
}

func TestLoadPartialJSONAndOverrides(t *testing.T) {
	dir := t.TempDir()
	raw := `{"listen":"127.0.0.1:4401","session_ttl_days":14,"agy_args":["--sandbox"]}`
	if err := os.WriteFile(filepath.Join(dir, ConfigFileName), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, _, err := Load(dir)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Listen != "127.0.0.1:4401" || cfg.SessionTTLDays != 14 || cfg.AgyBin != "agy" {
		t.Fatalf("unexpected merged config: %+v", cfg)
	}

	hubPort := 14401
	reqLocal := true
	cfg, err = cfg.ApplyOverrides(Overrides{
		HubPort:          &hubPort,
		ExtraAgyArgs:     []string{"--add-dir", "/tmp"},
		RequireAuthLocal: &reqLocal,
	})
	if err != nil {
		t.Fatalf("ApplyOverrides failed: %v", err)
	}
	if cfg.HubPort != 14401 || !cfg.RequireAuthLocal || len(cfg.AgyArgs) != 3 {
		t.Fatalf("unexpected overridden config: %+v", cfg)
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
		{"ttl too high", func(c *Config) { c.SessionTTLDays = 31 }},
		{"bad cookie secure", func(c *Config) { c.CookieSecure = "sometimes" }},
		{"bad rate limit max", func(c *Config) { c.RateLimitMaxFailures = 0 }},
		{"bad rate limit window", func(c *Config) { c.RateLimitWindowSeconds = 5 }},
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

func TestWriteDefault(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ConfigFileName)
	if err := WriteDefault(path); err != nil {
		t.Fatalf("WriteDefault failed: %v", err)
	}
	if err := WriteDefault(path); err == nil {
		t.Fatalf("expected error when writing over existing file")
	}
	cfg, _, err := Load(dir)
	if err != nil {
		t.Fatalf("Load after WriteDefault failed: %v", err)
	}
	if cfg.Listen != Default().Listen {
		t.Fatalf("round-trip mismatch: %+v", cfg)
	}
}
