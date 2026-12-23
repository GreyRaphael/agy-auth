package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

const (
	ConfigFileName = "config.json"
	StateFileName  = "state.json"

	CookieSecureAuto   = "auto"
	CookieSecureAlways = "always"
	CookieSecureNever  = "never"
)

// Config holds portable runtime settings loaded from <binary_dir>/config.json
// and optionally overridden by CLI flags.
type Config struct {
	Listen                 string   `json:"listen"`
	HubPort                int      `json:"hub_port"`
	AgyBin                 string   `json:"agy_bin"`
	AgyArgs                []string `json:"agy_args,omitempty"`
	SessionTTLDays         int      `json:"session_ttl_days"`
	CookieSecure           string   `json:"cookie_secure"`
	RateLimitMaxFailures   int      `json:"rate_limit_max_failures"`
	RateLimitWindowSeconds int      `json:"rate_limit_window_seconds"`
	RequireAuthLocal       bool     `json:"require_auth_local"`
}

// Overrides carries optional CLI flag overrides; nil fields are not applied.
type Overrides struct {
	Listen           *string
	HubPort          *int
	AgyBin           *string
	ExtraAgyArgs     []string
	RequireAuthLocal *bool
}

// Default returns the baseline configuration used when config.json is absent.
func Default() Config {
	return Config{
		Listen:                 "127.0.0.1:4400",
		HubPort:                0,
		AgyBin:                 "agy",
		SessionTTLDays:         7,
		CookieSecure:           CookieSecureAuto,
		RateLimitMaxFailures:   5,
		RateLimitWindowSeconds: 60,
		RequireAuthLocal:       false,
	}
}

// ExecutableDir resolves the directory containing the running binary so
// config.json and state.json stay portable alongside the executable.
func ExecutableDir() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve executable path: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return filepath.Dir(exe), nil
}

// Load reads <dataDir>/config.json if present, merges it over defaults,
// and validates the result. Missing config.json is not an error.
func Load(dataDir string) (Config, string, error) {
	cfg := Default()
	path := filepath.Join(dataDir, ConfigFileName)

	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, path, nil
		}
		return cfg, path, fmt.Errorf("read %s: %w", path, err)
	}

	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, path, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return cfg, path, fmt.Errorf("invalid %s: %w", path, err)
	}
	return cfg, path, nil
}

// ApplyOverrides merges non-nil CLI flag overrides and re-validates the config.
func (c Config) ApplyOverrides(o Overrides) (Config, error) {
	if o.Listen != nil {
		c.Listen = *o.Listen
	}
	if o.HubPort != nil {
		c.HubPort = *o.HubPort
	}
	if o.AgyBin != nil {
		c.AgyBin = *o.AgyBin
	}
	if len(o.ExtraAgyArgs) > 0 {
		merged := make([]string, 0, len(c.AgyArgs)+len(o.ExtraAgyArgs))
		merged = append(merged, c.AgyArgs...)
		merged = append(merged, o.ExtraAgyArgs...)
		c.AgyArgs = merged
	}
	if o.RequireAuthLocal != nil {
		c.RequireAuthLocal = *o.RequireAuthLocal
	}
	if err := c.Validate(); err != nil {
		return c, err
	}
	return c, nil
}

// Validate enforces safe bounds on every configuration field.
func (c Config) Validate() error {
	if strings.TrimSpace(c.Listen) == "" {
		return errors.New("listen address must not be empty")
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf("listen must be host:port (%w)", err)
	}
	if c.HubPort < 0 || c.HubPort > 65535 {
		return fmt.Errorf("hub_port must be 0..65535, got %d", c.HubPort)
	}
	if strings.TrimSpace(c.AgyBin) == "" {
		return errors.New("agy_bin must not be empty")
	}
	if c.SessionTTLDays < 1 || c.SessionTTLDays > 30 {
		return fmt.Errorf("session_ttl_days must be 1..30, got %d", c.SessionTTLDays)
	}
	switch c.CookieSecure {
	case CookieSecureAuto, CookieSecureAlways, CookieSecureNever:
	default:
		return fmt.Errorf("cookie_secure must be auto|always|never, got %q", c.CookieSecure)
	}
	if c.RateLimitMaxFailures < 1 {
		return fmt.Errorf("rate_limit_max_failures must be >= 1, got %d", c.RateLimitMaxFailures)
	}
	if c.RateLimitWindowSeconds < 10 {
		return fmt.Errorf("rate_limit_window_seconds must be >= 10, got %d", c.RateLimitWindowSeconds)
	}
	return nil
}

// WriteDefault writes an example config.json at path if it does not already exist.
func WriteDefault(path string) error {
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s already exists", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(Default(), "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o600)
}
