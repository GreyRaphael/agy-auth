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
)

// Config holds minimal portable settings loaded from <binary_dir>/config.json
// and optionally overridden by CLI flags.
type Config struct {
	Listen         string   `json:"listen"`
	HubPort        int      `json:"hub_port"`
	AgyBin         string   `json:"agy_bin"`
	AgyArgs        []string `json:"agy_args,omitempty"`
	SessionTTLDays int      `json:"session_ttl_days"`
}

// Default returns the baseline configuration used when config.json is absent.
func Default() Config {
	return Config{
		Listen:         "127.0.0.1:4400",
		HubPort:        0,
		AgyBin:         "agy",
		SessionTTLDays: 7,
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
	return nil
}
