// Package config loads runtime configuration from defaults, an optional
// data/config.json file and environment overrides.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config holds the user-tunable runtime settings.
type Config struct {
	PollSeconds     int  `json:"poll_seconds"`
	AutoUpdate      bool `json:"auto_update"`
	AutoUpdateHours int  `json:"auto_update_hours"`
}

// Default returns the built-in configuration.
func Default() Config {
	return Config{
		PollSeconds:     60,
		AutoUpdate:      true,
		AutoUpdateHours: 6,
	}
}

// Load returns the effective configuration for the given application root.
// Defaults are overlaid with <root>/data/config.json when it exists, then
// environment variables are applied. Missing JSON fields keep their default
// values.
func Load(root string) (Config, error) {
	cfg := Default()
	path := filepath.Join(root, "data", "config.json")
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return Config{}, fmt.Errorf("parse %s: %w", path, err)
		}
	case errors.Is(err, os.ErrNotExist):
		// No config file: keep defaults.
	default:
		return Config{}, fmt.Errorf("read %s: %w", path, err)
	}

	if err := applyEnv(&cfg); err != nil {
		return Config{}, err
	}
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func applyEnv(cfg *Config) error {
	if raw, ok := os.LookupEnv("SBOM_IMPACT_AUTO_UPDATE"); ok {
		value := strings.ToLower(strings.TrimSpace(raw))
		switch value {
		case "":
			// Leave the current value untouched.
		case "off", "false", "0":
			cfg.AutoUpdate = false
		case "on", "true", "1":
			cfg.AutoUpdate = true
		default:
			return fmt.Errorf("invalid SBOM_IMPACT_AUTO_UPDATE %q: want on/off/true/false/1/0", raw)
		}
	}
	if raw, ok := os.LookupEnv("SBOM_IMPACT_POLL_SECONDS"); ok {
		value := strings.TrimSpace(raw)
		if value != "" {
			n, err := strconv.Atoi(value)
			if err != nil {
				return fmt.Errorf("invalid SBOM_IMPACT_POLL_SECONDS %q: %w", raw, err)
			}
			cfg.PollSeconds = n
		}
	}
	if raw, ok := os.LookupEnv("SBOM_IMPACT_AUTO_UPDATE_HOURS"); ok {
		value := strings.TrimSpace(raw)
		if value != "" {
			n, err := strconv.Atoi(value)
			if err != nil {
				return fmt.Errorf("invalid SBOM_IMPACT_AUTO_UPDATE_HOURS %q: %w", raw, err)
			}
			cfg.AutoUpdateHours = n
		}
	}
	return nil
}

func (c Config) validate() error {
	if c.PollSeconds <= 0 {
		return fmt.Errorf("invalid config: poll_seconds must be positive, got %d", c.PollSeconds)
	}
	if c.AutoUpdate && c.AutoUpdateHours <= 0 {
		return fmt.Errorf("invalid config: auto_update_hours must be positive when auto_update is enabled, got %d", c.AutoUpdateHours)
	}
	return nil
}

// PollInterval returns how often the watcher polls for changes.
func (c Config) PollInterval() time.Duration {
	return time.Duration(c.PollSeconds) * time.Second
}

// UpdateInterval returns how often the OSV data auto-update runs, or 0 when
// AutoUpdate is disabled.
func (c Config) UpdateInterval() time.Duration {
	if !c.AutoUpdate {
		return 0
	}
	return time.Duration(c.AutoUpdateHours) * time.Hour
}
