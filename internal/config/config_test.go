package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T, root, content string) {
	t.Helper()
	dir := filepath.Join(root, "data")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func clearEnv(t *testing.T) {
	t.Helper()
	t.Setenv("SBOM_IMPACT_AUTO_UPDATE", "")
	t.Setenv("SBOM_IMPACT_POLL_SECONDS", "")
	t.Setenv("SBOM_IMPACT_AUTO_UPDATE_HOURS", "")
}

func TestLoadDefaultsWithoutFile(t *testing.T) {
	clearEnv(t)
	root := t.TempDir()
	cfg, err := Load(root)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := Default()
	if cfg != want {
		t.Fatalf("Load = %+v, want %+v", cfg, want)
	}
	if want.PollSeconds != 10 || !want.AutoUpdate || want.AutoUpdateHours != 6 {
		t.Fatalf("Default() = %+v, want 10/true/6", want)
	}
	if got := cfg.PollInterval(); got != 10*time.Second {
		t.Fatalf("PollInterval = %v, want 10s", got)
	}
	if got := cfg.UpdateInterval(); got != 6*time.Hour {
		t.Fatalf("UpdateInterval = %v, want 6h", got)
	}
}

func TestLoadFileOverridesSingleField(t *testing.T) {
	clearEnv(t)
	root := t.TempDir()
	writeConfig(t, root, `{"poll_seconds": 30}`)
	cfg, err := Load(root)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.PollSeconds != 30 {
		t.Fatalf("PollSeconds = %d, want 30", cfg.PollSeconds)
	}
	if !cfg.AutoUpdate || cfg.AutoUpdateHours != 6 {
		t.Fatalf("other fields not kept at defaults: %+v", cfg)
	}
}

func TestLoadFileDisablesAutoUpdate(t *testing.T) {
	clearEnv(t)
	root := t.TempDir()
	writeConfig(t, root, `{"auto_update": false, "auto_update_hours": 12}`)
	cfg, err := Load(root)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.AutoUpdate {
		t.Fatalf("AutoUpdate = true, want false")
	}
	if cfg.AutoUpdateHours != 12 {
		t.Fatalf("AutoUpdateHours = %d, want 12", cfg.AutoUpdateHours)
	}
	if cfg.PollSeconds != 10 {
		t.Fatalf("PollSeconds = %d, want default 10", cfg.PollSeconds)
	}
	if got := cfg.UpdateInterval(); got != 0 {
		t.Fatalf("UpdateInterval = %v, want 0", got)
	}
}

func TestLoadInvalidJSON(t *testing.T) {
	clearEnv(t)
	root := t.TempDir()
	writeConfig(t, root, `{"poll_seconds":`)
	_, err := Load(root)
	if err == nil {
		t.Fatal("Load succeeded on invalid JSON")
	}
	if !strings.Contains(err.Error(), filepath.Join(root, "data", "config.json")) {
		t.Fatalf("error %q does not mention config path", err)
	}
}

func TestLoadRejectsNonPositiveValues(t *testing.T) {
	clearEnv(t)
	cases := []struct {
		name string
		body string
	}{
		{"zero poll", `{"poll_seconds": 0}`},
		{"negative poll", `{"poll_seconds": -5}`},
		{"zero hours while enabled", `{"auto_update": true, "auto_update_hours": 0}`},
		{"negative hours while enabled", `{"auto_update_hours": -1}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeConfig(t, root, tc.body)
			if _, err := Load(root); err == nil {
				t.Fatalf("Load succeeded for %s", tc.body)
			}
		})
	}
	// Zero hours is accepted when auto-update is disabled.
	root := t.TempDir()
	writeConfig(t, root, `{"auto_update": false, "auto_update_hours": 0}`)
	if _, err := Load(root); err != nil {
		t.Fatalf("Load with disabled auto-update: %v", err)
	}
}

func TestEnvOverridesFile(t *testing.T) {
	clearEnv(t)
	root := t.TempDir()
	writeConfig(t, root, `{"poll_seconds": 30, "auto_update": true, "auto_update_hours": 6}`)
	t.Setenv("SBOM_IMPACT_AUTO_UPDATE", "off")
	t.Setenv("SBOM_IMPACT_POLL_SECONDS", "45")
	t.Setenv("SBOM_IMPACT_AUTO_UPDATE_HOURS", "12")
	cfg, err := Load(root)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.PollSeconds != 45 || cfg.AutoUpdate || cfg.AutoUpdateHours != 12 {
		t.Fatalf("env did not override file: %+v", cfg)
	}

	t.Setenv("SBOM_IMPACT_AUTO_UPDATE", "TRUE")
	cfg, err = Load(root)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.AutoUpdate {
		t.Fatalf("AutoUpdate = false, want true")
	}
}

func TestEnvInvalidValues(t *testing.T) {
	cases := []struct {
		name string
		env  string
		val  string
	}{
		{"bad auto update", "SBOM_IMPACT_AUTO_UPDATE", "maybe"},
		{"bad poll seconds", "SBOM_IMPACT_POLL_SECONDS", "abc"},
		{"non-positive poll seconds", "SBOM_IMPACT_POLL_SECONDS", "0"},
		{"bad auto update hours", "SBOM_IMPACT_AUTO_UPDATE_HOURS", "x"},
		{"non-positive auto update hours", "SBOM_IMPACT_AUTO_UPDATE_HOURS", "-2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearEnv(t)
			root := t.TempDir()
			t.Setenv(tc.env, tc.val)
			if _, err := Load(root); err == nil {
				t.Fatalf("Load succeeded with %s=%q", tc.env, tc.val)
			}
		})
	}
}

func TestUpdateIntervalDisabled(t *testing.T) {
	cfg := Config{PollSeconds: 5, AutoUpdate: false, AutoUpdateHours: 6}
	if got := cfg.UpdateInterval(); got != 0 {
		t.Fatalf("UpdateInterval = %v, want 0", got)
	}
	if got := cfg.PollInterval(); got != 5*time.Second {
		t.Fatalf("PollInterval = %v, want 5s", got)
	}
	cfg.AutoUpdate = true
	if got := cfg.UpdateInterval(); got != 6*time.Hour {
		t.Fatalf("UpdateInterval = %v, want 6h", got)
	}
}
