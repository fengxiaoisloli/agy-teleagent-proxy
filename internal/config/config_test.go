package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestResolveDataDirPriority(t *testing.T) {
	t.Parallel()

	envMap := func(kv map[string]string) func(string) string {
		return func(k string) string { return kv[k] }
	}
	okDir := func(p string) func() (string, error) {
		return func() (string, error) { return p, nil }
	}
	errDir := func() (string, error) { return "", errors.New("unavailable") }

	customData := filepath.Join("data", "explicit")
	pluginData := filepath.Join("data", "plugin")
	cfgBase := filepath.Join("home", "user-config")
	homeBase := filepath.Join("home", "user-home")

	t.Run("explicit env wins over PLUGIN_DATA and user dirs", func(t *testing.T) {
		got, err := resolveDataDir(
			envMap(map[string]string{EnvDataDir: customData, EnvPluginData: pluginData}),
			okDir(cfgBase),
			okDir(homeBase),
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != customData {
			t.Fatalf("got %q, want %q", got, customData)
		}
	})

	t.Run("PLUGIN_DATA wins over UserConfigDir", func(t *testing.T) {
		got, err := resolveDataDir(
			envMap(map[string]string{EnvPluginData: pluginData}),
			okDir(cfgBase),
			okDir(homeBase),
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != pluginData {
			t.Fatalf("got %q, want %q", got, pluginData)
		}
	})

	t.Run("UserConfigDir used when env unset", func(t *testing.T) {
		got, err := resolveDataDir(envMap(nil), okDir(cfgBase), okDir(homeBase))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := filepath.Join(cfgBase, DefaultDataDirName)
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("fallback to UserHomeDir when UserConfigDir fails", func(t *testing.T) {
		got, err := resolveDataDir(envMap(nil), errDir, okDir(homeBase))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := filepath.Join(homeBase, ".config", DefaultDataDirName)
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("error when all sources unavailable", func(t *testing.T) {
		if _, err := resolveDataDir(envMap(nil), errDir, errDir); err == nil {
			t.Fatal("expected error when no directory source is available")
		}
	})
}

func TestResolveModel(t *testing.T) {
	t.Parallel()

	cases := []struct {
		in   string
		want string
	}{
		{"", DefaultModel},
		{"   ", DefaultModel},
		{"kimi", "kimi-k3.1-pro-a"},
		{"KIMI3.1PRO", "kimi-k3.1-pro-a"},
		{"kimi-k3.1-pro", "kimi-k3.1-pro-a"},
		{"kimi-k3.1-pro-a", "kimi-k3.1-pro-a"},
		{"qwen", "qwen4-max"},
		{"QWEN4", "qwen4-max"},
		{"qwen4-max", "qwen4-max"},
		{"xing", "xing4.1-preview"},
		{"XING4.1", "xing4.1-preview"},
		{"flagship", "chat-flagship"},
		{"pro", "chat-pro"},
		{"flash", "chat-flash"},
		{"custom-model-v9", "custom-model-v9"},
	}

	for _, tc := range cases {
		if got := ResolveModel(tc.in); got != tc.want {
			t.Errorf("ResolveModel(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	cfg := &Config{DefaultModel: "kimi-k3.1-pro-a"}
	if got := cfg.ResolveModel(""); got != "kimi-k3.1-pro-a" {
		t.Errorf("cfg.ResolveModel(\"\") = %q, want kimi-k3.1-pro-a", got)
	}
}

func TestLoadClampsAndOverrides(t *testing.T) {
	t.Parallel()

	env := map[string]string{
		EnvDataDir:         filepath.Join("tmp", "data"),
		EnvBaseURL:         "https://example.invalid/sapi///",
		EnvAppVersion:      "3.2.0",
		EnvChannelKey:      "sk-testplaceholder0000",
		EnvDefaultModel:    "kimi",
		EnvMaxConcurrency:  "99",
		EnvMinIntervalMs:   "100",
		EnvJitterMaxMs:     "-50",
		EnvInferTimeoutSec: "240",
		EnvBizTimeoutSec:   "20",
	}

	cfg, err := loadFromEnv(
		func(k string) string { return env[k] },
		func() (string, error) { return "", errors.New("unused") },
		func() (string, error) { return "", errors.New("unused") },
	)
	if err != nil {
		t.Fatalf("loadFromEnv failed: %v", err)
	}

	if cfg.BaseURL != "https://example.invalid/sapi" {
		t.Errorf("BaseURL = %q, want trimmed URL", cfg.BaseURL)
	}
	if cfg.AppVersion != "3.2.0" {
		t.Errorf("AppVersion = %q, want 3.2.0", cfg.AppVersion)
	}
	if cfg.ChannelKey != "sk-testplaceholder0000" {
		t.Errorf("ChannelKey = %q", cfg.ChannelKey)
	}
	if cfg.DefaultModel != "kimi-k3.1-pro-a" {
		t.Errorf("DefaultModel = %q, want kimi-k3.1-pro-a", cfg.DefaultModel)
	}
	if cfg.MaxConcurrency != MaxConcurrencyCeiling {
		t.Errorf("MaxConcurrency = %d, want ceiling %d", cfg.MaxConcurrency, MaxConcurrencyCeiling)
	}
	if cfg.MinInterval != MinIntervalFloor {
		t.Errorf("MinInterval = %v, want floor %v", cfg.MinInterval, MinIntervalFloor)
	}
	if cfg.JitterMax != 0 {
		t.Errorf("JitterMax = %v, want 0", cfg.JitterMax)
	}
	if cfg.InferTimeout != 240*time.Second {
		t.Errorf("InferTimeout = %v, want 240s", cfg.InferTimeout)
	}
	if cfg.BusinessTimeout != 20*time.Second {
		t.Errorf("BusinessTimeout = %v, want 20s", cfg.BusinessTimeout)
	}
}

func TestLoadLowConcurrencyAndDefaults(t *testing.T) {
	t.Parallel()

	env := map[string]string{
		EnvDataDir:        filepath.Join("tmp", "data"),
		EnvMaxConcurrency: "0",
	}
	cfg, err := loadFromEnv(
		func(k string) string { return env[k] },
		func() (string, error) { return "", errors.New("unused") },
		func() (string, error) { return "", errors.New("unused") },
	)
	if err != nil {
		t.Fatalf("loadFromEnv failed: %v", err)
	}
	if cfg.MaxConcurrency != DefaultMaxConcurrency {
		t.Errorf("MaxConcurrency = %d, want %d", cfg.MaxConcurrency, DefaultMaxConcurrency)
	}
	if cfg.MinInterval != DefaultMinInterval {
		t.Errorf("MinInterval = %v, want %v", cfg.MinInterval, DefaultMinInterval)
	}
	if cfg.JitterMax != DefaultJitterMax {
		t.Errorf("JitterMax = %v, want %v", cfg.JitterMax, DefaultJitterMax)
	}
	if cfg.DefaultModel != DefaultModel {
		t.Errorf("DefaultModel = %q, want %q", cfg.DefaultModel, DefaultModel)
	}
}

func TestDefaultModelCatalogReturnsCopy(t *testing.T) {
	t.Parallel()

	cat1 := DefaultModelCatalog()
	if len(cat1) < 6 {
		t.Fatalf("expected at least 6 built-in models, got %d", len(cat1))
	}
	cat1[0].ID = "mutated"

	cat2 := DefaultModelCatalog()
	if cat2[0].ID == "mutated" {
		t.Fatal("DefaultModelCatalog returned shared backing slice")
	}
}

func TestLoadTaskTimeoutAndAllowedWorkspaces(t *testing.T) {
	t.Parallel()

	sep := string(os.PathListSeparator)
	dirA := filepath.Join(t.TempDir(), "ws-a")
	dirB := filepath.Join(t.TempDir(), "ws-b")

	t.Run("default task timeout and path list separator", func(t *testing.T) {
		env := map[string]string{
			EnvDataDir:           filepath.Join("tmp", "data"),
			EnvAllowedWorkspaces: dirA + sep + " " + dirB + sep + dirA,
		}
		cfg, err := loadFromEnv(
			func(k string) string { return env[k] },
			func() (string, error) { return "", errors.New("unused") },
			func() (string, error) { return "", errors.New("unused") },
		)
		if err != nil {
			t.Fatalf("loadFromEnv failed: %v", err)
		}
		if cfg.TaskTimeout != DefaultTaskTimeout {
			t.Errorf("TaskTimeout = %v, want %v", cfg.TaskTimeout, DefaultTaskTimeout)
		}
		if len(cfg.AllowedWorkspaces) != 2 || cfg.AllowedWorkspaces[0] != filepath.Clean(dirA) || cfg.AllowedWorkspaces[1] != filepath.Clean(dirB) {
			t.Errorf("AllowedWorkspaces = %v, want [%s %s]", cfg.AllowedWorkspaces, dirA, dirB)
		}
	})

	t.Run("task timeout clamps to [10s, 600s]", func(t *testing.T) {
		for _, tc := range []struct {
			raw  string
			want time.Duration
		}{
			{"3", MinTaskTimeout},
			{"90", 90 * time.Second},
			{"9999", MaxTaskTimeout},
		} {
			env := map[string]string{
				EnvDataDir:        filepath.Join("tmp", "data"),
				EnvTaskTimeoutSec: tc.raw,
			}
			cfg, err := loadFromEnv(
				func(k string) string { return env[k] },
				func() (string, error) { return "", errors.New("unused") },
				func() (string, error) { return "", errors.New("unused") },
			)
			if err != nil {
				t.Fatalf("raw=%q failed: %v", tc.raw, err)
			}
			if cfg.TaskTimeout != tc.want {
				t.Errorf("raw=%q TaskTimeout = %v, want %v", tc.raw, cfg.TaskTimeout, tc.want)
			}
		}

		cfg := &Config{TaskTimeout: 120 * time.Second}
		if got := cfg.ResolveTaskTimeout(0); got != 120*time.Second {
			t.Errorf("ResolveTaskTimeout(0) = %v, want 120s", got)
		}
		if got := cfg.ResolveTaskTimeout(5); got != MinTaskTimeout {
			t.Errorf("ResolveTaskTimeout(5) = %v, want %v", got, MinTaskTimeout)
		}
		if got := cfg.ResolveTaskTimeout(900); got != MaxTaskTimeout {
			t.Errorf("ResolveTaskTimeout(900) = %v, want %v", got, MaxTaskTimeout)
		}
	})

	t.Run("comma compatibility without breaking existing comma dir", func(t *testing.T) {
		// Non-existent comma-separated pair splits into two entries.
		got := parseAllowedWorkspaces(dirA + "," + dirB)
		if len(got) != 2 || got[0] != filepath.Clean(dirA) || got[1] != filepath.Clean(dirB) {
			t.Errorf("comma-split = %v, want 2 entries", got)
		}

		// Existing single directory containing a comma in its name is preserved intact.
		commaDir := filepath.Join(t.TempDir(), "proj,v2")
		if err := os.MkdirAll(commaDir, 0o755); err != nil {
			t.Fatal(err)
		}
		gotSingle := parseAllowedWorkspaces(commaDir)
		if len(gotSingle) != 1 || gotSingle[0] != filepath.Clean(commaDir) {
			t.Errorf("existing comma dir = %v, want [%s]", gotSingle, commaDir)
		}
	})
}

func TestLoadExecAllowlistAndTimeout(t *testing.T) {
	t.Parallel()

	t.Run("default exec allowlist returns copy with expected tools", func(t *testing.T) {
		def1 := DefaultExecAllowlist()
		if len(def1) != 16 {
			t.Fatalf("DefaultExecAllowlist len = %d, want 16 (%v)", len(def1), def1)
		}
		def1[0] = "mutated"
		def2 := DefaultExecAllowlist()
		if def2[0] == "mutated" {
			t.Fatal("DefaultExecAllowlist returned shared backing slice")
		}
	})

	t.Run("default exec timeout and empty allowlist fallback", func(t *testing.T) {
		env := map[string]string{
			EnvDataDir: filepath.Join("tmp", "data"),
		}
		cfg, err := loadFromEnv(
			func(k string) string { return env[k] },
			func() (string, error) { return "", errors.New("unused") },
			func() (string, error) { return "", errors.New("unused") },
		)
		if err != nil {
			t.Fatalf("loadFromEnv failed: %v", err)
		}
		if cfg.ExecTimeout != DefaultExecTimeout {
			t.Errorf("ExecTimeout = %v, want %v", cfg.ExecTimeout, DefaultExecTimeout)
		}
		if len(cfg.ExecAllowlist) != 0 {
			t.Errorf("ExecAllowlist = %v, want empty when unset", cfg.ExecAllowlist)
		}
		if eff := cfg.EffectiveExecAllowlist(); len(eff) != 16 {
			t.Errorf("EffectiveExecAllowlist len = %d, want 16", len(eff))
		}
	})

	t.Run("custom allowlist parsed and deduplicated; timeout clamped to [5s, 120s]", func(t *testing.T) {
		for _, tc := range []struct {
			raw  string
			want time.Duration
		}{
			{"1", MinExecTimeout},
			{"45", 45 * time.Second},
			{"999", MaxExecTimeout},
		} {
			env := map[string]string{
				EnvDataDir:        filepath.Join("tmp", "data"),
				EnvExecAllowlist:  " Go, git , GO, pytest, ",
				EnvExecTimeoutSec: tc.raw,
			}
			cfg, err := loadFromEnv(
				func(k string) string { return env[k] },
				func() (string, error) { return "", errors.New("unused") },
				func() (string, error) { return "", errors.New("unused") },
			)
			if err != nil {
				t.Fatalf("raw=%q failed: %v", tc.raw, err)
			}
			if cfg.ExecTimeout != tc.want {
				t.Errorf("raw=%q ExecTimeout = %v, want %v", tc.raw, cfg.ExecTimeout, tc.want)
			}
			if len(cfg.ExecAllowlist) != 3 || cfg.ExecAllowlist[0] != "go" || cfg.ExecAllowlist[1] != "git" || cfg.ExecAllowlist[2] != "pytest" {
				t.Errorf("ExecAllowlist = %v, want [go git pytest]", cfg.ExecAllowlist)
			}
			eff := cfg.EffectiveExecAllowlist()
			if len(eff) != 3 || eff[0] != "go" {
				t.Errorf("EffectiveExecAllowlist = %v, want [go git pytest]", eff)
			}
		}
	})

	t.Run("invalid exec timeout env returns error", func(t *testing.T) {
		env := map[string]string{
			EnvDataDir:        filepath.Join("tmp", "data"),
			EnvExecTimeoutSec: "abc",
		}
		if _, err := loadFromEnv(
			func(k string) string { return env[k] },
			func() (string, error) { return "", errors.New("unused") },
			func() (string, error) { return "", errors.New("unused") },
		); err == nil {
			t.Fatal("expected error for invalid AGY_TELEAGENT_EXEC_TIMEOUT_SEC")
		}
	})
}
