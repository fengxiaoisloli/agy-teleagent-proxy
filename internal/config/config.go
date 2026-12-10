package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultBaseURL is the TeleAgent cloud API base URL.
	DefaultBaseURL = "https://agent.teleai.com.cn/superCowork/sapi"
	// DefaultAppVersion is the verified TeleAgent desktop version sent in X-App-Version and v1 signature.
	DefaultAppVersion = "3.1.1"
	// DefaultModel is the fallback model ID when no model is explicitly specified.
	DefaultModel = "qwen4-max"

	// DefaultMaxConcurrency is the conservative default parallel request limit.
	DefaultMaxConcurrency = 1
	// MaxConcurrencyCeiling is the hard safety ceiling for concurrent requests.
	MaxConcurrencyCeiling = 2

	// DefaultMinInterval is the default minimum delay between outbound requests.
	DefaultMinInterval = 1200 * time.Millisecond
	// MinIntervalFloor is the hard safety floor for minimum request spacing.
	MinIntervalFloor = 500 * time.Millisecond
	// DefaultJitterMax is the default upper bound for random pacing jitter.
	DefaultJitterMax = 300 * time.Millisecond

	// DefaultInferTimeout is the default timeout for chat completion inference requests.
	DefaultInferTimeout = 180 * time.Second
	// DefaultBusinessTimeout is the default timeout for lightweight business API requests.
	DefaultBusinessTimeout = 15 * time.Second
	// DefaultTaskTimeout is the default overall deadline for a multi-turn subagent delegation.
	DefaultTaskTimeout = 480 * time.Second
	// MinTaskTimeout is the lower safety clamp for configurable subagent task timeouts.
	MinTaskTimeout = 10 * time.Second
	// MaxTaskTimeout is the upper safety clamp for configurable subagent task timeouts.
	MaxTaskTimeout = 600 * time.Second

	// DefaultExecTimeout is the default timeout for a single sandboxed command in teleagent_exec.
	DefaultExecTimeout = 60 * time.Second
	// MinExecTimeout is the lower safety clamp for configurable per-command execution timeouts.
	MinExecTimeout = 5 * time.Second
	// MaxExecTimeout is the upper safety clamp for configurable per-command execution timeouts.
	MaxExecTimeout = 120 * time.Second

	// DefaultDataDirName is the subdirectory name under user config/home directories.
	DefaultDataDirName = "agy-teleagent-proxy"
)

const (
	EnvDataDir           = "AGY_TELEAGENT_DATA_DIR"
	EnvPluginData        = "PLUGIN_DATA"
	EnvBaseURL           = "AGY_TELEAGENT_BASE_URL"
	EnvAppVersion        = "AGY_TELEAGENT_APP_VERSION"
	EnvChannelKey        = "AGY_TELEAGENT_CHANNEL_KEY"
	EnvDefaultModel      = "AGY_TELEAGENT_DEFAULT_MODEL"
	EnvMaxConcurrency    = "AGY_TELEAGENT_MAX_CONCURRENCY"
	EnvMinIntervalMs     = "AGY_TELEAGENT_MIN_INTERVAL_MS"
	EnvJitterMaxMs       = "AGY_TELEAGENT_JITTER_MAX_MS"
	EnvInferTimeoutSec   = "AGY_TELEAGENT_INFER_TIMEOUT_SEC"
	EnvBizTimeoutSec     = "AGY_TELEAGENT_BUSINESS_TIMEOUT_SEC"
	EnvTaskTimeoutSec    = "AGY_TELEAGENT_TASK_TIMEOUT_SEC"
	EnvAllowedWorkspaces = "AGY_TELEAGENT_ALLOWED_WORKSPACES"
	EnvExecAllowlist     = "AGY_TELEAGENT_EXEC_ALLOWLIST"
	EnvExecTimeoutSec    = "AGY_TELEAGENT_EXEC_TIMEOUT_SEC"
)

// ModelSpec describes a verified static model entry from the TeleAgent catalog.
type ModelSpec struct {
	ID               string  `json:"id"`
	DisplayName      string  `json:"display_name"`
	Category         string  `json:"category"`
	ContextWindow    int     `json:"context_window"`
	MaxInput         int     `json:"max_input,omitempty"`
	MaxOutput        int     `json:"max_output"`
	ToolStream       bool    `json:"tool_stream"`
	CreditMultiplier float64 `json:"credit_multiplier"`
	LimitedTimeFree  bool    `json:"limited_time_free,omitempty"`
	IsDefault        bool    `json:"is_default,omitempty"`
	Description      string  `json:"description,omitempty"`
}

// Config holds runtime settings for the TeleAgent proxy.
type Config struct {
	DataDir           string
	BaseURL           string
	AppVersion        string
	ChannelKey        string
	DefaultModel      string
	MaxConcurrency    int
	MinInterval       time.Duration
	JitterMax         time.Duration
	InferTimeout      time.Duration
	BusinessTimeout   time.Duration
	TaskTimeout       time.Duration
	AllowedWorkspaces []string
	ExecAllowlist     []string
	ExecTimeout       time.Duration
}

var modelAliases = map[string]string{
	"kimi":            "kimi-k3.1-pro-a",
	"kimi3.1pro":      "kimi-k3.1-pro-a",
	"kimi-k3.1-pro":   "kimi-k3.1-pro-a",
	"kimi-k3.1-pro-a": "kimi-k3.1-pro-a",
	"qwen":            "qwen4-max",
	"qwen4":           "qwen4-max",
	"qwen4-max":       "qwen4-max",
	"xing":            "xing4.1-preview",
	"xing4.1":         "xing4.1-preview",
	"xing4.1-preview": "xing4.1-preview",
	"flagship":        "chat-flagship",
	"chat-flagship":   "chat-flagship",
	"pro":             "chat-pro",
	"chat-pro":        "chat-pro",
	"flash":           "chat-flash",
	"chat-flash":      "chat-flash",
}

var defaultModelCatalog = []ModelSpec{
	{
		ID:               "kimi-k3.1-pro-a",
		DisplayName:      "Kimi K3.1 Pro",
		Category:         "frontier",
		ContextWindow:    200000,
		MaxOutput:        65536,
		ToolStream:       true,
		CreditMultiplier: 4.3,
		Description:      "Kimi flagship model for complex reasoning and professional tasks",
	},
	{
		ID:               "qwen4-max",
		DisplayName:      "Qwen4-Max",
		Category:         "frontier",
		ContextWindow:    200000,
		MaxOutput:        65536,
		ToolStream:       true,
		CreditMultiplier: 2.1,
		Description:      "Qwen flagship model with strong coding and analytical capability",
	},
	{
		ID:               "xing4.1-preview",
		DisplayName:      "Xing4.1-Preview",
		Category:         "frontier",
		ContextWindow:    1024000,
		MaxInput:         896000,
		MaxOutput:        128000,
		ToolStream:       true,
		CreditMultiplier: 0,
		LimitedTimeFree:  true,
		Description:      "Long-context frontier model suited for large repositories and frontend code",
	},
	{
		ID:               "chat-pro",
		DisplayName:      "智能",
		Category:         "preset",
		ContextWindow:    400000,
		MaxInput:         400000,
		MaxOutput:        65536,
		ToolStream:       true,
		CreditMultiplier: 0.6,
		IsDefault:        true,
		Description:      "Balanced preset model",
	},
	{
		ID:               "chat-flagship",
		DisplayName:      "旗舰",
		Category:         "preset",
		ContextWindow:    400000,
		MaxInput:         400000,
		MaxOutput:        65536,
		ToolStream:       true,
		CreditMultiplier: 1.0,
		Description:      "High-capability preset model for coding and complex tasks",
	},
	{
		ID:               "chat-flash",
		DisplayName:      "极速",
		Category:         "preset",
		ContextWindow:    400000,
		MaxInput:         400000,
		MaxOutput:        65536,
		ToolStream:       true,
		CreditMultiplier: 0.2,
		Description:      "Fast preset model for lightweight Q&A and summarization",
	},
}

// DefaultModelCatalog returns a copy of the built-in static model catalog.
func DefaultModelCatalog() []ModelSpec {
	out := make([]ModelSpec, len(defaultModelCatalog))
	copy(out, defaultModelCatalog)
	return out
}

var defaultExecAllowlist = []string{
	"go",
	"gofmt",
	"npm",
	"npx",
	"pnpm",
	"yarn",
	"node",
	"python",
	"python3",
	"pytest",
	"cargo",
	"rustc",
	"mvn",
	"gradle",
	"dotnet",
	"git",
}

// DefaultExecAllowlist returns a copy of the built-in safe command allowlist for teleagent_exec.
func DefaultExecAllowlist() []string {
	out := make([]string, len(defaultExecAllowlist))
	copy(out, defaultExecAllowlist)
	return out
}

// ResolveDataDir resolves the plugin data directory according to priority:
// AGY_TELEAGENT_DATA_DIR > PLUGIN_DATA > UserConfigDir/agy-teleagent-proxy > UserHomeDir/.config/agy-teleagent-proxy.
func ResolveDataDir() (string, error) {
	return resolveDataDir(os.Getenv, os.UserConfigDir, os.UserHomeDir)
}

func resolveDataDir(
	getenv func(string) string,
	userConfigDir func() (string, error),
	userHomeDir func() (string, error),
) (string, error) {
	if v := strings.TrimSpace(getenv(EnvDataDir)); v != "" {
		return filepath.Clean(v), nil
	}
	if v := strings.TrimSpace(getenv(EnvPluginData)); v != "" {
		return filepath.Clean(v), nil
	}
	if dir, err := userConfigDir(); err == nil && strings.TrimSpace(dir) != "" {
		return filepath.Join(filepath.Clean(dir), DefaultDataDirName), nil
	}
	if home, err := userHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(filepath.Clean(home), ".config", DefaultDataDirName), nil
	}
	return "", fmt.Errorf("config: unable to determine data directory from env, UserConfigDir, or UserHomeDir")
}

// Load builds a Config from defaults and environment variable overrides with safety clamps enforced.
func Load() (*Config, error) {
	return loadFromEnv(os.Getenv, os.UserConfigDir, os.UserHomeDir)
}

func loadFromEnv(
	getenv func(string) string,
	userConfigDir func() (string, error),
	userHomeDir func() (string, error),
) (*Config, error) {
	dataDir, err := resolveDataDir(getenv, userConfigDir, userHomeDir)
	if err != nil {
		return nil, err
	}

	cfg := &Config{
		DataDir:         dataDir,
		BaseURL:         DefaultBaseURL,
		AppVersion:      DefaultAppVersion,
		ChannelKey:      strings.TrimSpace(getenv(EnvChannelKey)),
		DefaultModel:    DefaultModel,
		MaxConcurrency:  DefaultMaxConcurrency,
		MinInterval:     DefaultMinInterval,
		JitterMax:       DefaultJitterMax,
		InferTimeout:    DefaultInferTimeout,
		BusinessTimeout: DefaultBusinessTimeout,
		TaskTimeout:     DefaultTaskTimeout,
		ExecTimeout:     DefaultExecTimeout,
	}

	if v := strings.TrimSpace(getenv(EnvBaseURL)); v != "" {
		cfg.BaseURL = strings.TrimRight(v, "/")
	}
	if v := strings.TrimSpace(getenv(EnvAppVersion)); v != "" {
		cfg.AppVersion = v
	}
	if v := strings.TrimSpace(getenv(EnvDefaultModel)); v != "" {
		cfg.DefaultModel = ResolveModel(v)
	}
	if v := strings.TrimSpace(getenv(EnvMaxConcurrency)); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("config: invalid %s=%q: %w", EnvMaxConcurrency, v, err)
		}
		cfg.MaxConcurrency = n
	}
	if v := strings.TrimSpace(getenv(EnvMinIntervalMs)); v != "" {
		ms, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("config: invalid %s=%q: %w", EnvMinIntervalMs, v, err)
		}
		cfg.MinInterval = time.Duration(ms) * time.Millisecond
	}
	if v := strings.TrimSpace(getenv(EnvJitterMaxMs)); v != "" {
		ms, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("config: invalid %s=%q: %w", EnvJitterMaxMs, v, err)
		}
		cfg.JitterMax = time.Duration(ms) * time.Millisecond
	}
	if v := strings.TrimSpace(getenv(EnvInferTimeoutSec)); v != "" {
		sec, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("config: invalid %s=%q: %w", EnvInferTimeoutSec, v, err)
		}
		cfg.InferTimeout = time.Duration(sec) * time.Second
	}
	if v := strings.TrimSpace(getenv(EnvBizTimeoutSec)); v != "" {
		sec, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("config: invalid %s=%q: %w", EnvBizTimeoutSec, v, err)
		}
		cfg.BusinessTimeout = time.Duration(sec) * time.Second
	}
	if v := strings.TrimSpace(getenv(EnvTaskTimeoutSec)); v != "" {
		sec, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("config: invalid %s=%q: %w", EnvTaskTimeoutSec, v, err)
		}
		cfg.TaskTimeout = time.Duration(sec) * time.Second
	}
	if v := strings.TrimSpace(getenv(EnvAllowedWorkspaces)); v != "" {
		cfg.AllowedWorkspaces = parseAllowedWorkspaces(v)
	}
	if v := strings.TrimSpace(getenv(EnvExecAllowlist)); v != "" {
		cfg.ExecAllowlist = parseExecAllowlist(v)
	}
	if v := strings.TrimSpace(getenv(EnvExecTimeoutSec)); v != "" {
		sec, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("config: invalid %s=%q: %w", EnvExecTimeoutSec, v, err)
		}
		cfg.ExecTimeout = time.Duration(sec) * time.Second
	}

	cfg.Normalize()
	return cfg, nil
}

func parseAllowedWorkspaces(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	parts := filepath.SplitList(trimmed)
	// Convenience compatibility: if the value does not use the OS path list separator
	// and contains commas, split by comma only when the raw string itself does not refer
	// to an existing path on disk (avoiding breaking directory names containing commas).
	if len(parts) == 1 && !strings.ContainsRune(trimmed, os.PathListSeparator) && strings.ContainsRune(parts[0], ',') {
		if _, err := os.Stat(parts[0]); err != nil {
			parts = strings.Split(parts[0], ",")
		}
	}
	return normalizeWorkspaceList(parts)
}

func normalizeWorkspaceList(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		cleaned := strings.TrimSpace(entry)
		if cleaned == "" {
			continue
		}
		cleaned = filepath.Clean(cleaned)
		if _, dup := seen[cleaned]; dup {
			continue
		}
		seen[cleaned] = struct{}{}
		out = append(out, cleaned)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func parseExecAllowlist(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	return normalizeExecAllowlist(strings.Split(trimmed, ","))
}

func normalizeExecAllowlist(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		cleaned := strings.ToLower(strings.TrimSpace(entry))
		if cleaned == "" {
			continue
		}
		if _, dup := seen[cleaned]; dup {
			continue
		}
		seen[cleaned] = struct{}{}
		out = append(out, cleaned)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// Normalize enforces safety boundaries and sane defaults on a Config in place.
func (c *Config) Normalize() {
	if c == nil {
		return
	}
	c.BaseURL = strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	if c.BaseURL == "" {
		c.BaseURL = DefaultBaseURL
	}
	c.AppVersion = strings.TrimSpace(c.AppVersion)
	if c.AppVersion == "" {
		c.AppVersion = DefaultAppVersion
	}
	c.ChannelKey = strings.TrimSpace(c.ChannelKey)
	c.DefaultModel = ResolveModel(c.DefaultModel)

	if c.MaxConcurrency < 1 {
		c.MaxConcurrency = DefaultMaxConcurrency
	} else if c.MaxConcurrency > MaxConcurrencyCeiling {
		c.MaxConcurrency = MaxConcurrencyCeiling
	}

	if c.MinInterval < MinIntervalFloor {
		c.MinInterval = MinIntervalFloor
	}
	if c.JitterMax < 0 {
		c.JitterMax = 0
	}
	if c.InferTimeout <= 0 {
		c.InferTimeout = DefaultInferTimeout
	}
	if c.BusinessTimeout <= 0 {
		c.BusinessTimeout = DefaultBusinessTimeout
	}
	if c.TaskTimeout <= 0 {
		c.TaskTimeout = DefaultTaskTimeout
	} else {
		c.TaskTimeout = ClampTaskTimeout(c.TaskTimeout)
	}
	c.AllowedWorkspaces = normalizeWorkspaceList(c.AllowedWorkspaces)
	c.ExecAllowlist = normalizeExecAllowlist(c.ExecAllowlist)
	if c.ExecTimeout <= 0 {
		c.ExecTimeout = DefaultExecTimeout
	} else {
		c.ExecTimeout = ClampExecTimeout(c.ExecTimeout)
	}
}

// ClampExecTimeout bounds d to the safe [MinExecTimeout, MaxExecTimeout] window.
func ClampExecTimeout(d time.Duration) time.Duration {
	if d < MinExecTimeout {
		return MinExecTimeout
	}
	if d > MaxExecTimeout {
		return MaxExecTimeout
	}
	return d
}

// EffectiveExecAllowlist returns a copy of Config.ExecAllowlist if configured,
// or DefaultExecAllowlist() when empty.
func (c *Config) EffectiveExecAllowlist() []string {
	if c != nil && len(c.ExecAllowlist) > 0 {
		out := make([]string, len(c.ExecAllowlist))
		copy(out, c.ExecAllowlist)
		return out
	}
	return DefaultExecAllowlist()
}

// ClampTaskTimeout bounds d to the safe [MinTaskTimeout, MaxTaskTimeout] window.
func ClampTaskTimeout(d time.Duration) time.Duration {
	if d < MinTaskTimeout {
		return MinTaskTimeout
	}
	if d > MaxTaskTimeout {
		return MaxTaskTimeout
	}
	return d
}

// ResolveTaskTimeout resolves an optional per-call timeout_sec against Config.TaskTimeout,
// enforcing the [MinTaskTimeout, MaxTaskTimeout] safety range.
func (c *Config) ResolveTaskTimeout(requestedSec int) time.Duration {
	if requestedSec > 0 {
		return ClampTaskTimeout(time.Duration(requestedSec) * time.Second)
	}
	if c != nil && c.TaskTimeout > 0 {
		return ClampTaskTimeout(c.TaskTimeout)
	}
	return DefaultTaskTimeout
}

// ResolveModel maps short aliases to canonical TeleAgent model IDs.
// Non-empty unknown model names are passed through unchanged; empty falls back to DefaultModel.
func ResolveModel(input string) string {
	return resolveModelWithFallback(input, DefaultModel)
}

// ResolveModel maps short aliases using this Config's DefaultModel as fallback.
func (c *Config) ResolveModel(input string) string {
	fallback := DefaultModel
	if c != nil && strings.TrimSpace(c.DefaultModel) != "" {
		fallback = c.DefaultModel
	}
	return resolveModelWithFallback(input, fallback)
}

func resolveModelWithFallback(input, fallback string) string {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		if f := strings.TrimSpace(fallback); f != "" {
			if mapped, ok := modelAliases[strings.ToLower(f)]; ok {
				return mapped
			}
			return f
		}
		return DefaultModel
	}
	if mapped, ok := modelAliases[strings.ToLower(trimmed)]; ok {
		return mapped
	}
	return trimmed
}
