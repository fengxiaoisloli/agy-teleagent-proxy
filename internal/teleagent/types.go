package teleagent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	CodeClockSkew          = 40103
	CodeMissingToken       = 40112
	CodeTokenExpired       = 40114
	CodeSessionNotFound    = 40115
	CodeAbsoluteExpired    = 40116
	CodePermissionDenied   = 5014
	CodeRateLimited        = 42901
	CodeServiceUnavailable = 50005

	TokenRefreshTimeout = 10 * time.Second
	AutoRefreshWindow   = 24 * time.Hour
)

var (
	// ErrNotAuthenticated indicates no valid token is configured in auth.json.
	ErrNotAuthenticated = errors.New("teleagent: not authenticated")
	// ErrMissingChannelKey indicates neither AGY_TELEAGENT_CHANNEL_KEY nor auth.json channel_key is configured.
	ErrMissingChannelKey = errors.New("teleagent: channel_key is not configured")
	// ErrReloginRequired indicates the session was revoked (40115) or reached its 90-day absolute expiry (40116).
	ErrReloginRequired = errors.New("teleagent: session expired or revoked; re-login required")
	// ErrTokenExpired indicates the access token expired (40114).
	ErrTokenExpired = errors.New("teleagent: access token expired")
	// ErrClockSkew indicates local system clock drift exceeded gateway tolerance (40103).
	ErrClockSkew = errors.New("teleagent: system clock skew too large; please sync system time")
	// ErrPermissionDenied indicates the account lacks permission for the requested resource (HTTP 402 / code 5014).
	ErrPermissionDenied = errors.New("teleagent: permission denied")
	// ErrRateLimited indicates upstream rate limiting (HTTP 429 / code 42901).
	ErrRateLimited = errors.New("teleagent: rate limited by upstream")
	// ErrUpstreamUnavailable indicates transient upstream dependency outage (HTTP 503 / code 50005).
	ErrUpstreamUnavailable = errors.New("teleagent: upstream service temporarily unavailable")
	// ErrIncompleteStream indicates an SSE stream ended prematurely without a completion marker
	// or with incomplete/malformed tool call payloads.
	ErrIncompleteStream = errors.New("teleagent: SSE stream ended prematurely without completion marker")
	// ErrRedirectBlocked indicates an HTTP 3xx redirect was refused to prevent forwarding credentials.
	ErrRedirectBlocked = errors.New("teleagent: HTTP redirect blocked to protect credentials")
)

// APIError captures a sanitized TeleAgent HTTP or business error along with its category sentinel.
type APIError struct {
	HTTPStatus int
	Code       int
	Message    string
	Endpoint   string
	Tripped    bool
	Retryable  bool
	Category   error
}

func (e *APIError) Error() string {
	if e == nil {
		return "<nil>"
	}
	msg := e.Message
	if msg == "" {
		msg = "request failed"
	}
	if e.Code != 0 {
		return fmt.Sprintf("teleagent %s failed (http=%d code=%d): %s", e.Endpoint, e.HTTPStatus, e.Code, msg)
	}
	return fmt.Sprintf("teleagent %s failed (http=%d): %s", e.Endpoint, e.HTTPStatus, msg)
}

func (e *APIError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Category
}

// ChatMessage represents a message in the OpenAI-compatible Chat Completions protocol.
type ChatMessage struct {
	Role             string     `json:"role"`
	Content          string     `json:"content,omitempty"`
	ReasoningContent string     `json:"reasoning_content,omitempty"`
	Name             string     `json:"name,omitempty"`
	ToolCallID       string     `json:"tool_call_id,omitempty"`
	ToolCalls        []ToolCall `json:"tool_calls,omitempty"`
}

// ToolCall represents an OpenAI tool/function call emitted by a model.
type ToolCall struct {
	Index    *int             `json:"index,omitempty"`
	ID       string           `json:"id,omitempty"`
	Type     string           `json:"type,omitempty"`
	Function ToolCallFunction `json:"function"`
}

// ToolCallFunction carries the function name and serialized JSON arguments.
type ToolCallFunction struct {
	Name      string `json:"name,omitempty"`
	Arguments string `json:"arguments,omitempty"`
}

// ToolDefinition declares an OpenAI function tool made available to the model.
type ToolDefinition struct {
	Type     string          `json:"type"`
	Function ToolFunctionDef `json:"function"`
}

// ToolFunctionDef describes a callable function schema.
type ToolFunctionDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
}

// StreamDelta represents an incremental SSE update for optional live callbacks.
type StreamDelta struct {
	Content          string
	ReasoningContent string
}

// ChatCompletionRequest is sent to POST /api/v1/chat/completions.
type ChatCompletionRequest struct {
	Model       string           `json:"model"`
	Messages    []ChatMessage    `json:"messages"`
	Tools       []ToolDefinition `json:"tools,omitempty"`
	ToolChoice  any              `json:"tool_choice,omitempty"`
	Stream      bool             `json:"stream"`
	Temperature *float64         `json:"temperature,omitempty"`
	TopP        *float64         `json:"top_p,omitempty"`
	MaxTokens   int              `json:"max_tokens,omitempty"`
	Stop        []string         `json:"stop,omitempty"`

	// OnDelta is an optional client-side callback invoked during SSE streaming. Never serialized.
	OnDelta func(StreamDelta) `json:"-"`
}

// Usage reports token usage returned by the inference gateway.
type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

// ChatCompletionResult is the normalized result of either a streaming or non-streaming completion.
type ChatCompletionResult struct {
	ID               string     `json:"id,omitempty"`
	Model            string     `json:"model,omitempty"`
	Created          int64      `json:"created,omitempty"`
	Content          string     `json:"content,omitempty"`
	ReasoningContent string     `json:"reasoning_content,omitempty"`
	ToolCalls        []ToolCall `json:"tool_calls,omitempty"`
	FinishReason     string     `json:"finish_reason,omitempty"`
	Usage            *Usage     `json:"usage,omitempty"`
}

// UserInfo holds basic account identity from GET /cowork/user_info.
type UserInfo struct {
	AccountID   string `json:"account_id"`
	AccountName string `json:"account_name"`
	Avatar      string `json:"avatar,omitempty"`
	Phone       string `json:"phone,omitempty"`
}

// flexFloat64 unmarshals a JSON number, a numeric JSON string (e.g. "2500",
// "12.5", "3.0"), an empty string, or null into a float64. Empty strings and
// null decode to 0; any other non-numeric string yields a descriptive error.
// It exists because upstream business APIs sometimes serialize numeric fields
// as strings (type drift).
type flexFloat64 float64

func (f *flexFloat64) UnmarshalJSON(data []byte) error {
	raw, err := parseFlexNumber(data)
	if err != nil {
		return err
	}
	if raw == "" {
		*f = 0
		return nil
	}
	n, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return fmt.Errorf("teleagent: invalid numeric value %q: %w", raw, err)
	}
	if math.IsNaN(n) || math.IsInf(n, 0) {
		return fmt.Errorf("teleagent: invalid numeric value %q: out of range", raw)
	}
	*f = flexFloat64(n)
	return nil
}

// flexInt is the integer counterpart of flexFloat64. Pure integer tokens are parsed
// directly with strconv.ParseInt to preserve full integer precision; decimal or scientific
// tokens (e.g. "3.0", "1e3") are accepted only when they represent an exact integral value
// within the platform int range, while fractional or out-of-range values return an error.
type flexInt int

func (i *flexInt) UnmarshalJSON(data []byte) error {
	raw, err := parseFlexNumber(data)
	if err != nil {
		return err
	}
	if raw == "" {
		*i = 0
		return nil
	}
	if !strings.ContainsAny(raw, ".eE") {
		n, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil {
			return fmt.Errorf("teleagent: invalid integer value %q: %w", raw, parseErr)
		}
		if n < int64(math.MinInt) || n > int64(math.MaxInt) {
			return fmt.Errorf("teleagent: invalid integer value %q: out of int range", raw)
		}
		*i = flexInt(int(n))
		return nil
	}
	n, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return fmt.Errorf("teleagent: invalid integer value %q: %w", raw, err)
	}
	if math.IsNaN(n) || math.IsInf(n, 0) {
		return fmt.Errorf("teleagent: invalid integer value %q: out of range", raw)
	}
	if math.Trunc(n) != n {
		return fmt.Errorf("teleagent: invalid integer value %q: fractional value not allowed", raw)
	}
	if strconv.IntSize == 64 {
		// float64(math.MaxInt64) rounds up to 2^63, which overflows int64 if converted directly.
		const minInt64Float = -9223372036854775808.0 // -2^63 (exact in IEEE-754 float64)
		const maxInt64Bound = 9223372036854775808.0  // +2^63 (exact in IEEE-754 float64, exclusive)
		if n < minInt64Float || n >= maxInt64Bound {
			return fmt.Errorf("teleagent: invalid integer value %q: out of int range", raw)
		}
	} else {
		if n < float64(math.MinInt) || n > float64(math.MaxInt) {
			return fmt.Errorf("teleagent: invalid integer value %q: out of int range", raw)
		}
	}
	*i = flexInt(int(n))
	return nil
}

// parseFlexNumber normalizes a raw JSON token to a plain numeric string.
// JSON strings are unquoted and trimmed; "" and null yield ""; non-scalar
// tokens (objects, arrays, booleans) are rejected.
func parseFlexNumber(data []byte) (string, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return "", nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return "", fmt.Errorf("teleagent: invalid numeric string: %w", err)
		}
		return strings.TrimSpace(s), nil
	}
	switch trimmed[0] {
	case '-', '+', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return string(trimmed), nil
	default:
		return "", fmt.Errorf("teleagent: cannot unmarshal %s into a number", trimmed)
	}
}

// ActivityQuota represents a promotional or plan credit bucket in userCenter.
type ActivityQuota struct {
	Name       string  `json:"name"`
	Balance    float64 `json:"balance"`
	ExpireDays int     `json:"expire_days,omitempty"`
}

// UnmarshalJSON tolerates string-form numbers and camelCase field names.
func (a *ActivityQuota) UnmarshalJSON(data []byte) error {
	var raw struct {
		Name            string      `json:"name"`
		Balance         flexFloat64 `json:"balance"`
		ExpireDays      flexInt     `json:"expire_days"`
		ExpireDaysCamel flexInt     `json:"expireDays"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	a.Name = raw.Name
	a.Balance = float64(raw.Balance)
	a.ExpireDays = int(raw.ExpireDays)
	if a.ExpireDays == 0 {
		a.ExpireDays = int(raw.ExpireDaysCamel)
	}
	return nil
}

// UserCenter holds points balance and entitlement metadata from GET /user/portal/companyStore/userCenter.
type UserCenter struct {
	CurrentPointsBalance float64         `json:"current_points_balance"`
	PlanDisplayName      string          `json:"plan_display_name,omitempty"`
	MaxConcurrentTasks   int             `json:"max_concurrent_tasks,omitempty"`
	Activities           []ActivityQuota `json:"activities,omitempty"`
	BenefitURL           string          `json:"benefit_url,omitempty"`
	ScoreURL             string          `json:"score_url,omitempty"`
}

// UnmarshalJSON tolerates string-form numbers (e.g. "current_points_balance":
// "2500") and both snake_case and camelCase field names in a single pass.
func (u *UserCenter) UnmarshalJSON(data []byte) error {
	var raw struct {
		CurrentPointsBalance      flexFloat64     `json:"current_points_balance"`
		CurrentPointsBalanceCamel flexFloat64     `json:"currentPointsBalance"`
		PointsBalance             flexFloat64     `json:"pointsBalance"`
		PlanDisplayName           string          `json:"plan_display_name"`
		PlanDisplayNameCamel      string          `json:"planDisplayName"`
		MaxConcurrentTasks        flexInt         `json:"max_concurrent_tasks"`
		MaxConcurrentTasksCamel   flexInt         `json:"maxConcurrentTasks"`
		Activities                []ActivityQuota `json:"activities"`
		BenefitURL                string          `json:"benefit_url"`
		BenefitURLCamel           string          `json:"benefitUrl"`
		ScoreURL                  string          `json:"score_url"`
		ScoreURLCamel             string          `json:"scoreUrl"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}

	u.CurrentPointsBalance = float64(raw.CurrentPointsBalance)
	if u.CurrentPointsBalance == 0 {
		u.CurrentPointsBalance = float64(raw.CurrentPointsBalanceCamel)
	}
	if u.CurrentPointsBalance == 0 {
		u.CurrentPointsBalance = float64(raw.PointsBalance)
	}
	u.PlanDisplayName = strings.TrimSpace(raw.PlanDisplayName)
	if u.PlanDisplayName == "" {
		u.PlanDisplayName = strings.TrimSpace(raw.PlanDisplayNameCamel)
	}
	u.MaxConcurrentTasks = int(raw.MaxConcurrentTasks)
	if u.MaxConcurrentTasks == 0 {
		u.MaxConcurrentTasks = int(raw.MaxConcurrentTasksCamel)
	}
	u.Activities = raw.Activities
	u.BenefitURL = strings.TrimSpace(raw.BenefitURL)
	if u.BenefitURL == "" {
		u.BenefitURL = strings.TrimSpace(raw.BenefitURLCamel)
	}
	u.ScoreURL = strings.TrimSpace(raw.ScoreURL)
	if u.ScoreURL == "" {
		u.ScoreURL = strings.TrimSpace(raw.ScoreURLCamel)
	}
	return nil
}

// ModelOption holds a single dynamic model entry from GET /api/v1/model-options.
type ModelOption struct {
	ID               string   `json:"model_id"`
	DisplayName      string   `json:"display_name,omitempty"`
	Category         string   `json:"category,omitempty"`
	ContextWindow    int      `json:"context_window,omitempty"`
	MaxInput         int      `json:"max_input,omitempty"`
	MaxOutput        int      `json:"max_output,omitempty"`
	ToolStream       bool     `json:"tool_stream,omitempty"`
	CreditMultiplier float64  `json:"credit_multiplier,omitempty"`
	LimitedTimeFree  bool     `json:"limited_time_free,omitempty"`
	IsDefault        bool     `json:"is_default,omitempty"`
	Tags             []string `json:"tags,omitempty"`
}
