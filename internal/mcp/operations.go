package mcp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/agentloop"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/auth"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/config"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/guard"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/teleagent"
)

const (
	// OfficialAuthURL is the official TeleAgent web login page URL.
	OfficialAuthURL = "https://agent.teleai.com.cn/superCowork/sapi/cowork/auth"
)

// Backend abstracts the TeleAgent client operations needed by the MCP server and CLI.
type Backend interface {
	ChatCompletions(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error)
	SyncState(ctx context.Context) (*auth.State, error)
	LoadCredentials() (*auth.Credentials, error)
	Guard() *guard.Guard
}

// LoginInput describes parameters for saving or updating TeleAgent credentials.
type LoginInput struct {
	TokenInput     string
	ChannelKey     string
	ScanAsarPath   string
	AutoDetectAsar bool
	ResetCircuit   bool
}

// LoginResult is a strictly redacted summary of a completed credential save.
type LoginResult struct {
	Saved                 bool      `json:"saved"`
	AccountName           string    `json:"account_name,omitempty"`
	AccountID             string    `json:"account_id,omitempty"`
	Tenant                string    `json:"tenant,omitempty"`
	TokenRedacted         string    `json:"token_redacted"`
	ExpiresAt             time.Time `json:"expires_at,omitzero"`
	ExpiresInDays         float64   `json:"expires_in_days,omitempty"`
	ChannelKeyConfigured  bool      `json:"channel_key_configured"`
	ChannelKeySource      string    `json:"channel_key_source,omitempty"`
	DeviceIDPrefix        string    `json:"device_id_prefix,omitempty"`
	CircuitReset          bool      `json:"circuit_reset"`
	AsarWarning           string    `json:"asar_warning,omitempty"`
	AuthFilePath          string    `json:"auth_file_path,omitempty"`
}

// StatusReport combines local auth, circuit, channel key, and optional remote quota diagnostics.
// It never contains plaintext secrets.
type StatusReport struct {
	Authenticated         bool                `json:"authenticated"`
	AccountName           string              `json:"account_name,omitempty"`
	Tenant                string              `json:"tenant,omitempty"`
	TokenRedacted         string              `json:"token_redacted,omitempty"`
	ChannelKeyConfigured  bool                `json:"channel_key_configured"`
	ExpiresAt             time.Time           `json:"expires_at,omitzero"`
	ExpiresInHours        float64             `json:"expires_in_hours,omitempty"`
	AbsoluteExpiresAt     time.Time           `json:"absolute_expires_at,omitzero"`
	AbsoluteExpiresInDays float64             `json:"absolute_expires_in_days,omitempty"`
	PointsBalance         float64             `json:"points_balance"`
	PointsUpdatedAt       time.Time           `json:"points_updated_at,omitzero"`
	PlanDisplayName       string              `json:"plan_display_name,omitempty"`
	MaxConcurrentTasks    int                 `json:"max_concurrent_tasks,omitempty"`
	Models                []auth.ModelSummary `json:"models,omitempty"`
	ModelsUpdatedAt       time.Time           `json:"models_updated_at,omitzero"`
	CircuitOpen           bool                `json:"circuit_open"`
	CircuitCode           int                 `json:"circuit_code,omitempty"`
	CircuitReason         string              `json:"circuit_reason,omitempty"`
	LastErrorCode         int                 `json:"last_error_code,omitempty"`
	LastRefreshError      string              `json:"last_refresh_error,omitempty"`
	RemoteRefreshed       bool                `json:"remote_refreshed"`
	RemoteError           string              `json:"remote_error,omitempty"`
	CheckedAt             time.Time           `json:"checked_at"`
	Guidance              string              `json:"guidance,omitempty"`
}

// FormatLoginGuidance returns the official login instructions when no token_input is provided.
func FormatLoginGuidance(cfg *config.Config) string {
	var b strings.Builder
	b.WriteString("### TeleAgent 登录指引\n\n")
	b.WriteString("1. **桌面端一键登录（免 F12，推荐）**：在本地终端运行 `agy-teleagent-mcp login --browser`（Windows 可加 `--auto-asar`），自动拉起独立临时浏览器小窗完成登录并捕获 `X-Token`，随后自动关窗并清理临时目录。\n")
	b.WriteString("2. **无头环境 / 手动导入**：在浏览器打开官方登录入口：\n")
	b.WriteString("   " + OfficialAuthURL + "\n")
	b.WriteString("   完成登录后复制完整的 `X-Token`（格式 `<tenant>:<JWT>`）或包含 `token=` 参数的回调链接（**注意：仅含 `?code=...` 的一次性授权码链接无法直接使用**）。\n")
	b.WriteString("3. **强烈建议优先在本地终端完成登录导入**，避免把明文 `X-Token` 直接作为 MCP 工具参数留在聊天记录或宿主日志中，也不留 shell 命令历史：\n")
	b.WriteString("   - Windows（先复制到剪贴板，通过剪贴板管道导入并自动只读提取通道 Key）：\n")
	b.WriteString("     `Get-Clipboard -Raw | agy-teleagent-mcp login --stdin --auto-asar`\n")
	b.WriteString("   - 通用交互式读入（Windows / Linux / macOS）：运行 `agy-teleagent-mcp login --stdin`，粘贴后 Windows 按 `Ctrl+Z` 回车、Linux/macOS 按 `Ctrl+D` 结束。\n")
	b.WriteString("4. 如尚未配置静态通道 Key，推荐通过环境变量 `AGY_TELEAGENT_CHANNEL_KEY` 或 `--auto-asar` / `--asar <app.asar路径>` 只读提取（不修改官方客户端文件）。\n")
	b.WriteString("5. 仅在不便操作本地终端时，才作为兜底调用 `teleagent_login` 传入 `token_input`（请留意该入参可能保留在对话上下文中）。\n\n")
	b.WriteString("> **防互踢与风控提示**：请勿在同一账号上于桌面客户端和本插件之间频繁重复登录/刷新，以免触发会话撤销（`40115`）。本插件会持久化固定设备指纹并自动保存至 `auth.json`（`0600` 权限）。\n")
	if cfg != nil && cfg.DataDir != "" {
		b.WriteString(fmt.Sprintf("\n当前数据目录：`%s`\n", cfg.DataDir))
	}
	return b.String()
}

// ExecuteLogin validates token input, preserves or initializes fixed device identity,
// optionally extracts channel key from app.asar, atomically persists auth.json, updates state.json,
// and optionally resets the circuit breaker.
func ExecuteLogin(cfg *config.Config, backend Backend, in LoginInput) (*LoginResult, error) {
	if cfg == nil || strings.TrimSpace(cfg.DataDir) == "" {
		return nil, fmt.Errorf("login: config with valid DataDir is required")
	}

	token, err := auth.ParseTokenInput(in.TokenInput)
	if err != nil {
		return nil, err
	}

	sessionID, err := auth.NewUUIDv4()
	if err != nil {
		return nil, fmt.Errorf("login: generate session_id: %w", err)
	}

	// Acquire the short data-directory auth.lock so login atomically advances
	// Version and SessionID without racing against concurrent refresh commits.
	lockCtx, lockCancel := context.WithTimeout(context.Background(), auth.DefaultLockStaleAfter)
	releaseAuthLock, lockErr := auth.AcquireFileLock(lockCtx, auth.AuthLockPath(cfg.DataDir), auth.DefaultLockStaleAfter)
	lockCancel()
	if lockErr != nil {
		return nil, fmt.Errorf("login: acquire auth lock: %w", lockErr)
	}

	// Start from a clean Credentials record so stale AbsoluteExpiresAt, LastRefreshedAt,
	// ExpiresAt, and prior account identity fields are never inherited across re-logins.
	// Only preserve stable device_id, install_id, and reusable channel_key if present.
	var existing *auth.Credentials
	if loaded, loadErr := auth.LoadCredentials(cfg.DataDir); loadErr == nil && loaded != nil {
		existing = loaded
	}
	nextVersion := int64(1)
	if existing != nil && existing.Version >= 1 {
		nextVersion = existing.Version + 1
	}
	creds := auth.Credentials{
		Token:     token,
		Version:   nextVersion,
		SessionID: sessionID,
	}
	if existing != nil {
		creds.DeviceID = existing.DeviceID
		creds.InstallID = existing.InstallID
		creds.ChannelKey = strings.TrimSpace(existing.ChannelKey)
	}

	if _, err := auth.EnsureDeviceIdentity(&creds); err != nil {
		releaseAuthLock()
		return nil, err
	}

	if claims, claimErr := auth.DecodeJWTClaims(token); claimErr == nil && claims != nil {
		creds.Tenant = claims.Tenant
		creds.AccountName = claims.AccountName
		creds.AccountID = claims.AccountID
		creds.ExpiresAt = claims.ExpiresAt
	}

	res := &LoginResult{
		Saved:          true,
		AccountName:    creds.AccountName,
		AccountID:      creds.AccountID,
		Tenant:         creds.Tenant,
		TokenRedacted:  auth.RedactToken(token),
		ExpiresAt:      creds.ExpiresAt,
		DeviceIDPrefix: shortPrefix(creds.DeviceID, 4),
		AuthFilePath:   auth.AuthFilePath(cfg.DataDir),
	}
	if !creds.ExpiresAt.IsZero() {
		res.ExpiresInDays = time.Until(creds.ExpiresAt).Hours() / 24.0
	}

	// Resolve static channel key: explicit > scan_asar_path > existing/env > optional Windows auto-probe.
	if ck := strings.TrimSpace(in.ChannelKey); ck != "" {
		creds.ChannelKey = ck
		res.ChannelKeySource = "provided"
	} else if asarPath := strings.TrimSpace(in.ScanAsarPath); asarPath != "" {
		key, scanErr := auth.ScanChannelKeyFromAsar(asarPath)
		if scanErr != nil {
			res.AsarWarning = auth.RedactText(fmt.Sprintf("failed to extract channel_key from app.asar: %v", scanErr))
		} else {
			creds.ChannelKey = key
			res.ChannelKeySource = "scan_asar"
		}
	} else if strings.TrimSpace(creds.ChannelKey) != "" {
		res.ChannelKeySource = "existing"
	} else if strings.TrimSpace(cfg.ChannelKey) != "" {
		res.ChannelKeySource = "env"
	} else if in.AutoDetectAsar {
		if key, foundPath, ok := ScanCommonWindowsAsar(); ok {
			creds.ChannelKey = key
			res.ChannelKeySource = "auto_asar:" + filepath.Base(filepath.Dir(filepath.Dir(foundPath)))
		}
	}

	res.ChannelKeyConfigured = strings.TrimSpace(creds.ChannelKey) != "" || strings.TrimSpace(cfg.ChannelKey) != ""

	if err := auth.SaveCredentials(cfg.DataDir, &creds); err != nil {
		releaseAuthLock()
		return nil, err
	}
	releaseAuthLock()

	// Reset persistent risk circuit breaker if requested.
	if in.ResetCircuit && backend != nil && backend.Guard() != nil {
		if err := backend.Guard().Reset(); err != nil {
			return nil, fmt.Errorf("login: credentials saved, but circuit reset failed: %w", err)
		}
		res.CircuitReset = true
	}

	// Refresh in-memory credentials on backend immediately.
	if backend != nil {
		_, _ = backend.LoadCredentials()
	}

	// Update non-sensitive state.json locally without making any outbound network calls.
	// Only carry over cached balance/plan/models when re-logging into the exact same account;
	// switching accounts or transitioning from unauthenticated wipes stale cached fields.
	var existingSt *auth.State
	if loadedSt, stErr := auth.LoadState(cfg.DataDir); stErr == nil && loadedSt != nil {
		existingSt = loadedSt
	}
	var st auth.State
	if isSameLoginAccount(existing, existingSt, &creds) {
		st = *existingSt
	}
	st.Authenticated = true
	st.Tenant = creds.Tenant
	st.AccountID = creds.AccountID
	st.AccountName = creds.AccountName
	st.ExpiresAt = creds.ExpiresAt
	st.AbsoluteExpiresAt = creds.AbsoluteExpiresAt
	st.LastErrorCode = 0
	st.LastRefreshError = ""
	if backend != nil && backend.Guard() != nil {
		cs := backend.Guard().Status()
		st.CircuitOpen = cs.Open
		st.CircuitCode = cs.Code
		st.CircuitReason = cs.Reason
	} else if res.CircuitReset {
		st.CircuitOpen = false
		st.CircuitCode = 0
		st.CircuitReason = ""
	}
	if len(st.Models) == 0 {
		st.Models = defaultModelSummaries()
	}
	st.LastCheckedAt = time.Now().UTC()
	_ = auth.SaveState(cfg.DataDir, &st)

	return res, nil
}

func isSameLoginAccount(prevCreds *auth.Credentials, prevState *auth.State, nextCreds *auth.Credentials) bool {
	if prevCreds == nil || prevState == nil || !prevState.Authenticated || nextCreds == nil {
		return false
	}
	prevTenant := strings.TrimSpace(prevCreds.Tenant)
	nextTenant := strings.TrimSpace(nextCreds.Tenant)
	if !strings.EqualFold(prevTenant, nextTenant) {
		return false
	}

	prevID := strings.TrimSpace(prevCreds.AccountID)
	nextID := strings.TrimSpace(nextCreds.AccountID)
	if prevID != nextID {
		return false
	}

	prevName := strings.TrimSpace(prevCreds.AccountName)
	if prevName == "" {
		prevName = strings.TrimSpace(prevState.AccountName)
	}
	nextName := strings.TrimSpace(nextCreds.AccountName)
	if prevName != nextName {
		return false
	}

	// Require at least one concrete account identifier to confirm identity continuity.
	return nextID != "" || nextName != ""
}

// FormatLoginResult formats a strictly redacted Markdown confirmation after saving credentials.
func FormatLoginResult(res *LoginResult) string {
	var b strings.Builder
	b.WriteString("### TeleAgent 凭据已保存\n\n")
	if res.AccountName != "" {
		b.WriteString(fmt.Sprintf("- **账号**：`%s`\n", res.AccountName))
	}
	if res.Tenant != "" {
		b.WriteString(fmt.Sprintf("- **租户 (Tenant)**：`%s`\n", res.Tenant))
	}
	b.WriteString(fmt.Sprintf("- **Token（已脱敏）**：`%s`\n", res.TokenRedacted))
	if !res.ExpiresAt.IsZero() {
		b.WriteString(fmt.Sprintf("- **Token 有效期至**：`%s`（剩余约 `%.1f` 天）\n", res.ExpiresAt.UTC().Format(time.RFC3339), res.ExpiresInDays))
	}
	b.WriteString(fmt.Sprintf("- **固定设备指纹**：已就绪（前缀 `%s...`）\n", res.DeviceIDPrefix))
	if res.ChannelKeyConfigured {
		src := res.ChannelKeySource
		if src == "" {
			src = "configured"
		}
		b.WriteString(fmt.Sprintf("- **静态通道 Key**：已配置（来源：`%s`）\n", src))
	} else {
		b.WriteString("- **静态通道 Key**：**未配置**（调用推理前需通过 `AGY_TELEAGENT_CHANNEL_KEY`、`channel_key` 或 `scan_asar_path` 配置）\n")
	}
	if res.CircuitReset {
		b.WriteString("- **熔断器状态**：已重置为正常（Closed）\n")
	}
	if res.AsarWarning != "" {
		b.WriteString(fmt.Sprintf("\n> 提示：%s\n", res.AsarWarning))
	}
	return b.String()
}

// CollectStatus gathers local credential, circuit, and cached state diagnostics,
// optionally refreshing remote account/points/models when authenticated and circuit is closed.
func CollectStatus(ctx context.Context, cfg *config.Config, backend Backend, refreshRemote bool) *StatusReport {
	now := time.Now().UTC()
	report := &StatusReport{
		CheckedAt: now,
	}

	if backend != nil && backend.Guard() != nil {
		cs := backend.Guard().Status()
		report.CircuitOpen = cs.Open
		report.CircuitCode = cs.Code
		report.CircuitReason = auth.RedactText(cs.Reason)
	}

	creds, credErr := auth.LoadCredentials(cfg.DataDir)
	hasAuth := credErr == nil && creds != nil && strings.TrimSpace(creds.Token) != ""
	if hasAuth {
		report.Authenticated = true
		report.AccountName = creds.AccountName
		report.Tenant = creds.Tenant
		report.TokenRedacted = auth.RedactToken(creds.Token)
		report.ExpiresAt = creds.ExpiresAt
		report.AbsoluteExpiresAt = creds.AbsoluteExpiresAt
		report.ChannelKeyConfigured = strings.TrimSpace(creds.ChannelKey) != "" || strings.TrimSpace(cfg.ChannelKey) != ""

		if report.ExpiresAt.IsZero() {
			if claims, err := auth.DecodeJWTClaims(creds.Token); err == nil && !claims.ExpiresAt.IsZero() {
				report.ExpiresAt = claims.ExpiresAt
			}
		}
	} else {
		report.ChannelKeyConfigured = strings.TrimSpace(cfg.ChannelKey) != ""
	}

	// Pre-populate cached points/models from local state.json if present and matching the active account.
	if cached, stErr := auth.LoadState(cfg.DataDir); stErr == nil && cached != nil {
		sameAccount := !hasAuth || isStateMatchingCredentials(cached, creds)
		if sameAccount {
			if report.AccountName == "" {
				report.AccountName = cached.AccountName
			}
			if report.Tenant == "" {
				report.Tenant = cached.Tenant
			}
			report.PointsBalance = cached.PointsBalance
			report.PointsUpdatedAt = cached.PointsUpdatedAt
			report.PlanDisplayName = cached.PlanDisplayName
			report.MaxConcurrentTasks = cached.MaxConcurrentTasks
			report.Models = cached.Models
			report.ModelsUpdatedAt = cached.ModelsUpdatedAt
			report.LastErrorCode = cached.LastErrorCode
			report.LastRefreshError = auth.RedactText(cached.LastRefreshError)
		}
	}

	// Never contact upstream if unauthenticated or if the risk circuit breaker is open.
	if !report.Authenticated {
		if len(report.Models) == 0 {
			report.Models = defaultModelSummaries()
		}
		report.Guidance = "当前尚未登录。请调用 `teleagent_login` 或运行 `agy-teleagent-mcp login` 获取官方登录指引并保存 X-Token。"
		return report
	}

	if report.CircuitOpen {
		if len(report.Models) == 0 {
			report.Models = defaultModelSummaries()
		}
		report.Guidance = fmt.Sprintf("风控熔断器已打开（code=%d），已自动阻断所有外发请求。请排查原因后重新登录或执行 `agy-teleagent-mcp reset` 解除熔断。", report.CircuitCode)
		fillTimeCountdowns(report, now)
		return report
	}

	if refreshRemote && backend != nil {
		st, syncErr := backend.SyncState(ctx)
		if st != nil {
			if st.AccountName != "" {
				report.AccountName = st.AccountName
			}
			if !st.ExpiresAt.IsZero() {
				report.ExpiresAt = st.ExpiresAt
			}
			if !st.AbsoluteExpiresAt.IsZero() {
				report.AbsoluteExpiresAt = st.AbsoluteExpiresAt
			}
			report.PointsBalance = st.PointsBalance
			report.PointsUpdatedAt = st.PointsUpdatedAt
			report.PlanDisplayName = st.PlanDisplayName
			report.MaxConcurrentTasks = st.MaxConcurrentTasks
			if len(st.Models) > 0 {
				report.Models = st.Models
			}
			report.ModelsUpdatedAt = st.ModelsUpdatedAt
			report.CircuitOpen = st.CircuitOpen
			report.CircuitCode = st.CircuitCode
			report.CircuitReason = auth.RedactText(st.CircuitReason)
			report.LastErrorCode = st.LastErrorCode
			report.LastRefreshError = auth.RedactText(st.LastRefreshError)
		}
		if syncErr != nil {
			report.RemoteError = auth.RedactText(syncErr.Error())
			if report.LastRefreshError == "" {
				report.LastRefreshError = report.RemoteError
			}
		} else {
			report.RemoteRefreshed = true
		}
	}

	if len(report.Models) == 0 {
		report.Models = defaultModelSummaries()
	}
	fillTimeCountdowns(report, now)

	if !report.ChannelKeyConfigured {
		report.Guidance = "已登录但尚未配置静态通道 Key（channel_key）。请设置环境变量 AGY_TELEAGENT_CHANNEL_KEY 或使用 teleagent_login 配置。"
	}
	return report
}

func fillTimeCountdowns(r *StatusReport, now time.Time) {
	if !r.ExpiresAt.IsZero() {
		r.ExpiresInHours = r.ExpiresAt.Sub(now).Hours()
	}
	if !r.AbsoluteExpiresAt.IsZero() {
		r.AbsoluteExpiresInDays = r.AbsoluteExpiresAt.Sub(now).Hours() / 24.0
	}
}

// FormatStatusReport renders a concise, sanitized Markdown status overview.
func FormatStatusReport(r *StatusReport) string {
	var b strings.Builder
	b.WriteString("### TeleAgent 状态诊断\n\n")
	if r.Authenticated {
		b.WriteString("- **登录状态**：已登录\n")
		if r.AccountName != "" {
			b.WriteString(fmt.Sprintf("- **账号**：`%s`\n", r.AccountName))
		}
		if r.Tenant != "" {
			b.WriteString(fmt.Sprintf("- **租户**：`%s`\n", r.Tenant))
		}
		if r.TokenRedacted != "" {
			b.WriteString(fmt.Sprintf("- **Token**：`%s`\n", r.TokenRedacted))
		}
		if !r.ExpiresAt.IsZero() {
			b.WriteString(fmt.Sprintf("- **访问 Token 过期**：`%s`（剩余 `%.1f` 小时）\n", r.ExpiresAt.UTC().Format(time.RFC3339), r.ExpiresInHours))
		}
		if !r.AbsoluteExpiresAt.IsZero() {
			b.WriteString(fmt.Sprintf("- **90 天会话上限**：`%s`（剩余 `%.1f` 天）\n", r.AbsoluteExpiresAt.UTC().Format(time.RFC3339), r.AbsoluteExpiresInDays))
		}
	} else {
		b.WriteString("- **登录状态**：未登录\n")
	}

	if r.ChannelKeyConfigured {
		b.WriteString("- **静态通道 Key**：已配置\n")
	} else {
		b.WriteString("- **静态通道 Key**：未配置\n")
	}

	if r.CircuitOpen {
		b.WriteString(fmt.Sprintf("- **熔断器**：**已打开（OPEN）**（code=`%d`，原因：`%s`）\n", r.CircuitCode, r.CircuitReason))
	} else {
		b.WriteString("- **熔断器**：正常（Closed）\n")
	}

	if r.Authenticated {
		refreshErr := r.RemoteError
		if refreshErr == "" {
			refreshErr = r.LastRefreshError
		}
		if refreshErr != "" && r.PointsUpdatedAt.IsZero() {
			b.WriteString("- **积分余额**：查询失败，尚未获取到有效缓存（非确认余额为 0）\n")
		} else {
			if r.PlanDisplayName != "" {
				b.WriteString(fmt.Sprintf("- **套餐与积分**：%s / 剩余积分 `%.1f`", r.PlanDisplayName, r.PointsBalance))
			} else {
				b.WriteString(fmt.Sprintf("- **积分余额**：`%.1f`", r.PointsBalance))
			}
			if r.MaxConcurrentTasks > 0 {
				b.WriteString(fmt.Sprintf("（最大并发任务：`%d`）", r.MaxConcurrentTasks))
			}
			if !r.PointsUpdatedAt.IsZero() {
				if refreshErr != "" {
					b.WriteString(fmt.Sprintf(" [缓存于 `%s`；本次刷新失败，沿用上次有效缓存]", r.PointsUpdatedAt.UTC().Format(time.RFC3339)))
				} else {
					b.WriteString(fmt.Sprintf("（更新于 `%s`）", r.PointsUpdatedAt.UTC().Format(time.RFC3339)))
				}
			}
			b.WriteByte('\n')
		}
	}

	if r.RemoteError != "" {
		b.WriteString(fmt.Sprintf("- **远端同步警告**：%s\n", r.RemoteError))
	} else if r.LastRefreshError != "" {
		b.WriteString(fmt.Sprintf("- **最近刷新错误**：%s\n", r.LastRefreshError))
	}

	if len(r.Models) > 0 {
		b.WriteString("\n#### 可用模型\n")
		for _, m := range r.Models {
			tag := fmt.Sprintf("%.1fx", m.CreditMultiplier)
			if m.LimitedTimeFree {
				tag = "限时免费"
			}
			b.WriteString(fmt.Sprintf("- `%s` (%s) — 积分倍率: %s, 上下文: %d\n", m.ID, m.DisplayName, tag, m.ContextWindow))
		}
	}

	if r.Guidance != "" {
		b.WriteString(fmt.Sprintf("\n> **恢复/操作指引**：%s\n", r.Guidance))
	}
	return b.String()
}

// FormatSubagentReport formats an agentloop.RunResult as structured Markdown for the parent agent.
func FormatSubagentReport(title string, res *agentloop.RunResult, includeModified bool) string {
	var b strings.Builder
	b.WriteString(res.FinalAnswer)
	b.WriteString("\n\n---\n")
	b.WriteString(fmt.Sprintf("### %s 执行摘要\n", title))
	b.WriteString(fmt.Sprintf("- **模型**：`%s` | **步数**：`%d` | **停止原因**：`%s`\n", res.Model, res.Steps, res.StoppedReason))
	if res.Usage.TotalTokens > 0 {
		b.WriteString(fmt.Sprintf("- **Token 用量**：prompt=%d, completion=%d, total=%d\n", res.Usage.PromptTokens, res.Usage.CompletionTokens, res.Usage.TotalTokens))
	}

	if includeModified {
		b.WriteString("\n#### 修改文件清单\n")
		if len(res.ModifiedFiles) == 0 {
			b.WriteString("- （无文件修改）\n")
		} else {
			for _, f := range res.ModifiedFiles {
				b.WriteString(fmt.Sprintf("- `%s`\n", f))
			}
		}
	}

	if len(res.ToolTrace) > 0 {
		b.WriteString("\n#### 工具调用轨迹\n")
		for i, tr := range res.ToolTrace {
			status := "ok"
			if tr.IsError {
				status = "error: " + tr.Error
			}
			if tr.ArgsSummary != "" {
				b.WriteString(fmt.Sprintf("%d. `%s` (%s) — %dms [%s]\n", i+1, tr.Name, tr.ArgsSummary, tr.DurationMs, status))
			} else {
				b.WriteString(fmt.Sprintf("%d. `%s` — %dms [%s]\n", i+1, tr.Name, tr.DurationMs, status))
			}
		}
	}
	return auth.RedactText(b.String())
}

// FormatSubagentFailure formats an error from agentloop.Runner together with any partial
// disk modifications and tool call trace so the caller can inspect workspace state before retrying.
func FormatSubagentFailure(title string, err error, res *agentloop.RunResult, includeModified bool) string {
	errMsg := RedactError(err)
	if res == nil || (len(res.ModifiedFiles) == 0 && len(res.ToolTrace) == 0 && res.StoppedReason != agentloop.StopReasonTimeout) {
		return errMsg
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("### %s 执行中断（失败）\n\n", title))
	b.WriteString(fmt.Sprintf("- **错误原因**：%s\n", errMsg))
	stopped := res.StoppedReason
	if stopped == "" {
		stopped = agentloop.StopReasonError
	}
	b.WriteString(fmt.Sprintf("- **模型**：`%s` | **已完成步数**：`%d` | **停止原因**：`%s`\n", res.Model, res.Steps, stopped))
	if res.Usage.TotalTokens > 0 {
		b.WriteString(fmt.Sprintf("- **Token 用量**：prompt=%d, completion=%d, total=%d\n", res.Usage.PromptTokens, res.Usage.CompletionTokens, res.Usage.TotalTokens))
	}

	if includeModified || len(res.ModifiedFiles) > 0 {
		b.WriteString("\n#### 已落盘修改文件清单（请先核对磁盘状态再决定是否重试）\n")
		if len(res.ModifiedFiles) == 0 {
			b.WriteString("- （无文件修改）\n")
		} else {
			for _, f := range res.ModifiedFiles {
				b.WriteString(fmt.Sprintf("- `%s`\n", f))
			}
		}
	}

	if len(res.ToolTrace) > 0 {
		b.WriteString("\n#### 工具调用轨迹\n")
		for i, tr := range res.ToolTrace {
			status := "ok"
			if tr.IsError {
				status = "error: " + tr.Error
			}
			if tr.ArgsSummary != "" {
				b.WriteString(fmt.Sprintf("%d. `%s` (%s) — %dms [%s]\n", i+1, tr.Name, tr.ArgsSummary, tr.DurationMs, status))
			} else {
				b.WriteString(fmt.Sprintf("%d. `%s` — %dms [%s]\n", i+1, tr.Name, tr.DurationMs, status))
			}
		}
	}
	return auth.RedactText(b.String())
}

// ScanCommonWindowsAsar performs a strictly read-only check of common Windows TeleAgent installation paths.
// On non-Windows platforms it returns ("", "", false).
func ScanCommonWindowsAsar() (key string, asarPath string, ok bool) {
	if runtime.GOOS != "windows" {
		return "", "", false
	}
	for _, candidate := range DetectWindowsAsarPaths() {
		if _, err := os.Stat(candidate); err != nil {
			continue
		}
		if k, scanErr := auth.ScanChannelKeyFromAsar(candidate); scanErr == nil && k != "" {
			return k, candidate, true
		}
	}
	return "", "", false
}

// DetectWindowsAsarPaths returns deduplicated candidate app.asar locations derived from
// standard Windows environment variables and common local drives (C:, D:, E:, F:).
// It only constructs candidate paths and performs no filesystem writes.
func DetectWindowsAsarPaths() []string {
	return detectWindowsAsarPaths(os.Getenv)
}

func detectWindowsAsarPaths(getenv func(string) string) []string {
	var envRoots []string
	if v := strings.TrimSpace(getenv("LOCALAPPDATA")); v != "" {
		envRoots = append(envRoots, filepath.Join(v, "Programs"))
	}
	if v := strings.TrimSpace(getenv("ProgramFiles")); v != "" {
		envRoots = append(envRoots, v)
	}
	if v := strings.TrimSpace(getenv("ProgramFiles(x86)")); v != "" {
		envRoots = append(envRoots, v)
	}

	appDirs := []string{
		"TeleAgent",
		"teleagent",
		"TeleAI-Cowork",
		"SuperCowork",
	}

	seen := make(map[string]struct{})
	var out []string
	addCandidate := func(p string) {
		cleaned := filepath.Clean(strings.TrimSpace(p))
		if cleaned == "" || cleaned == "." {
			return
		}
		key := strings.ToLower(cleaned)
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		out = append(out, cleaned)
	}

	for _, root := range envRoots {
		for _, app := range appDirs {
			addCandidate(filepath.Join(root, app, "resources", "app.asar"))
		}
	}

	commonDrives := []string{"C:", "D:", "E:", "F:"}
	driveSubPaths := [][]string{
		{"Program Files", "TeleAgent", "resources", "app.asar"},
		{"Program Files (x86)", "TeleAgent", "resources", "app.asar"},
		{"TeleAgent", "resources", "app.asar"},
	}
	for _, drive := range commonDrives {
		for _, parts := range driveSubPaths {
			addCandidate(joinWindowsDrive(drive, parts...))
		}
	}

	return out
}

func joinWindowsDrive(drive string, elem ...string) string {
	if runtime.GOOS == "windows" {
		parts := make([]string, 0, len(elem)+1)
		parts = append(parts, drive+`\`)
		parts = append(parts, elem...)
		return filepath.Join(parts...)
	}
	return drive + `\` + strings.Join(elem, `\`)
}

func defaultModelSummaries() []auth.ModelSummary {
	cat := config.DefaultModelCatalog()
	out := make([]auth.ModelSummary, 0, len(cat))
	for _, m := range cat {
		out = append(out, auth.ModelSummary{
			ID:               m.ID,
			DisplayName:      m.DisplayName,
			Category:         m.Category,
			ContextWindow:    m.ContextWindow,
			MaxOutput:        m.MaxOutput,
			CreditMultiplier: m.CreditMultiplier,
			LimitedTimeFree:  m.LimitedTimeFree,
			IsDefault:        m.IsDefault,
		})
	}
	return out
}

func shortPrefix(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func isStateMatchingCredentials(st *auth.State, creds *auth.Credentials) bool {
	if st == nil || !st.Authenticated || creds == nil {
		return false
	}
	tenant := strings.TrimSpace(creds.Tenant)
	accountID := strings.TrimSpace(creds.AccountID)
	accountName := strings.TrimSpace(creds.AccountName)
	if tenant == "" || accountID == "" || accountName == "" {
		if claims, err := auth.DecodeJWTClaims(creds.Token); err == nil && claims != nil {
			if tenant == "" {
				tenant = strings.TrimSpace(claims.Tenant)
			}
			if accountID == "" {
				accountID = strings.TrimSpace(claims.AccountID)
			}
			if accountName == "" {
				accountName = strings.TrimSpace(claims.AccountName)
			}
		}
	}
	stTenant := strings.TrimSpace(st.Tenant)
	if stTenant != "" && tenant != "" && !strings.EqualFold(stTenant, tenant) {
		return false
	}
	stID := strings.TrimSpace(st.AccountID)
	if stID != "" && accountID != "" {
		return stID == accountID
	}
	stName := strings.TrimSpace(st.AccountName)
	if stName != "" && accountName != "" {
		return stName == accountName
	}
	return false
}

// RedactError returns a sanitized error message safe to display to MCP clients or stderr.
func RedactError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, guard.ErrCircuitOpen) {
		return auth.RedactText(err.Error())
	}
	return auth.RedactText(err.Error())
}
