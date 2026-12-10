package agentloop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/auth"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/config"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/teleagent"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/tools"
)

const (
	// DefaultReadonlyMaxSteps is the default turn cap for readonly research subagents.
	DefaultReadonlyMaxSteps = 12
	// DefaultCoderMaxSteps is the default turn cap for read-write coder subagents.
	DefaultCoderMaxSteps = 20
	// DefaultExecMaxSteps is the default turn cap for code-and-test exec subagents.
	DefaultExecMaxSteps = 25
	// MaxStepsCeiling is the hard upper bound on subagent turns per invocation.
	MaxStepsCeiling = 30

	// MaxToolOutputBytes caps individual tool outputs appended to message history (32 KiB).
	MaxToolOutputBytes = 32 * 1024

	StopReasonCompleted = "completed"
	StopReasonMaxSteps  = "max_steps"
	StopReasonCancelled = "cancelled"
	StopReasonTimeout   = "timeout"
	StopReasonError     = "error"
)

// ChatCompleter abstracts the TeleAgent ChatCompletions API for testability.
type ChatCompleter interface {
	ChatCompletions(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error)
}

// RunnerOptions configures a subagent loop Runner.
type RunnerOptions struct {
	Completer     ChatCompleter
	Config        *config.Config
	DisableStream bool
}

// Runner executes multi-turn tool-using subagent sessions against a workspace.
type Runner struct {
	completer     ChatCompleter
	cfg           *config.Config
	disableStream bool
}

// NewRunner constructs a Runner with the given ChatCompleter and optional Config.
func NewRunner(opts RunnerOptions) (*Runner, error) {
	if opts.Completer == nil {
		return nil, fmt.Errorf("agentloop: completer is required")
	}
	var cfgCopy config.Config
	if opts.Config != nil {
		cfgCopy = *opts.Config
	}
	cfgCopy.Normalize()
	return &Runner{
		completer:     opts.Completer,
		cfg:           &cfgCopy,
		disableStream: opts.DisableStream,
	}, nil
}

// RunRequest describes a single subagent execution task.
type RunRequest struct {
	Mode          tools.Mode
	Task          string
	WorkspaceRoot string
	Model         string
	MaxSteps      int
	Timeout       time.Duration
	SystemPrompt  string
	MaxTokens     int
	Temperature   *float64
	DisableStream *bool
}

// RunResult summarizes the completed or halted subagent execution.
type RunResult struct {
	FinalAnswer   string                 `json:"final_answer"`
	Reasoning     string                 `json:"reasoning,omitempty"`
	Model         string                 `json:"model"`
	Steps         int                    `json:"steps"`
	StoppedReason string                 `json:"stopped_reason"`
	ToolTrace     []tools.ToolTraceEntry `json:"tool_trace,omitempty"`
	ModifiedFiles []string               `json:"modified_files,omitempty"`
	Usage         teleagent.Usage        `json:"usage"`
}

// Run executes the multi-turn tool loop until the model produces a final response,
// reaches MaxSteps, encounters a fatal upstream error, or ctx is cancelled.
func (r *Runner) Run(ctx context.Context, req RunRequest) (*RunResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	task := strings.TrimSpace(req.Task)
	if task == "" {
		return nil, fmt.Errorf("agentloop: task is required")
	}
	if req.Mode != tools.ModeReadonly && req.Mode != tools.ModeCoder && req.Mode != tools.ModeExec {
		return nil, fmt.Errorf("agentloop: invalid mode %q", req.Mode)
	}
	if err := tools.ValidateWorkspaceAllowed(req.WorkspaceRoot, r.cfg.AllowedWorkspaces); err != nil {
		return nil, err
	}

	registry, err := tools.NewRegistryWithOptions(req.WorkspaceRoot, req.Mode, tools.RegistryOptions{
		Exec: tools.ExecPolicy{
			Allowlist:      r.cfg.ExecAllowlist,
			CommandTimeout: r.cfg.ExecTimeout,
		},
	})
	if err != nil {
		return nil, err
	}
	defer registry.Close()

	taskTimeout := req.Timeout
	if taskTimeout <= 0 && r.cfg != nil && r.cfg.TaskTimeout > 0 {
		taskTimeout = r.cfg.TaskTimeout
	}
	if taskTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, taskTimeout)
		defer cancel()
	}

	maxSteps := resolveMaxSteps(req.Mode, req.MaxSteps)
	model := r.cfg.ResolveModel(req.Model)

	useStream := !r.disableStream
	if req.DisableStream != nil {
		useStream = !*req.DisableStream
	}

	sysPrompt := buildSystemPrompt(req.Mode, registry.Sandbox().WorkspaceName(), req.SystemPrompt)
	messages := []teleagent.ChatMessage{
		{Role: "system", Content: sysPrompt},
		{Role: "user", Content: task},
	}
	toolDefs := registry.Definitions()

	result := &RunResult{
		Model: model,
	}
	var reasoningParts []string

	for step := 1; step <= maxSteps; step++ {
		if err := ctx.Err(); err != nil {
			result.Reasoning = strings.Join(reasoningParts, "\n\n")
			result.StoppedReason = stopReasonForContext(ctx)
			result.ToolTrace = registry.Trace()
			result.ModifiedFiles = registry.ModifiedFiles()
			return result, err
		}

		resp, err := r.completer.ChatCompletions(ctx, teleagent.ChatCompletionRequest{
			Model:       model,
			Messages:    messages,
			Tools:       toolDefs,
			Stream:      useStream,
			MaxTokens:   req.MaxTokens,
			Temperature: req.Temperature,
		})
		if err != nil {
			result.Reasoning = strings.Join(reasoningParts, "\n\n")
			result.ToolTrace = registry.Trace()
			result.ModifiedFiles = registry.ModifiedFiles()
			result.StoppedReason = stopReasonForContext(ctx)
			return result, err
		}

		result.Steps = step
		if resp.Model != "" {
			result.Model = resp.Model
		}
		if resp.Usage != nil {
			result.Usage.PromptTokens += resp.Usage.PromptTokens
			result.Usage.CompletionTokens += resp.Usage.CompletionTokens
			result.Usage.TotalTokens += resp.Usage.TotalTokens
		}
		if trimmedReason := strings.TrimSpace(resp.ReasoningContent); trimmedReason != "" {
			reasoningParts = append(reasoningParts, trimmedReason)
		}

		if len(resp.ToolCalls) == 0 {
			result.FinalAnswer = strings.TrimSpace(resp.Content)
			result.Reasoning = strings.Join(reasoningParts, "\n\n")
			result.StoppedReason = StopReasonCompleted
			result.ToolTrace = registry.Trace()
			result.ModifiedFiles = registry.ModifiedFiles()
			return result, nil
		}

		// Normalize tool call IDs so assistant + tool messages remain strictly paired.
		normalizedCalls := make([]teleagent.ToolCall, len(resp.ToolCalls))
		for i, tc := range resp.ToolCalls {
			tcCopy := tc
			if strings.TrimSpace(tcCopy.ID) == "" {
				tcCopy.ID = fmt.Sprintf("call_%d_%d", step, i+1)
			}
			if tcCopy.Type == "" {
				tcCopy.Type = "function"
			}
			normalizedCalls[i] = tcCopy
		}

		messages = append(messages, teleagent.ChatMessage{
			Role:      "assistant",
			Content:   resp.Content,
			ToolCalls: normalizedCalls,
		})

		for _, tc := range normalizedCalls {
			if err := ctx.Err(); err != nil {
				result.Reasoning = strings.Join(reasoningParts, "\n\n")
				result.StoppedReason = stopReasonForContext(ctx)
				result.ToolTrace = registry.Trace()
				result.ModifiedFiles = registry.ModifiedFiles()
				return result, err
			}

			toolOut, toolErr := registry.Execute(ctx, tc.Function.Name, tc.Function.Arguments)
			var msgContent string
			if toolErr != nil {
				if ctx.Err() != nil {
					result.Reasoning = strings.Join(reasoningParts, "\n\n")
					result.StoppedReason = stopReasonForContext(ctx)
					result.ToolTrace = registry.Trace()
					result.ModifiedFiles = registry.ModifiedFiles()
					return result, ctx.Err()
				}
				msgContent = formatToolErrorMessage(tc.Function.Name, toolErr)
			} else {
				redactedOut := auth.RedactSecretsForOutbound(toolOut)
				msgContent = truncateToolOutput(redactedOut, MaxToolOutputBytes)
			}

			messages = append(messages, teleagent.ChatMessage{
				Role:       "tool",
				ToolCallID: tc.ID,
				Name:       tc.Function.Name,
				Content:    msgContent,
			})
		}

		// Remember the latest assistant content in case we hit MaxSteps on this turn.
		if trimmed := strings.TrimSpace(resp.Content); trimmed != "" {
			result.FinalAnswer = trimmed
		}
	}

	result.Reasoning = strings.Join(reasoningParts, "\n\n")
	result.StoppedReason = StopReasonMaxSteps
	result.ToolTrace = registry.Trace()
	result.ModifiedFiles = registry.ModifiedFiles()
	if result.FinalAnswer == "" {
		result.FinalAnswer = fmt.Sprintf("Subagent reached max_steps (%d) before producing a final response. Review the tool trace and consider narrowing the task or increasing max_steps.", maxSteps)
	}
	return result, nil
}

func stopReasonForContext(ctx context.Context) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return StopReasonTimeout
	}
	if ctx.Err() != nil {
		return StopReasonCancelled
	}
	return StopReasonError
}

func resolveMaxSteps(mode tools.Mode, requested int) int {
	if requested <= 0 {
		switch mode {
		case tools.ModeExec:
			return DefaultExecMaxSteps
		case tools.ModeCoder:
			return DefaultCoderMaxSteps
		default:
			return DefaultReadonlyMaxSteps
		}
	}
	if requested > MaxStepsCeiling {
		return MaxStepsCeiling
	}
	return requested
}

func buildSystemPrompt(mode tools.Mode, workspaceName, extra string) string {
	var b strings.Builder
	switch mode {
	case tools.ModeReadonly:
		b.WriteString("You are a disciplined, read-only code research and review subagent operating inside a sandboxed workspace.\n")
		b.WriteString(fmt.Sprintf("Workspace directory name: %q (use relative paths from '.').\n\n", workspaceName))
		b.WriteString("Operating rules:\n")
		b.WriteString("1. You have read-only tools only (list_dir, glob, grep, read_file). Never attempt to modify files.\n")
		b.WriteString("2. Start by discovering relevant files with list_dir/glob/grep, then read only the necessary line ranges with read_file.\n")
		b.WriteString("3. Ground every claim in observed file paths and line numbers; do not invent symbols or file contents.\n")
		b.WriteString("4. If a tool returns an error, adjust your arguments and continue concisely.\n")
		b.WriteString("5. Produce a clear, structured Markdown report containing: Summary, Key Findings (with relative file paths and line references), and Actionable Recommendations.\n")
	case tools.ModeExec:
		b.WriteString("You are a disciplined software engineering and test-verification subagent operating inside a sandboxed workspace.\n")
		b.WriteString(fmt.Sprintf("Workspace directory name: %q (use relative paths from '.').\n\n", workspaceName))
		b.WriteString("Operating rules:\n")
		b.WriteString("1. Inspect existing code, tests, and conventions with list_dir/glob/grep/read_file before making edits.\n")
		b.WriteString("2. Prefer surgical edits with edit_file (providing sufficient unique context) over rewriting whole files; use write_file for new files or full rewrites.\n")
		b.WriteString("3. Verify your changes with run_command using allowlisted build/test tools (e.g. go test/vet, pytest, npm test) directly without shell syntax; if tests fail, read the output, fix the root cause, and re-run until green.\n")
		b.WriteString("4. Stay strictly inside the workspace; never attempt to access .git, .env, or credential files, and never execute git commit, git push, or other mutating git commands.\n")
		b.WriteString("5. Deliver a concise Markdown summary covering: What Changed, Modified Files, and Test Commands & Verification Results.\n")
	default:
		b.WriteString("You are a disciplined software engineering subagent operating inside a sandboxed workspace.\n")
		b.WriteString(fmt.Sprintf("Workspace directory name: %q (use relative paths from '.').\n\n", workspaceName))
		b.WriteString("Operating rules:\n")
		b.WriteString("1. Inspect existing code and conventions with list_dir/glob/grep/read_file before making edits.\n")
		b.WriteString("2. Prefer surgical edits with edit_file (providing sufficient unique context) over rewriting whole files; use write_file for new files or full rewrites.\n")
		b.WriteString("3. Stay strictly inside the workspace; never attempt to access .git, .env, or credential files.\n")
		b.WriteString("4. If a tool returns an error (such as ambiguous match), read the error carefully, inspect the target lines, and self-correct.\n")
		b.WriteString("5. After completing changes, re-read modified sections to verify syntax and cleanliness, then deliver a concise Markdown summary covering: What Changed, Modified Files, and Verification/Follow-up Notes.\n")
	}

	if trimmed := strings.TrimSpace(extra); trimmed != "" {
		b.WriteString("\nAdditional instructions:\n")
		b.WriteString(trimmed)
		b.WriteByte('\n')
	}
	return b.String()
}

func formatToolErrorMessage(toolName string, err error) string {
	payload := struct {
		Error string `json:"error"`
		Tool  string `json:"tool"`
	}{
		Error: auth.RedactText(err.Error()),
		Tool:  toolName,
	}
	b, marshalErr := json.Marshal(payload)
	if marshalErr != nil {
		return fmt.Sprintf(`{"tool":%q,"error":"tool execution failed"}`, toolName)
	}
	return string(b)
}

func truncateToolOutput(s string, maxBytes int) string {
	if len(s) <= maxBytes || maxBytes <= 0 {
		return s
	}
	suffix := fmt.Sprintf("\n...[tool output truncated at %d bytes; original length %d bytes]", maxBytes, len(s))
	limit := maxBytes - len(suffix)
	if limit < 64 {
		limit = 64
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + suffix
}
