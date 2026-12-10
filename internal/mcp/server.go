package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/agentloop"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/auth"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/config"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/teleagent"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/tools"
)

const (
	ToolAsk      = "teleagent_ask"
	ToolResearch = "teleagent_research"
	ToolCoder    = "teleagent_coder"
	ToolExec     = "teleagent_exec"
	ToolStatus   = "teleagent_status"
	ToolLogin    = "teleagent_login"
)

// ServerOptions configures an MCP stdio Server.
type ServerOptions struct {
	Config          *config.Config
	Backend         Backend
	In              io.Reader
	Out             io.Writer
	LogWriter       io.Writer
	Version         string
	DisableStream   bool
	DisableAutoAsar bool
}

type inFlightCall struct {
	cancel    context.CancelFunc
	cancelled atomic.Bool
}

// Server implements a clean JSON-RPC 2.0 MCP server over stdio.
// stdout is strictly reserved for newline-delimited JSON-RPC frames protected by writeMu;
// all diagnostic logs are redacted and routed to logWriter (default os.Stderr).
type Server struct {
	cfg             *config.Config
	backend         Backend
	runner          *agentloop.Runner
	in              io.Reader
	out             io.Writer
	logWriter       io.Writer
	version             string
	disableStream       bool
	disableAutoAsar     bool
	taskTimeoutOverride time.Duration

	writeMu sync.Mutex
	logMu   sync.Mutex

	inFlightMu sync.Mutex
	inFlight   map[string]*inFlightCall
	wg         sync.WaitGroup
}

// NewServer constructs an MCP stdio Server.
func NewServer(opts ServerOptions) (*Server, error) {
	if opts.Config == nil {
		return nil, fmt.Errorf("mcp: config is required")
	}
	if opts.Backend == nil {
		return nil, fmt.Errorf("mcp: backend is required")
	}
	cfgCopy := *opts.Config
	cfgCopy.Normalize()

	runner, err := agentloop.NewRunner(agentloop.RunnerOptions{
		Completer:     opts.Backend,
		Config:        &cfgCopy,
		DisableStream: opts.DisableStream,
	})
	if err != nil {
		return nil, err
	}

	in := opts.In
	if in == nil {
		in = os.Stdin
	}
	out := opts.Out
	if out == nil {
		out = os.Stdout
	}
	logW := opts.LogWriter
	if logW == nil {
		logW = os.Stderr
	}
	ver := strings.TrimSpace(opts.Version)
	if ver == "" {
		ver = DefaultServerVersion
	}

	return &Server{
		cfg:             &cfgCopy,
		backend:         opts.Backend,
		runner:          runner,
		in:              in,
		out:             out,
		logWriter:       logW,
		version:         ver,
		disableStream:   opts.DisableStream,
		disableAutoAsar: opts.DisableAutoAsar,
		inFlight:        make(map[string]*inFlightCall),
	}, nil
}

// Serve processes JSON-RPC 2.0 frames from In until EOF or ctx cancellation,
// then cancels all in-flight tool calls and waits for clean shutdown.
func (s *Server) Serve(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	serveCtx, serveCancel := context.WithCancel(ctx)
	defer func() {
		serveCancel()
		s.cancelAllInFlight()
		s.wg.Wait()
	}()

	reader := bufio.NewReaderSize(s.in, 64*1024)
	type readResult struct {
		line []byte
		err  error
	}
	lines := make(chan readResult, 4)

	go func() {
		defer close(lines)
		for {
			line, err := readLineFrame(reader, MaxFrameBytes)
			select {
			case lines <- readResult{line: line, err: err}:
			case <-serveCtx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()

	for {
		select {
		case <-serveCtx.Done():
			return nil
		case res, ok := <-lines:
			if !ok {
				return nil
			}
			if res.err != nil {
				if errors.Is(res.err, io.EOF) {
					return nil
				}
				s.logf("read frame error: %v", res.err)
				if err := s.writeError(json.RawMessage("null"), ErrCodeParseError, "invalid frame: "+res.err.Error()); err != nil {
					return err
				}
				continue
			}
			if len(res.line) == 0 {
				continue
			}
			s.handleRawFrame(serveCtx, res.line)
		}
	}
}

func (s *Server) handleRawFrame(ctx context.Context, raw []byte) {
	var req RPCRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		s.logf("json parse error: %v", err)
		_ = s.writeError(json.RawMessage("null"), ErrCodeParseError, "parse error")
		return
	}
	if req.JSONRPC != "" && req.JSONRPC != JSONRPCVersion {
		if !req.IsNotification() {
			_ = s.writeError(req.ID, ErrCodeInvalidRequest, "unsupported jsonrpc version")
		}
		return
	}
	if strings.TrimSpace(req.Method) == "" {
		if !req.IsNotification() {
			_ = s.writeError(req.ID, ErrCodeInvalidRequest, "method is required")
		}
		return
	}

	switch req.Method {
	case "initialize":
		s.handleInitialize(&req)
	case "notifications/initialized":
		// Client notification acknowledging initialization; no response per MCP spec.
	case "ping":
		if !req.IsNotification() {
			_ = s.writeResult(req.ID, map[string]any{})
		}
	case "notifications/cancelled":
		s.handleCancelled(&req)
	case "tools/list":
		if !req.IsNotification() {
			_ = s.writeResult(req.ID, ToolsListResult{Tools: s.toolCatalog()})
		}
	case "tools/call":
		s.handleToolCallAsync(ctx, &req)
	default:
		if !req.IsNotification() {
			_ = s.writeError(req.ID, ErrCodeMethodNotFound, fmt.Sprintf("method not found: %s", req.Method))
		}
	}
}

func (s *Server) handleInitialize(req *RPCRequest) {
	var params InitializeParams
	if len(req.Params) > 0 {
		_ = json.Unmarshal(req.Params, &params)
	}
	res := InitializeResult{
		ProtocolVersion: negotiateProtocolVersion(params.ProtocolVersion),
		Capabilities: ServerCapabilities{
			Tools: map[string]any{},
		},
		ServerInfo: ServerInfo{
			Name:    DefaultServerName,
			Version: s.version,
		},
	}
	if !req.IsNotification() {
		_ = s.writeResult(req.ID, res)
	}
}

func (s *Server) handleCancelled(req *RPCRequest) {
	var params CancelledParams
	if len(req.Params) == 0 {
		return
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		s.logf("ignore malformed notifications/cancelled: %v", err)
		return
	}
	key := canonicalIDKey(params.RequestID)
	if key == "" {
		return
	}
	s.inFlightMu.Lock()
	entry, ok := s.inFlight[key]
	s.inFlightMu.Unlock()
	if ok && entry != nil {
		entry.cancelled.Store(true)
		entry.cancel()
		s.logf("cancelled in-flight request %s (reason=%s)", key, params.Reason)
	}
}

func (s *Server) handleToolCallAsync(parentCtx context.Context, req *RPCRequest) {
	var params CallToolParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		if !req.IsNotification() {
			_ = s.writeError(req.ID, ErrCodeInvalidParams, "invalid tools/call params")
		}
		return
	}
	if strings.TrimSpace(params.Name) == "" {
		if !req.IsNotification() {
			_ = s.writeError(req.ID, ErrCodeInvalidParams, "tool name is required")
		}
		return
	}

	callCtx, cancel := context.WithCancel(parentCtx)
	key := canonicalIDKey(req.ID)
	entry := &inFlightCall{cancel: cancel}
	if key != "" {
		s.inFlightMu.Lock()
		s.inFlight[key] = entry
		s.inFlightMu.Unlock()
	}

	idCopy := append(json.RawMessage(nil), req.ID...)
	isNotif := req.IsNotification()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer cancel()
		defer func() {
			if key != "" {
				s.inFlightMu.Lock()
				if cur, ok := s.inFlight[key]; ok && cur == entry {
					delete(s.inFlight, key)
				}
				s.inFlightMu.Unlock()
			}
		}()

		toolRes := s.dispatchTool(callCtx, params.Name, params.Arguments)
		if isNotif || entry.cancelled.Load() || parentCtx.Err() != nil {
			return
		}
		if err := s.writeResult(idCopy, toolRes); err != nil {
			s.logf("write tools/call response failed: %v", err)
		}
	}()
}

func (s *Server) cancelAllInFlight() {
	s.inFlightMu.Lock()
	for _, entry := range s.inFlight {
		if entry != nil && entry.cancel != nil {
			entry.cancel()
		}
	}
	s.inFlightMu.Unlock()
}

func (s *Server) dispatchTool(ctx context.Context, name string, rawArgs json.RawMessage) CallToolResult {
	switch strings.TrimSpace(name) {
	case ToolAsk:
		return s.callAsk(ctx, rawArgs)
	case ToolResearch:
		return s.callResearch(ctx, rawArgs)
	case ToolCoder:
		return s.callCoder(ctx, rawArgs)
	case ToolExec:
		return s.callExec(ctx, rawArgs)
	case ToolStatus:
		return s.callStatus(ctx, rawArgs)
	case ToolLogin:
		return s.callLogin(ctx, rawArgs)
	default:
		return errorToolResult(fmt.Errorf("unknown tool: %s", name))
	}
}

type askArgs struct {
	Prompt      string   `json:"prompt"`
	Model       string   `json:"model"`
	System      string   `json:"system"`
	MaxTokens   int      `json:"max_tokens"`
	Temperature *float64 `json:"temperature"`
}

func (s *Server) callAsk(ctx context.Context, rawArgs json.RawMessage) CallToolResult {
	var args askArgs
	if err := unmarshalToolArgs(rawArgs, &args); err != nil {
		return errorToolResult(err)
	}
	prompt := strings.TrimSpace(args.Prompt)
	if prompt == "" {
		return errorToolResult(fmt.Errorf("teleagent_ask: prompt is required"))
	}

	var msgs []teleagent.ChatMessage
	if sys := strings.TrimSpace(args.System); sys != "" {
		msgs = append(msgs, teleagent.ChatMessage{Role: "system", Content: sys})
	}
	msgs = append(msgs, teleagent.ChatMessage{Role: "user", Content: prompt})

	resolvedModel := s.cfg.ResolveModel(args.Model)
	res, err := s.backend.ChatCompletions(ctx, teleagent.ChatCompletionRequest{
		Model:       resolvedModel,
		Messages:    msgs,
		Stream:      !s.disableStream,
		MaxTokens:   args.MaxTokens,
		Temperature: args.Temperature,
	})
	if err != nil {
		return errorToolResult(err)
	}

	modelUsed := res.Model
	if modelUsed == "" {
		modelUsed = resolvedModel
	}
	var b strings.Builder
	b.WriteString(strings.TrimSpace(res.Content))
	b.WriteString("\n\n---\n")
	b.WriteString(fmt.Sprintf("_Model: `%s`", modelUsed))
	if res.Usage != nil && res.Usage.TotalTokens > 0 {
		b.WriteString(fmt.Sprintf(" | Tokens: prompt=%d, completion=%d, total=%d", res.Usage.PromptTokens, res.Usage.CompletionTokens, res.Usage.TotalTokens))
	}
	b.WriteString("_")
	return okToolResult(auth.RedactText(b.String()))
}

type subagentArgs struct {
	Task          string `json:"task"`
	WorkspaceRoot string `json:"workspace_root"`
	Model         string `json:"model"`
	MaxSteps      int    `json:"max_steps"`
	TimeoutSec    int    `json:"timeout_sec"`
}

func (s *Server) resolveTaskTimeout(requestedSec int) time.Duration {
	if s.taskTimeoutOverride > 0 && requestedSec <= 0 {
		return s.taskTimeoutOverride
	}
	return s.cfg.ResolveTaskTimeout(requestedSec)
}

func (s *Server) callResearch(ctx context.Context, rawArgs json.RawMessage) CallToolResult {
	var args subagentArgs
	if err := unmarshalToolArgs(rawArgs, &args); err != nil {
		return errorToolResult(err)
	}
	if strings.TrimSpace(args.Task) == "" {
		return errorToolResult(fmt.Errorf("teleagent_research: task is required"))
	}
	if strings.TrimSpace(args.WorkspaceRoot) == "" {
		return errorToolResult(fmt.Errorf("teleagent_research: workspace_root is required"))
	}
	if err := tools.ValidateWorkspaceAllowed(args.WorkspaceRoot, s.cfg.AllowedWorkspaces); err != nil {
		return errorToolResult(err)
	}

	taskTimeout := s.resolveTaskTimeout(args.TimeoutSec)
	taskCtx, cancel := context.WithTimeout(ctx, taskTimeout)
	defer cancel()

	res, err := s.runner.Run(taskCtx, agentloop.RunRequest{
		Mode:          tools.ModeReadonly,
		Task:          args.Task,
		WorkspaceRoot: args.WorkspaceRoot,
		Model:         args.Model,
		MaxSteps:      args.MaxSteps,
		Timeout:       taskTimeout,
	})
	if err != nil {
		return errorTextToolResult(FormatSubagentFailure("TeleAgent Readonly Research", err, res, false))
	}
	return okToolResult(FormatSubagentReport("TeleAgent Readonly Research", res, false))
}

func (s *Server) callCoder(ctx context.Context, rawArgs json.RawMessage) CallToolResult {
	var args subagentArgs
	if err := unmarshalToolArgs(rawArgs, &args); err != nil {
		return errorToolResult(err)
	}
	if strings.TrimSpace(args.Task) == "" {
		return errorToolResult(fmt.Errorf("teleagent_coder: task is required"))
	}
	if strings.TrimSpace(args.WorkspaceRoot) == "" {
		return errorToolResult(fmt.Errorf("teleagent_coder: workspace_root is required"))
	}
	if err := tools.ValidateWorkspaceAllowed(args.WorkspaceRoot, s.cfg.AllowedWorkspaces); err != nil {
		return errorToolResult(err)
	}

	taskTimeout := s.resolveTaskTimeout(args.TimeoutSec)
	taskCtx, cancel := context.WithTimeout(ctx, taskTimeout)
	defer cancel()

	res, err := s.runner.Run(taskCtx, agentloop.RunRequest{
		Mode:          tools.ModeCoder,
		Task:          args.Task,
		WorkspaceRoot: args.WorkspaceRoot,
		Model:         args.Model,
		MaxSteps:      args.MaxSteps,
		Timeout:       taskTimeout,
	})
	if err != nil {
		return errorTextToolResult(FormatSubagentFailure("TeleAgent Coder", err, res, true))
	}
	return okToolResult(FormatSubagentReport("TeleAgent Coder", res, true))
}

func (s *Server) callExec(ctx context.Context, rawArgs json.RawMessage) CallToolResult {
	var args subagentArgs
	if err := unmarshalToolArgs(rawArgs, &args); err != nil {
		return errorToolResult(err)
	}
	if strings.TrimSpace(args.Task) == "" {
		return errorToolResult(fmt.Errorf("teleagent_exec: task is required"))
	}
	if strings.TrimSpace(args.WorkspaceRoot) == "" {
		return errorToolResult(fmt.Errorf("teleagent_exec: workspace_root is required"))
	}
	if err := tools.ValidateWorkspaceAllowed(args.WorkspaceRoot, s.cfg.AllowedWorkspaces); err != nil {
		return errorToolResult(err)
	}

	taskTimeout := s.resolveTaskTimeout(args.TimeoutSec)
	taskCtx, cancel := context.WithTimeout(ctx, taskTimeout)
	defer cancel()

	res, err := s.runner.Run(taskCtx, agentloop.RunRequest{
		Mode:          tools.ModeExec,
		Task:          args.Task,
		WorkspaceRoot: args.WorkspaceRoot,
		Model:         args.Model,
		MaxSteps:      args.MaxSteps,
		Timeout:       taskTimeout,
	})
	if err != nil {
		return errorTextToolResult(FormatSubagentFailure("TeleAgent Exec", err, res, true))
	}
	return okToolResult(FormatSubagentReport("TeleAgent Exec", res, true))
}

type statusArgs struct {
	RefreshRemote *bool `json:"refresh_remote"`
}

func (s *Server) callStatus(ctx context.Context, rawArgs json.RawMessage) CallToolResult {
	var args statusArgs
	if err := unmarshalToolArgs(rawArgs, &args); err != nil {
		return errorToolResult(err)
	}
	refreshRemote := true
	if args.RefreshRemote != nil {
		refreshRemote = *args.RefreshRemote
	}

	report := CollectStatus(ctx, s.cfg, s.backend, refreshRemote)
	return okToolResult(FormatStatusReport(report))
}

type loginArgs struct {
	TokenInput   string `json:"token_input"`
	ChannelKey   string `json:"channel_key"`
	ScanAsarPath string `json:"scan_asar_path"`
	ResetCircuit *bool  `json:"reset_circuit"`
}

func (s *Server) callLogin(_ context.Context, rawArgs json.RawMessage) CallToolResult {
	var args loginArgs
	if err := unmarshalToolArgs(rawArgs, &args); err != nil {
		return errorToolResult(err)
	}

	if strings.TrimSpace(args.TokenInput) == "" {
		return okToolResult(FormatLoginGuidance(s.cfg))
	}

	resetCircuit := true
	if args.ResetCircuit != nil {
		resetCircuit = *args.ResetCircuit
	}

	res, err := ExecuteLogin(s.cfg, s.backend, LoginInput{
		TokenInput:     args.TokenInput,
		ChannelKey:     args.ChannelKey,
		ScanAsarPath:   args.ScanAsarPath,
		AutoDetectAsar: !s.disableAutoAsar,
		ResetCircuit:   resetCircuit,
	})
	if err != nil {
		return errorToolResult(err)
	}
	return okToolResult(FormatLoginResult(res))
}

func (s *Server) toolCatalog() []MCPTool {
	return []MCPTool{
		{
			Name:        ToolAsk,
			Description: "Direct reasoning, architecture review, second opinion, or Q&A using a TeleAgent cloud model without workspace tools.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"prompt": {"type": "string", "description": "User prompt or question (required)."},
					"model": {"type": "string", "description": "Optional model ID or alias (kimi, qwen, xing, flagship, pro, flash)."},
					"system": {"type": "string", "description": "Optional system instruction."},
					"max_tokens": {"type": "integer", "minimum": 1, "description": "Optional max output tokens."},
					"temperature": {"type": "number", "minimum": 0, "maximum": 2, "description": "Optional sampling temperature."}
				},
				"required": ["prompt"]
			}`),
		},
		{
			Name:        ToolResearch,
			Description: "Delegate a read-only codebase research, bug investigation, or code review task to a TeleAgent subagent with sandboxed read/list/glob/grep tools.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"task": {"type": "string", "description": "Clear research or code review task description (required)."},
					"workspace_root": {"type": "string", "description": "Absolute path to the target workspace root directory (required)."},
					"model": {"type": "string", "description": "Optional model ID or alias (default: configured default model, e.g. qwen4-max)."},
					"max_steps": {"type": "integer", "minimum": 1, "maximum": 30, "description": "Optional maximum tool-loop turns (default 12, max 30)."},
					"timeout_sec": {"type": "integer", "minimum": 10, "maximum": 600, "description": "Optional overall task timeout in seconds (10-600; inherits any earlier host deadline)."}
				},
				"required": ["task", "workspace_root"]
			}`),
		},
		{
			Name:        ToolCoder,
			Description: "Delegate a coding, refactoring, or test-writing task to a TeleAgent subagent with sandboxed read/list/glob/grep/write/edit tools. Returns a structured report with modified file list for parent review.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"task": {"type": "string", "description": "Clear implementation or refactoring specification (required)."},
					"workspace_root": {"type": "string", "description": "Absolute path to the target workspace root directory (required)."},
					"model": {"type": "string", "description": "Optional model ID or alias (e.g. qwen, kimi, xing)."},
					"max_steps": {"type": "integer", "minimum": 1, "maximum": 30, "description": "Optional maximum tool-loop turns (default 20, max 30)."},
					"timeout_sec": {"type": "integer", "minimum": 10, "maximum": 600, "description": "Optional overall task timeout in seconds (10-600; inherits any earlier host deadline)."}
				},
				"required": ["task", "workspace_root"]
			}`),
		},
		{
			Name:        ToolExec,
			Description: "Delegate a closed-loop coding and test-verification task to a TeleAgent subagent with sandboxed read/write/edit tools plus strict allowlisted run_command execution (no shell, workdir fenced, secrets stripped). Returns a structured report with modified file list and command trace.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"task": {"type": "string", "description": "Clear implementation or bugfix + test verification specification (required)."},
					"workspace_root": {"type": "string", "description": "Absolute path to the target workspace root directory (required)."},
					"model": {"type": "string", "description": "Optional model ID or alias (e.g. qwen, kimi, xing)."},
					"max_steps": {"type": "integer", "minimum": 1, "maximum": 30, "description": "Optional maximum tool-loop turns (default 25, max 30)."},
					"timeout_sec": {"type": "integer", "minimum": 10, "maximum": 600, "description": "Optional overall task timeout in seconds (10-600; inherits any earlier host deadline)."}
				},
				"required": ["task", "workspace_root"]
			}`),
		},
		{
			Name:        ToolStatus,
			Description: "Inspect local authentication state, token expiry, risk circuit breaker status, and optionally refresh remote TeleAgent points balance and model catalog.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"refresh_remote": {"type": "boolean", "description": "When true (default), fetch latest account info, points balance, and model catalog if authenticated and circuit is closed."}
				}
			}`),
		},
		{
			Name:        ToolLogin,
			Description: "Get official TeleAgent login instructions or validate and save an X-Token / callback URL (and optional static channel key) into auth.json (0600). Prefer local terminal 'agy-teleagent-mcp login --stdin' to avoid placing plaintext tokens in chat logs.",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"token_input": {"type": "string", "description": "Optional X-Token (<tenant>:<JWT>) or callback URL containing token=. Omit to get official login URL and safe terminal import instructions."},
					"channel_key": {"type": "string", "description": "Optional static sk-* gateway channel key."},
					"scan_asar_path": {"type": "string", "description": "Optional local path to official TeleAgent app.asar for read-only channel key extraction."},
					"reset_circuit": {"type": "boolean", "description": "When true (default), reset the persistent risk circuit breaker after saving credentials."}
				}
			}`),
		},
	}
}

func (s *Server) writeResult(id json.RawMessage, result any) error {
	return s.writeFrame(RPCResponse{
		JSONRPC: JSONRPCVersion,
		ID:      id,
		Result:  result,
	})
}

func (s *Server) writeError(id json.RawMessage, code int, message string) error {
	return s.writeFrame(RPCResponse{
		JSONRPC: JSONRPCVersion,
		ID:      id,
		Error: &RPCError{
			Code:    code,
			Message: auth.RedactText(message),
		},
	})
}

func (s *Server) writeFrame(resp RPCResponse) error {
	payload, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	payload = append(payload, '\n')

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err = s.out.Write(payload)
	return err
}

func (s *Server) logf(format string, args ...any) {
	if s.logWriter == nil {
		return
	}
	msg := auth.RedactText(fmt.Sprintf(format, args...))
	s.logMu.Lock()
	defer s.logMu.Unlock()
	_, _ = fmt.Fprintf(s.logWriter, "[agy-teleagent-mcp] %s\n", msg)
}

func unmarshalToolArgs(raw json.RawMessage, dst any) error {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		trimmed = "{}"
	}
	if err := json.Unmarshal([]byte(trimmed), dst); err != nil {
		return fmt.Errorf("invalid tool arguments: %w", err)
	}
	return nil
}

func okToolResult(text string) CallToolResult {
	return CallToolResult{
		Content: []ToolContent{{Type: "text", Text: text}},
		IsError: false,
	}
}

func errorToolResult(err error) CallToolResult {
	return errorTextToolResult(RedactError(err))
}

func errorTextToolResult(text string) CallToolResult {
	return CallToolResult{
		Content: []ToolContent{{Type: "text", Text: auth.RedactText(text)}},
		IsError: true,
	}
}
