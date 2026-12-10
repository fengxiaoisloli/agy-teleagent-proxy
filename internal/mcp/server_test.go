package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/auth"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/config"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/guard"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/teleagent"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/tools"
)

type mockBackend struct {
	mu           sync.Mutex
	guard        *guard.Guard
	chatFn       func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error)
	syncFn       func(ctx context.Context) (*auth.State, error)
	syncCalls    atomic.Int32
	loadCredsCnt atomic.Int32
}

func (m *mockBackend) ChatCompletions(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
	m.mu.Lock()
	fn := m.chatFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return &teleagent.ChatCompletionResult{
		Model:   req.Model,
		Content: "mock-answer",
		Usage:   &teleagent.Usage{PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15},
	}, nil
}

func (m *mockBackend) SyncState(ctx context.Context) (*auth.State, error) {
	m.syncCalls.Add(1)
	m.mu.Lock()
	fn := m.syncFn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx)
	}
	return &auth.State{
		Authenticated:   true,
		AccountName:     "alice_ent",
		PointsBalance:   1000,
		PlanDisplayName: "Standard",
		LastCheckedAt:   time.Now().UTC(),
	}, nil
}

func (m *mockBackend) LoadCredentials() (*auth.Credentials, error) {
	m.loadCredsCnt.Add(1)
	return nil, nil
}

func (m *mockBackend) Guard() *guard.Guard {
	return m.guard
}

func makeTestJWT(t *testing.T, tenant, sigSuffix string, exp time.Time) string {
	return makeTestJWTForAccount(t, tenant, "alice_ent", "u-99", sigSuffix, exp)
}

func makeTestJWTForAccount(t *testing.T, tenant, accountName, accountID, sigSuffix string, exp time.Time) string {
	t.Helper()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payBytes, err := json.Marshal(map[string]any{
		"tenant":      tenant,
		"accountName": accountName,
		"accountId":   accountID,
		"exp":         exp.Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	pay := base64.RawURLEncoding.EncodeToString(payBytes)
	return tenant + ":" + hdr + "." + pay + ".SecretSig" + sigSuffix
}

type pipeHarness struct {
	t         *testing.T
	clientW   *io.PipeWriter
	clientR   *bufio.Reader
	stderrBuf *bytes.Buffer
	rawLines  []string
	done      chan error
	cancel    context.CancelFunc
}

func startPipeServer(t *testing.T, cfg *config.Config, backend Backend) *pipeHarness {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var stderrBuf bytes.Buffer

	srv, err := NewServer(ServerOptions{
		Config:          cfg,
		Backend:         backend,
		In:              inR,
		Out:             outW,
		LogWriter:       &stderrBuf,
		Version:         "test-0.1.0",
		DisableAutoAsar: true,
	})
	if err != nil {
		t.Fatalf("NewServer error: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		err := srv.Serve(ctx)
		_ = outW.Close()
		done <- err
	}()

	return &pipeHarness{
		t:         t,
		clientW:   inW,
		clientR:   bufio.NewReader(outR),
		stderrBuf: &stderrBuf,
		done:      done,
		cancel:    cancel,
	}
}

func (h *pipeHarness) send(payload any) {
	h.t.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		h.t.Fatal(err)
	}
	b = append(b, '\n')
	if _, err := h.clientW.Write(b); err != nil {
		h.t.Fatalf("write frame error: %v", err)
	}
}

func (h *pipeHarness) recv() RPCResponse {
	h.t.Helper()
	line, err := h.clientR.ReadString('\n')
	if err != nil {
		h.t.Fatalf("read response frame error: %v", err)
	}
	trimmed := strings.TrimRight(line, "\r\n")
	h.rawLines = append(h.rawLines, trimmed)

	// Assert strict JSON-RPC 2.0 object on every stdout line.
	var generic map[string]any
	if err := json.Unmarshal([]byte(trimmed), &generic); err != nil {
		h.t.Fatalf("stdout emitted non-JSON line %q: %v", trimmed, err)
	}
	if generic["jsonrpc"] != "2.0" {
		h.t.Fatalf("stdout line missing jsonrpc=2.0: %s", trimmed)
	}

	var resp RPCResponse
	if err := json.Unmarshal([]byte(trimmed), &resp); err != nil {
		h.t.Fatalf("unmarshal RPCResponse: %v", err)
	}
	return resp
}

func (h *pipeHarness) closeAndAssert() {
	h.t.Helper()
	_ = h.clientW.Close()
	select {
	case err := <-h.done:
		if err != nil {
			h.t.Fatalf("Server.Serve returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		h.cancel()
		h.t.Fatalf("Server.Serve did not exit cleanly after stdin EOF")
	}
}

func decodeToolResult(t *testing.T, resp RPCResponse) CallToolResult {
	t.Helper()
	if resp.Error != nil {
		t.Fatalf("unexpected RPC protocol error: %+v", resp.Error)
	}
	b, err := json.Marshal(resp.Result)
	if err != nil {
		t.Fatal(err)
	}
	var out CallToolResult
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal CallToolResult: %v", err)
	}
	return out
}

func TestMCPStdioLifecycleAndAllFiveTools(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "app.go"), []byte("package app\nfunc Add(a, b int) int { return a + b }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Build a fake app.asar file for scan_asar_path testing.
	asarKey := "sk-TestAsarKey1234567890"
	asarPath := filepath.Join(t.TempDir(), "app.asar")
	if err := os.WriteFile(asarPath, []byte(`{"provider":"NewApi","apiKey":"`+asarKey+`"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	g, err := guard.New(guard.Options{DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	// Trip circuit initially to test status blocking and login reset.
	if err := g.Trip(guard.CodeSignatureInvalid, "bad sig with token=corp01:eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.RawLeakSig12345"); err != nil {
		t.Fatal(err)
	}

	var stepCounter atomic.Int32
	backend := &mockBackend{
		guard: g,
		chatFn: func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
			if len(req.Tools) == 0 {
				// teleagent_ask
				return &teleagent.ChatCompletionResult{
					Model:   req.Model,
					Content: "Ask response from " + req.Model,
					Usage:   &teleagent.Usage{PromptTokens: 20, CompletionTokens: 10, TotalTokens: 30},
				}, nil
			}
			// Distinguish readonly (4 tools), coder (6 tools), vs exec (7 tools).
			if len(req.Tools) == 4 {
				if stepCounter.Add(1) == 1 {
					return &teleagent.ChatCompletionResult{
						Model: req.Model,
						ToolCalls: []teleagent.ToolCall{
							{ID: "r1", Function: teleagent.ToolCallFunction{Name: tools.ToolReadFile, Arguments: `{"path":"app.go"}`}},
						},
					}, nil
				}
				return &teleagent.ChatCompletionResult{
					Model:   req.Model,
					Content: "Research complete: Add sums two ints.",
					Usage:   &teleagent.Usage{PromptTokens: 50, CompletionTokens: 15, TotalTokens: 65},
				}, nil
			}
			if len(req.Tools) == 7 {
				// Exec mode (7 tools): edit + run_command.
				if len(req.Messages) == 2 {
					return &teleagent.ChatCompletionResult{
						Model: req.Model,
						ToolCalls: []teleagent.ToolCall{
							{ID: "e1", Function: teleagent.ToolCallFunction{Name: tools.ToolWriteFile, Arguments: `{"path":"mul.go","content":"package app\nfunc Mul(a, b int) int { return a * b }\n"}`}},
							{ID: "e2", Function: teleagent.ToolCallFunction{Name: tools.ToolRunCommand, Arguments: `{"program":"go","args":["version"]}`}},
						},
					}, nil
				}
				return &teleagent.ChatCompletionResult{
					Model:   req.Model,
					Content: "Implemented Mul in mul.go and verified go toolchain.",
					Usage:   &teleagent.Usage{PromptTokens: 70, CompletionTokens: 20, TotalTokens: 90},
				}, nil
			}
			// Coder mode (6 tools).
			if len(req.Messages) == 2 {
				return &teleagent.ChatCompletionResult{
					Model: req.Model,
					ToolCalls: []teleagent.ToolCall{
						{ID: "c1", Function: teleagent.ToolCallFunction{Name: tools.ToolWriteFile, Arguments: `{"path":"sub.go","content":"package app\nfunc Sub(a, b int) int { return a - b }\n"}`}},
					},
				}, nil
			}
			return &teleagent.ChatCompletionResult{
				Model:   req.Model,
				Content: "Implemented Sub in sub.go.",
				Usage:   &teleagent.Usage{PromptTokens: 60, CompletionTokens: 25, TotalTokens: 85},
			}, nil
		},
	}

	cfg := &config.Config{
		DataDir:      dataDir,
		DefaultModel: "qwen4-max",
	}

	h := startPipeServer(t, cfg, backend)

	// 1. initialize
	h.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": "2025-03-26"},
	})
	initResp := h.recv()
	if initResp.Error != nil {
		t.Fatalf("initialize error: %+v", initResp.Error)
	}
	initBytes, _ := json.Marshal(initResp.Result)
	if !strings.Contains(string(initBytes), `"protocolVersion":"2025-03-26"`) || !strings.Contains(string(initBytes), `"agy-teleagent-mcp"`) {
		t.Errorf("unexpected initialize result: %s", string(initBytes))
	}

	// 2. notifications/initialized (must produce NO response)
	h.send(map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	})

	// 3. ping
	h.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "ping",
	})
	pingResp := h.recv()
	if string(pingResp.ID) != "2" || pingResp.Error != nil {
		t.Fatalf("unexpected ping response: %+v", pingResp)
	}

	// 4. tools/list
	h.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/list",
	})
	listResp := h.recv()
	listBytes, _ := json.Marshal(listResp.Result)
	var listRes ToolsListResult
	if err := json.Unmarshal(listBytes, &listRes); err != nil {
		t.Fatal(err)
	}
	if len(listRes.Tools) != 6 {
		t.Fatalf("tools/list count = %d, want 6", len(listRes.Tools))
	}
	hasExecTool := false
	for _, td := range listRes.Tools {
		if td.Name == ToolExec {
			hasExecTool = true
		}
	}
	if !hasExecTool {
		t.Fatalf("tools/list missing %s", ToolExec)
	}

	// 5. teleagent_status before login (must NOT call SyncState)
	h.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params":  map[string]any{"name": ToolStatus, "arguments": map[string]any{"refresh_remote": true}},
	})
	stRes := decodeToolResult(t, h.recv())
	if stRes.IsError || !strings.Contains(stRes.Content[0].Text, "未登录") || backend.syncCalls.Load() != 0 {
		t.Fatalf("unauthenticated status unexpected: isErr=%v syncCalls=%d text=%s", stRes.IsError, backend.syncCalls.Load(), stRes.Content[0].Text)
	}
	if strings.Contains(stRes.Content[0].Text, "RawLeakSig12345") {
		t.Fatalf("status leaked raw JWT from circuit reason: %s", stRes.Content[0].Text)
	}

	// 6. teleagent_login without token_input -> guidance with official URL
	h.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "tools/call",
		"params":  map[string]any{"name": ToolLogin, "arguments": map[string]any{}},
	})
	guideRes := decodeToolResult(t, h.recv())
	if guideRes.IsError || !strings.Contains(guideRes.Content[0].Text, OfficialAuthURL) {
		t.Fatalf("login guidance missing official URL: %+v", guideRes)
	}

	// 7. teleagent_login with token_input + scan_asar_path + reset_circuit=true
	rawTok := makeTestJWT(t, "corp01", "MustNotAppearInOutput999", time.Now().UTC().Add(5*24*time.Hour))
	h.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      6,
		"method":  "tools/call",
		"params": map[string]any{
			"name": ToolLogin,
			"arguments": map[string]any{
				"token_input":    "teleai-cowork://auth?token=" + rawTok,
				"scan_asar_path": asarPath,
				"reset_circuit":  true,
			},
		},
	})
	loginRes := decodeToolResult(t, h.recv())
	if loginRes.IsError {
		t.Fatalf("teleagent_login failed: %+v", loginRes)
	}
	loginText := loginRes.Content[0].Text
	if strings.Contains(loginText, "MustNotAppearInOutput999") || strings.Contains(loginText, asarKey) {
		t.Fatalf("teleagent_login leaked raw token or channel key in output:\n%s", loginText)
	}
	if !strings.Contains(loginText, "alice_ent") || !strings.Contains(loginText, "scan_asar") || !strings.Contains(loginText, "已重置") {
		t.Errorf("teleagent_login output missing expected summary:\n%s", loginText)
	}
	if g.Status().Open {
		t.Errorf("circuit breaker should be closed after login with reset_circuit=true")
	}

	// 8. teleagent_status after login -> refreshes remote
	h.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      7,
		"method":  "tools/call",
		"params":  map[string]any{"name": ToolStatus, "arguments": map[string]any{"refresh_remote": true}},
	})
	stOnline := decodeToolResult(t, h.recv())
	if stOnline.IsError || backend.syncCalls.Load() != 1 || !strings.Contains(stOnline.Content[0].Text, "1000") {
		t.Fatalf("online status unexpected: isErr=%v calls=%d text=%s", stOnline.IsError, backend.syncCalls.Load(), stOnline.Content[0].Text)
	}
	if strings.Contains(stOnline.Content[0].Text, "MustNotAppearInOutput999") || strings.Contains(stOnline.Content[0].Text, asarKey) {
		t.Fatalf("status leaked secret material")
	}

	// 9. teleagent_ask
	h.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      8,
		"method":  "tools/call",
		"params":  map[string]any{"name": ToolAsk, "arguments": map[string]any{"prompt": "hello", "model": "kimi"}},
	})
	askRes := decodeToolResult(t, h.recv())
	if askRes.IsError || !strings.Contains(askRes.Content[0].Text, "kimi-k3.1-pro-a") {
		t.Fatalf("teleagent_ask unexpected: %+v", askRes)
	}

	// 10. teleagent_research
	h.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      9,
		"method":  "tools/call",
		"params":  map[string]any{"name": ToolResearch, "arguments": map[string]any{"task": "read app.go", "workspace_root": workDir}},
	})
	resRes := decodeToolResult(t, h.recv())
	if resRes.IsError || !strings.Contains(resRes.Content[0].Text, "Research complete") || !strings.Contains(resRes.Content[0].Text, "read_file") {
		t.Fatalf("teleagent_research unexpected: %+v", resRes)
	}

	// 11. teleagent_coder
	h.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      10,
		"method":  "tools/call",
		"params":  map[string]any{"name": ToolCoder, "arguments": map[string]any{"task": "add Sub", "workspace_root": workDir}},
	})
	coderRes := decodeToolResult(t, h.recv())
	if coderRes.IsError || !strings.Contains(coderRes.Content[0].Text, "sub.go") || !strings.Contains(coderRes.Content[0].Text, "修改文件清单") {
		t.Fatalf("teleagent_coder unexpected: %+v", coderRes)
	}

	// 12. teleagent_exec
	h.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      11,
		"method":  "tools/call",
		"params":  map[string]any{"name": ToolExec, "arguments": map[string]any{"task": "add Mul and check go version", "workspace_root": workDir}},
	})
	execRes := decodeToolResult(t, h.recv())
	if execRes.IsError || !strings.Contains(execRes.Content[0].Text, "mul.go") || !strings.Contains(execRes.Content[0].Text, "run_command") || !strings.Contains(execRes.Content[0].Text, "修改文件清单") {
		t.Fatalf("teleagent_exec unexpected: %+v", execRes)
	}

	h.closeAndAssert()
}

func TestMCPNotificationCancelledAndStderrRedaction(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	g, err := guard.New(guard.Options{DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}

	started := make(chan struct{})
	cancelled := make(chan struct{})
	secretToken := makeTestJWT(t, "corp01", "ErrorLeakSecretXYZ", time.Now().UTC().Add(24*time.Hour))

	backend := &mockBackend{
		guard: g,
		chatFn: func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
			if strings.Contains(req.Messages[0].Content, "slow") {
				close(started)
				<-ctx.Done()
				close(cancelled)
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("upstream failed with X-Token: %s and key sk-AbCdEfGhIjKlMnOpQrSt", secretToken)
		},
	}

	h := startPipeServer(t, &config.Config{DataDir: dataDir}, backend)

	// Start a slow tools/call with string ID "slow-1".
	h.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      "slow-1",
		"method":  "tools/call",
		"params":  map[string]any{"name": ToolAsk, "arguments": map[string]any{"prompt": "slow task"}},
	})

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("slow tool call did not start in time")
	}

	// Send notifications/cancelled for "slow-1".
	h.send(map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/cancelled",
		"params":  map[string]any{"requestId": "slow-1", "reason": "user aborted"},
	})

	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("notifications/cancelled did not cancel in-flight tool call")
	}

	// Send a failing call whose error embeds raw token & sk-* key; verify isError=true and full redaction.
	h.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      "err-1",
		"method":  "tools/call",
		"params":  map[string]any{"name": ToolAsk, "arguments": map[string]any{"prompt": "trigger error"}},
	})
	errResp := h.recv()
	if string(errResp.ID) != `"err-1"` {
		t.Fatalf("expected response for err-1 (and NO response for cancelled slow-1), got id=%s", string(errResp.ID))
	}
	toolErr := decodeToolResult(t, errResp)
	if !toolErr.IsError {
		t.Fatalf("expected isError=true")
	}
	if strings.Contains(toolErr.Content[0].Text, "ErrorLeakSecretXYZ") || strings.Contains(toolErr.Content[0].Text, "sk-AbCdEfGhIjKlMnOpQrSt") {
		t.Fatalf("error response leaked secret material: %s", toolErr.Content[0].Text)
	}

	h.closeAndAssert()

	// Verify log output went to stderr (not stdout) and contains cancellation log without secrets.
	stderrText := h.stderrBuf.String()
	if !strings.Contains(stderrText, "cancelled in-flight request") {
		t.Errorf("expected cancellation log on stderr, got: %q", stderrText)
	}
	if strings.Contains(stderrText, "ErrorLeakSecretXYZ") {
		t.Errorf("stderr leaked secret material: %s", stderrText)
	}
}

func TestStatusBlocksRemoteCallWhenCircuitOpenEvenIfAuthenticated(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	g, err := guard.New(guard.Options{DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Trip(guard.CodeAccountRestricted, "40109 restricted"); err != nil {
		t.Fatal(err)
	}

	tok := makeTestJWT(t, "corp01", "CircuitOpenTest", time.Now().UTC().Add(3*24*time.Hour))
	creds := &auth.Credentials{Token: tok, ExpiresAt: time.Now().UTC().Add(3 * 24 * time.Hour)}
	if _, err := auth.EnsureDeviceIdentity(creds); err != nil {
		t.Fatal(err)
	}
	if err := auth.SaveCredentials(dataDir, creds); err != nil {
		t.Fatal(err)
	}

	backend := &mockBackend{guard: g}
	report := CollectStatus(context.Background(), &config.Config{DataDir: dataDir}, backend, true)
	if !report.Authenticated || !report.CircuitOpen || report.CircuitCode != guard.CodeAccountRestricted {
		t.Fatalf("unexpected report: %+v", report)
	}
	if backend.syncCalls.Load() != 0 {
		t.Fatalf("CollectStatus called remote SyncState while circuit was open: %d", backend.syncCalls.Load())
	}
}

func TestDetectWindowsAsarPaths(t *testing.T) {
	t.Parallel()

	env := map[string]string{
		"LOCALAPPDATA":      `C:\Users\alice\AppData\Local`,
		"ProgramFiles":      `C:\Program Files`,
		"ProgramFiles(x86)": `C:\Program Files (x86)`,
	}
	paths := detectWindowsAsarPaths(func(k string) string { return env[k] })

	// Verify deduplication (case-insensitive).
	seen := make(map[string]bool, len(paths))
	for _, p := range paths {
		key := strings.ToLower(p)
		if seen[key] {
			t.Fatalf("duplicate candidate path returned: %s", p)
		}
		seen[key] = true
	}

	// Verify key expected candidates across env dirs and C:/D:/E:/F: drives.
	wantPresent := []string{
		filepath.Join(env["LOCALAPPDATA"], "Programs", "TeleAgent", "resources", "app.asar"),
		joinWindowsDrive("C:", "Program Files", "TeleAgent", "resources", "app.asar"),
		joinWindowsDrive("D:", "Program Files", "TeleAgent", "resources", "app.asar"),
		joinWindowsDrive("D:", "Program Files (x86)", "TeleAgent", "resources", "app.asar"),
		joinWindowsDrive("D:", "TeleAgent", "resources", "app.asar"),
		joinWindowsDrive("E:", "Program Files", "TeleAgent", "resources", "app.asar"),
		joinWindowsDrive("F:", "TeleAgent", "resources", "app.asar"),
	}
	for _, w := range wantPresent {
		if !seen[strings.ToLower(filepath.Clean(w))] {
			t.Errorf("expected candidate path %q not found in %v", w, paths)
		}
	}

	// When env vars are all empty, common drive candidates (4 drives x 3 subpaths = 12) are still produced.
	driveOnly := detectWindowsAsarPaths(func(string) string { return "" })
	if len(driveOnly) != 12 {
		t.Fatalf("expected 12 drive-only candidates, got %d: %v", len(driveOnly), driveOnly)
	}
}

func TestExecuteLoginClearsStaleExpiryAndCrossAccountState(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	now := time.Now().UTC()

	// Seed an old session whose 90-day AbsoluteExpiresAt has already elapsed, plus cached old account state.
	oldDeviceID := "aabbccddeeff"
	oldInstallID := "11111111-2222-4333-8444-555555555555"
	oldCreds := &auth.Credentials{
		Token:             makeTestJWTForAccount(t, "corpOld", "alice_old", "u-old", "OldSig123", now.Add(-48*time.Hour)),
		DeviceID:          oldDeviceID,
		InstallID:         oldInstallID,
		ChannelKey:        "sk-ReusableChannelKey0001",
		AccountName:       "alice_old",
		AccountID:         "u-old",
		Tenant:            "corpOld",
		ExpiresAt:         now.Add(-48 * time.Hour),
		AbsoluteExpiresAt: now.Add(-24 * time.Hour),
		LastRefreshedAt:   now.Add(-72 * time.Hour),
	}
	if err := auth.SaveCredentials(dataDir, oldCreds); err != nil {
		t.Fatal(err)
	}
	oldState := &auth.State{
		Authenticated:      true,
		AccountName:        "alice_old",
		ExpiresAt:          oldCreds.ExpiresAt,
		AbsoluteExpiresAt:  oldCreds.AbsoluteExpiresAt,
		PointsBalance:      17890.5,
		PlanDisplayName:    "旧企业套餐",
		MaxConcurrentTasks: 2,
		LastErrorCode:      40115,
		Models: []auth.ModelSummary{
			{ID: "stale-old-account-model", DisplayName: "Stale"},
		},
		LastCheckedAt: now.Add(-1 * time.Hour),
	}
	if err := auth.SaveState(dataDir, oldState); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{DataDir: dataDir}
	client, err := teleagent.NewClient(teleagent.ClientOptions{
		Config:  cfg,
		NowFunc: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Re-login with a brand new account and fresh 7-day token.
	newExp := now.Add(7 * 24 * time.Hour).Truncate(time.Second)
	newTok := makeTestJWTForAccount(t, "corpNew", "bob_new", "u-new", "NewSig999", newExp)
	res, err := ExecuteLogin(cfg, client, LoginInput{
		TokenInput:   newTok,
		ResetCircuit: true,
	})
	if err != nil {
		t.Fatalf("ExecuteLogin error: %v", err)
	}
	if res.AccountName != "bob_new" || res.Tenant != "corpNew" {
		t.Fatalf("unexpected LoginResult identity: %+v", res)
	}

	savedCreds, err := auth.LoadCredentials(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if savedCreds.DeviceID != oldDeviceID || savedCreds.InstallID != oldInstallID {
		t.Fatalf("stable device identity not preserved: got (%s, %s)", savedCreds.DeviceID, savedCreds.InstallID)
	}
	if savedCreds.ChannelKey != "sk-ReusableChannelKey0001" {
		t.Fatalf("reusable ChannelKey not preserved: %q", savedCreds.ChannelKey)
	}
	if !savedCreds.AbsoluteExpiresAt.IsZero() {
		t.Fatalf("AbsoluteExpiresAt was inherited instead of cleared: %v", savedCreds.AbsoluteExpiresAt)
	}
	if !savedCreds.LastRefreshedAt.IsZero() {
		t.Fatalf("LastRefreshedAt was inherited instead of cleared: %v", savedCreds.LastRefreshedAt)
	}
	if savedCreds.AccountName != "bob_new" || savedCreds.AccountID != "u-new" || savedCreds.Tenant != "corpNew" {
		t.Fatalf("saved credentials identity mismatch: %+v", savedCreds)
	}

	// EnsureFreshToken must succeed locally and NOT report ErrReloginRequired from stale AbsoluteExpiresAt.
	freshCreds, err := client.EnsureFreshToken(context.Background())
	if err != nil {
		t.Fatalf("EnsureFreshToken after re-login failed: %v", err)
	}
	if freshCreds.Token != newTok {
		t.Fatalf("EnsureFreshToken returned unexpected token")
	}

	// Verify state.json wiped stale account name, balance, plan, concurrency, error code, and stale models.
	savedState, err := auth.LoadState(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if !savedState.Authenticated || savedState.AccountName != "bob_new" {
		t.Fatalf("state.json account mismatch: %+v", savedState)
	}
	if savedState.PointsBalance != 0 || savedState.PlanDisplayName != "" || savedState.MaxConcurrentTasks != 0 || savedState.LastErrorCode != 0 {
		t.Fatalf("state.json retained stale cross-account cache: %+v", savedState)
	}
	if !savedState.AbsoluteExpiresAt.IsZero() {
		t.Fatalf("state.json retained stale AbsoluteExpiresAt: %v", savedState.AbsoluteExpiresAt)
	}
	for _, m := range savedState.Models {
		if m.ID == "stale-old-account-model" {
			t.Fatalf("state.json retained stale model cache from previous account")
		}
	}
}

func TestExecuteLoginFailurePreservesExistingAuthAndCircuit(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	now := time.Now().UTC()

	origCreds := &auth.Credentials{
		Token:       makeTestJWT(t, "corp01", "OriginalKeep123", now.Add(5*24*time.Hour)),
		DeviceID:    "aabbccddeeff",
		InstallID:   "11111111-2222-4333-8444-555555555555",
		AccountName: "alice_ent",
		Tenant:      "corp01",
		ExpiresAt:   now.Add(5 * 24 * time.Hour),
	}
	if err := auth.SaveCredentials(dataDir, origCreds); err != nil {
		t.Fatal(err)
	}
	g, err := guard.New(guard.Options{DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Trip(guard.CodeSignatureInvalid, "existing open circuit"); err != nil {
		t.Fatal(err)
	}

	authBefore, err := os.ReadFile(auth.AuthFilePath(dataDir))
	if err != nil {
		t.Fatal(err)
	}
	circuitPath := filepath.Join(dataDir, "circuit.json")
	circuitBefore, err := os.ReadFile(circuitPath)
	if err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{DataDir: dataDir}
	backend := &mockBackend{guard: g}

	// Attempt login with truncated/malformed input while requesting circuit reset.
	if _, err := ExecuteLogin(cfg, backend, LoginInput{
		TokenInput:   "corp01:eyJhbGciOiJIUzI1NiJ9.eyJ0cnVuY2F0ZWQ.Sig123",
		ResetCircuit: true,
	}); err == nil {
		t.Fatal("expected ExecuteLogin to reject truncated token")
	}

	authAfter, err := os.ReadFile(auth.AuthFilePath(dataDir))
	if err != nil {
		t.Fatal(err)
	}
	circuitAfter, err := os.ReadFile(circuitPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(authBefore, authAfter) {
		t.Fatalf("failed ExecuteLogin mutated auth.json")
	}
	if !bytes.Equal(circuitBefore, circuitAfter) || !g.Status().Open {
		t.Fatalf("failed ExecuteLogin mutated circuit.json or reset open circuit")
	}
}

func TestCoderMidFlightFailureReportsModifiedFilesAndTrace(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	workDir := t.TempDir()

	g, err := guard.New(guard.Options{DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}

	var round atomic.Int32
	backend := &mockBackend{
		guard: g,
		chatFn: func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
			if round.Add(1) == 1 {
				return &teleagent.ChatCompletionResult{
					Model: req.Model,
					ToolCalls: []teleagent.ToolCall{
						{
							ID: "w1",
							Function: teleagent.ToolCallFunction{
								Name:      tools.ToolWriteFile,
								Arguments: `{"path":"partial.go","content":"package app\nfunc Partial() {}\n"}`,
							},
						},
					},
					Usage: &teleagent.Usage{PromptTokens: 40, CompletionTokens: 15, TotalTokens: 55},
				}, nil
			}
			return nil, fmt.Errorf("upstream failed: %w", teleagent.ErrIncompleteStream)
		},
	}

	h := startPipeServer(t, &config.Config{DataDir: dataDir, DefaultModel: "qwen4-max"}, backend)
	h.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      "coder-fail-1",
		"method":  "tools/call",
		"params": map[string]any{
			"name": ToolCoder,
			"arguments": map[string]any{
				"task":           "Create partial.go",
				"workspace_root": workDir,
			},
		},
	})

	resp := h.recv()
	toolRes := decodeToolResult(t, resp)
	if !toolRes.IsError {
		t.Fatalf("expected isError=true when second turn fails, got: %+v", toolRes)
	}
	text := toolRes.Content[0].Text
	for _, want := range []string{
		"SSE stream ended prematurely",
		"partial.go",
		"write_file",
		"已落盘修改文件清单",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("coder failure response missing %q:\n%s", want, text)
		}
	}

	// Confirm the file really exists on disk as reported.
	if _, statErr := os.Stat(filepath.Join(workDir, "partial.go")); statErr != nil {
		t.Fatalf("expected partial.go on disk: %v", statErr)
	}

	h.closeAndAssert()
}

func TestLoginGuidanceRecommendsSafeTerminalImport(t *testing.T) {
	t.Parallel()

	guidance := FormatLoginGuidance(&config.Config{DataDir: "/tmp/teleagent-test"})
	for _, want := range []string{OfficialAuthURL, "login --stdin", "Get-Clipboard"} {
		if !strings.Contains(guidance, want) {
			t.Errorf("FormatLoginGuidance missing %q:\n%s", want, guidance)
		}
	}
	if strings.Contains(guidance, "'<tenant>:<JWT>' |") {
		t.Errorf("FormatLoginGuidance must not encourage plaintext token on shell command line:\n%s", guidance)
	}
}

func TestMCPWorkspaceAllowlistBlocksDisallowedRoots(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	base := t.TempDir()
	allowedRoot := filepath.Join(base, "allowed")
	allowedSub := filepath.Join(allowedRoot, "project")
	disallowedRoot := filepath.Join(base, "outside")
	if err := os.MkdirAll(allowedSub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(disallowedRoot, 0o755); err != nil {
		t.Fatal(err)
	}

	g, err := guard.New(guard.Options{DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	var chatCalls atomic.Int32
	backend := &mockBackend{
		guard: g,
		chatFn: func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
			chatCalls.Add(1)
			return &teleagent.ChatCompletionResult{
				Model:   req.Model,
				Content: "allowed-ok",
			}, nil
		},
	}

	h := startPipeServer(t, &config.Config{
		DataDir:           dataDir,
		DefaultModel:      "qwen4-max",
		AllowedWorkspaces: []string{allowedRoot},
	}, backend)

	for i, toolName := range []string{ToolResearch, ToolCoder, ToolExec} {
		h.send(map[string]any{
			"jsonrpc": "2.0",
			"id":      i + 1,
			"method":  "tools/call",
			"params": map[string]any{
				"name": toolName,
				"arguments": map[string]any{
					"task":           "inspect outside",
					"workspace_root": disallowedRoot,
				},
			},
		})
		res := decodeToolResult(t, h.recv())
		if !res.IsError || !strings.Contains(res.Content[0].Text, "not within allowed workspaces") {
			t.Fatalf("%s on disallowed workspace unexpected result: %+v", toolName, res)
		}
	}
	if chatCalls.Load() != 0 {
		t.Fatalf("disallowed workspace unexpectedly reached backend (%d calls)", chatCalls.Load())
	}

	// Subdirectory under allowedRoot must succeed.
	h.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params": map[string]any{
			"name": ToolResearch,
			"arguments": map[string]any{
				"task":           "inspect allowed",
				"workspace_root": allowedSub,
			},
		},
	})
	okRes := decodeToolResult(t, h.recv())
	if okRes.IsError || !strings.Contains(okRes.Content[0].Text, "allowed-ok") {
		t.Fatalf("allowed subdirectory failed: %+v", okRes)
	}

	h.closeAndAssert()
}

func TestMCPTaskTimeoutStopsQueueAndReportsPartialWrites(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	workDir := t.TempDir()

	// Configure a guard with MaxConcurrency=1 and hold its only slot on the second turn
	// so the task timeout must abort waiting in guard.Acquire and return modified files.
	g, err := guard.New(guard.Options{
		DataDir:        dataDir,
		MaxConcurrency: 1,
		MinInterval:    500 * time.Millisecond,
		JitterMax:      0,
	})
	if err != nil {
		t.Fatal(err)
	}

	var round atomic.Int32
	holdDone := make(chan struct{})
	defer close(holdDone)

	backend := &mockBackend{
		guard: g,
		chatFn: func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
			if round.Add(1) == 1 {
				return &teleagent.ChatCompletionResult{
					Model: req.Model,
					ToolCalls: []teleagent.ToolCall{
						{
							ID: "w1",
							Function: teleagent.ToolCallFunction{
								Name:      tools.ToolWriteFile,
								Arguments: `{"path":"timeout_saved.go","content":"package app\nfunc Saved() {}\n"}`,
							},
						},
					},
				}, nil
			}
			// Occupy the single guard slot on another goroutine, then try to acquire with task ctx.
			releaseHolder, acqErr := g.Acquire(context.Background())
			if acqErr != nil {
				return nil, acqErr
			}
			defer releaseHolder()

			releaseWaiter, err := g.Acquire(ctx)
			if err != nil {
				return nil, err
			}
			releaseWaiter()
			return &teleagent.ChatCompletionResult{Model: req.Model, Content: "unexpected"}, nil
		},
	}

	srv, err := NewServer(ServerOptions{
		Config:          &config.Config{DataDir: dataDir, DefaultModel: "qwen4-max"},
		Backend:         backend,
		DisableAutoAsar: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify timeout_sec is exposed in MCP schemas for all subagent tools.
	for _, toolDef := range srv.toolCatalog() {
		if toolDef.Name == ToolResearch || toolDef.Name == ToolCoder || toolDef.Name == ToolExec {
			if !strings.Contains(string(toolDef.InputSchema), `"timeout_sec"`) {
				t.Errorf("%s schema missing timeout_sec: %s", toolDef.Name, string(toolDef.InputSchema))
			}
		}
	}

	// 1. Server task timeout fires while waiting on guard.Acquire and returns saved file list.
	srv.taskTimeoutOverride = 120 * time.Millisecond
	argsJSON, _ := json.Marshal(map[string]any{
		"task":           "Create file then queue",
		"workspace_root": workDir,
	})
	res := srv.callCoder(context.Background(), argsJSON)
	if !res.IsError {
		t.Fatalf("expected isError=true on task timeout, got: %+v", res)
	}
	text := res.Content[0].Text
	for _, want := range []string{"deadline exceeded", "timeout", "timeout_saved.go", "已落盘修改文件清单"} {
		if !strings.Contains(text, want) {
			t.Errorf("timeout response missing %q:\n%s", want, text)
		}
	}

	// 2. Host context with an earlier deadline takes precedence over larger timeout_sec.
	srv.taskTimeoutOverride = 0
	round.Store(1) // Go straight to blocking guard wait.
	hostCtx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()

	argsWithLargeTimeout, _ := json.Marshal(map[string]any{
		"task":           "Respect host deadline",
		"workspace_root": workDir,
		"timeout_sec":    600,
	})
	start := time.Now()
	hostRes := srv.callResearch(hostCtx, argsWithLargeTimeout)
	elapsed := time.Since(start)
	if !hostRes.IsError || !strings.Contains(hostRes.Content[0].Text, "deadline exceeded") {
		t.Fatalf("expected host deadline error, got: %+v", hostRes)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("host deadline not honored: elapsed=%v", elapsed)
	}
}

func TestStatusReportDistinguishesCachedBalanceAndZero(t *testing.T) {
	t.Parallel()

	ts := time.Date(2026, 12, 10, 9, 30, 0, 0, time.UTC)

	// 1. Cached non-zero balance preserved when remote refresh fails.
	cachedReport := &StatusReport{
		Authenticated:    true,
		AccountName:      "alice",
		PointsBalance:    2500.5,
		PointsUpdatedAt:  ts,
		PlanDisplayName:  "Standard",
		RemoteError:      "HTTP 503 service unavailable",
		LastRefreshError: "HTTP 503 service unavailable",
	}
	cachedText := FormatStatusReport(cachedReport)
	for _, want := range []string{"2500.5", ts.Format(time.RFC3339), "沿用上次有效缓存", "HTTP 503"} {
		if !strings.Contains(cachedText, want) {
			t.Errorf("cached error status report missing %q:\n%s", want, cachedText)
		}
	}

	// 2. Remote failure with no prior cached balance must NOT look like confirmed 0.
	noCacheReport := &StatusReport{
		Authenticated:    true,
		AccountName:      "bob",
		PointsBalance:    0,
		RemoteError:      "HTTP 503 service unavailable",
		LastRefreshError: "HTTP 503 service unavailable",
	}
	noCacheText := FormatStatusReport(noCacheReport)
	if !strings.Contains(noCacheText, "非确认余额为 0") {
		t.Errorf("no-cache failure report should clearly distinguish failure from 0 balance:\n%s", noCacheText)
	}

	// 3. Genuine 0 balance after successful refresh shows 0.0 without failure warning.
	zeroReport := &StatusReport{
		Authenticated:   true,
		AccountName:     "alice",
		PointsBalance:   0,
		PointsUpdatedAt: ts,
		RemoteRefreshed: true,
	}
	zeroText := FormatStatusReport(zeroReport)
	if !strings.Contains(zeroText, "`0.0`") || strings.Contains(zeroText, "沿用上次有效缓存") || strings.Contains(zeroText, "非确认余额为 0") {
		t.Errorf("genuine zero balance report unexpected:\n%s", zeroText)
	}
}

func TestInFlightRefreshNeverOverwritesNewLogin(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	oldToken := makeTestJWTForAccount(t, "corp01", "alice_old", "acc-1", "OldSession1", now.Add(6*time.Hour))
	staleRefreshedToken := makeTestJWTForAccount(t, "corp01", "alice_old", "acc-1", "StaleRefreshed2", now.Add(7*24*time.Hour))
	newLoginToken := makeTestJWTForAccount(t, "corp02", "bob_new", "acc-2", "FreshLogin3", now.Add(7*24*time.Hour))

	refreshStarted := make(chan struct{})
	allowRefreshReturn := make(chan struct{})
	var lastUserInfoToken atomic.Value

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/superCowork/sapi/cowork/auth/token-refresh":
			close(refreshStarted)
			<-allowRefreshReturn
			_, _ = fmt.Fprintf(w, `{"code":0,"data":{"accessToken":%q,"expiresIn":604799,"absoluteExpiresAt":%d}}`, staleRefreshedToken, now.Add(89*24*time.Hour).Unix())
		case "/superCowork/sapi/cowork/user_info":
			lastUserInfoToken.Store(r.Header.Get("X-Token"))
			_, _ = w.Write([]byte(`{"code":0,"data":{"accountId":"acc-2","userName":"bob_new"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dataDir := t.TempDir()
	cfg := &config.Config{
		DataDir:         dataDir,
		BaseURL:         srv.URL + "/superCowork/sapi",
		AppVersion:      "3.1.1",
		ChannelKey:      "sk-MockChannelKey000001",
		DefaultModel:    "qwen4-max",
		MaxConcurrency:  1,
		MinInterval:     500 * time.Millisecond,
		JitterMax:       0,
		InferTimeout:    10 * time.Second,
		BusinessTimeout: 5 * time.Second,
	}

	// Initial login establishes Version=1 and an initial SessionID.
	if _, err := ExecuteLogin(cfg, nil, LoginInput{TokenInput: oldToken}); err != nil {
		t.Fatalf("initial ExecuteLogin error: %v", err)
	}
	initialCreds, err := auth.LoadCredentials(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if initialCreds.Version != 1 || initialCreds.SessionID == "" {
		t.Fatalf("expected Version=1 and non-empty SessionID after initial login, got %+v", initialCreds)
	}

	clientA, err := teleagent.NewClient(teleagent.ClientOptions{
		Config:  cfg,
		NowFunc: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := clientA.LoadCredentials(); err != nil {
		t.Fatal(err)
	}

	// Start Client A's token refresh in the background and pause it mid-flight on the mock server.
	refreshDone := make(chan struct{})
	var (
		refreshedCreds *auth.Credentials
		refreshErr     error
	)
	go func() {
		defer close(refreshDone)
		refreshedCreds, refreshErr = clientA.RefreshToken(context.Background())
	}()

	select {
	case <-refreshStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Client A refresh to start")
	}

	// While Client A's refresh is in flight (holding refresh.lock), an external ExecuteLogin
	// writes a brand new login session under auth.lock without blocking on refresh.lock.
	if _, err := ExecuteLogin(cfg, nil, LoginInput{TokenInput: newLoginToken}); err != nil {
		t.Fatalf("concurrent ExecuteLogin error: %v", err)
	}
	afterLoginCreds, err := auth.LoadCredentials(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if afterLoginCreds.Version != 2 || afterLoginCreds.SessionID == "" || afterLoginCreds.SessionID == initialCreds.SessionID {
		t.Fatalf("expected fresh login to advance Version=2 and new SessionID, got %+v (old=%q)", afterLoginCreds, initialCreds.SessionID)
	}

	// Release Client A's stale refresh response; CAS must refuse to overwrite the new login.
	close(allowRefreshReturn)
	<-refreshDone

	if refreshErr != nil {
		t.Fatalf("Client A RefreshToken returned unexpected error: %v", refreshErr)
	}
	if refreshedCreds.Token != newLoginToken || refreshedCreds.SessionID != afterLoginCreds.SessionID || refreshedCreds.Version != 2 {
		t.Fatalf("Client A did not adopt new login credentials: got %+v", refreshedCreds)
	}

	// Verify disk auth.json still holds the new login session, NOT staleRefreshedToken.
	finalDisk, err := auth.LoadCredentials(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if finalDisk.Token != newLoginToken || finalDisk.SessionID != afterLoginCreds.SessionID || finalDisk.Version != 2 {
		t.Fatalf("disk auth.json was overwritten by stale refresh: got %+v", finalDisk)
	}

	// Verify Client A's subsequent API request uses the new login token.
	if _, err := clientA.GetUserInfo(context.Background()); err != nil {
		t.Fatalf("Client A GetUserInfo after CAS adopt error: %v", err)
	}
	if got, _ := lastUserInfoToken.Load().(string); got != newLoginToken {
		t.Fatalf("Client A subsequent request used token %q, want newLoginToken", got)
	}
}

func TestMCPExecMidFlightFailureReportsModifiedFilesAndTrace(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	workDir := t.TempDir()

	g, err := guard.New(guard.Options{DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}

	var round atomic.Int32
	backend := &mockBackend{
		guard: g,
		chatFn: func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
			if round.Add(1) == 1 {
				return &teleagent.ChatCompletionResult{
					Model: req.Model,
					ToolCalls: []teleagent.ToolCall{
						{
							ID: "w1",
							Function: teleagent.ToolCallFunction{
								Name:      tools.ToolWriteFile,
								Arguments: `{"path":"exec_partial.go","content":"package app\nfunc PartialExec() {}\n"}`,
							},
						},
						{
							ID: "r1",
							Function: teleagent.ToolCallFunction{
								Name:      tools.ToolRunCommand,
								Arguments: `{"program":"go","args":["version"]}`,
							},
						},
					},
				}, nil
			}
			return nil, fmt.Errorf("upstream failed: %w", teleagent.ErrIncompleteStream)
		},
	}

	h := startPipeServer(t, &config.Config{DataDir: dataDir, DefaultModel: "qwen4-max"}, backend)
	h.send(map[string]any{
		"jsonrpc": "2.0",
		"id":      "exec-fail-1",
		"method":  "tools/call",
		"params": map[string]any{
			"name": ToolExec,
			"arguments": map[string]any{
				"task":           "Create file and check go version",
				"workspace_root": workDir,
			},
		},
	})

	resp := h.recv()
	toolRes := decodeToolResult(t, resp)
	if !toolRes.IsError {
		t.Fatalf("expected isError=true on mid-flight exec failure, got: %+v", toolRes)
	}
	text := toolRes.Content[0].Text
	for _, want := range []string{"TeleAgent Exec", "exec_partial.go", "run_command", "已落盘修改文件清单"} {
		if !strings.Contains(text, want) {
			t.Errorf("exec failure response missing %q:\n%s", want, text)
		}
	}

	h.closeAndAssert()
}
