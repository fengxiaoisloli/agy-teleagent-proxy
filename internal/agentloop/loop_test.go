package agentloop

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/config"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/teleagent"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/tools"
)

type mockCompleter struct {
	mu       sync.Mutex
	calls    []teleagent.ChatCompletionRequest
	handlers []func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error)
}

func (m *mockCompleter) ChatCompletions(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
	m.mu.Lock()
	idx := len(m.calls)
	// Deep-copy messages slice for later inspection.
	reqCopy := req
	reqCopy.Messages = append([]teleagent.ChatMessage(nil), req.Messages...)
	m.calls = append(m.calls, reqCopy)
	var fn func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error)
	if idx < len(m.handlers) {
		fn = m.handlers[idx]
	}
	m.mu.Unlock()

	if fn == nil {
		return &teleagent.ChatCompletionResult{
			Model:   req.Model,
			Content: "default done",
		}, nil
	}
	return fn(ctx, req)
}

func TestRunnerResearchMultiTurnLoop(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	mock := &mockCompleter{
		handlers: []func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error){
			func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
				if !req.Stream {
					t.Errorf("expected Stream=true by default")
				}
				if len(req.Tools) != 4 {
					t.Errorf("readonly tools len = %d, want 4", len(req.Tools))
				}
				return &teleagent.ChatCompletionResult{
					Model:            "qwen4-max",
					ReasoningContent: "Inspect workspace first.",
					ToolCalls: []teleagent.ToolCall{
						{ID: "tc_1", Type: "function", Function: teleagent.ToolCallFunction{Name: tools.ToolListDir, Arguments: `{"path":"."}`}},
					},
					Usage: &teleagent.Usage{PromptTokens: 100, CompletionTokens: 20, TotalTokens: 120},
				}, nil
			},
			func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
				last := req.Messages[len(req.Messages)-1]
				if last.Role != "tool" || last.ToolCallID != "tc_1" || !strings.Contains(last.Content, "main.go") {
					t.Errorf("unexpected tool result message: %+v", last)
				}
				return &teleagent.ChatCompletionResult{
					Model: "qwen4-max",
					ToolCalls: []teleagent.ToolCall{
						{ID: "tc_2", Type: "function", Function: teleagent.ToolCallFunction{Name: tools.ToolReadFile, Arguments: `{"path":"main.go"}`}},
					},
					Usage: &teleagent.Usage{PromptTokens: 150, CompletionTokens: 25, TotalTokens: 175},
				}, nil
			},
			func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
				last := req.Messages[len(req.Messages)-1]
				if last.Role != "tool" || !strings.Contains(last.Content, "func main()") {
					t.Errorf("expected main.go content in tool message: %+v", last)
				}
				return &teleagent.ChatCompletionResult{
					Model:            "qwen4-max",
					ReasoningContent: "Done reading.",
					Content:          "Found entrypoint in main.go.",
					Usage:            &teleagent.Usage{PromptTokens: 200, CompletionTokens: 30, TotalTokens: 230},
				}, nil
			},
		},
	}

	runner, err := NewRunner(RunnerOptions{
		Completer: mock,
		Config:    &config.Config{DefaultModel: "qwen4-max"},
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := runner.Run(context.Background(), RunRequest{
		Mode:          tools.ModeReadonly,
		Task:          "Find the Go entrypoint",
		WorkspaceRoot: root,
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if res.StoppedReason != StopReasonCompleted {
		t.Errorf("StoppedReason = %q, want %q", res.StoppedReason, StopReasonCompleted)
	}
	if res.Steps != 3 {
		t.Errorf("Steps = %d, want 3", res.Steps)
	}
	if res.FinalAnswer != "Found entrypoint in main.go." {
		t.Errorf("FinalAnswer = %q", res.FinalAnswer)
	}
	if len(res.ToolTrace) != 2 {
		t.Errorf("ToolTrace len = %d, want 2", len(res.ToolTrace))
	}
	if len(res.ModifiedFiles) != 0 {
		t.Errorf("ModifiedFiles = %v, want empty", res.ModifiedFiles)
	}
	if res.Usage.TotalTokens != 525 || res.Usage.PromptTokens != 450 || res.Usage.CompletionTokens != 75 {
		t.Errorf("Usage mismatch: %+v", res.Usage)
	}
}

func TestRunnerCoderLoopTracksModifiedFiles(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "greet.go"), []byte("package app\nfunc Greet() string { return \"hi\" }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	mock := &mockCompleter{
		handlers: []func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error){
			func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
				if len(req.Tools) != 6 {
					t.Errorf("coder tools len = %d, want 6", len(req.Tools))
				}
				return &teleagent.ChatCompletionResult{
					Model: "kimi-k3.1-pro-a",
					ToolCalls: []teleagent.ToolCall{
						{ID: "c1", Function: teleagent.ToolCallFunction{Name: tools.ToolEditFile, Arguments: `{"path":"greet.go","target":"return \"hi\"","replacement":"return \"hello\""}`}},
						{ID: "c2", Function: teleagent.ToolCallFunction{Name: tools.ToolWriteFile, Arguments: `{"path":"greet_test.go","content":"package app\n"}`}},
					},
				}, nil
			},
			func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
				return &teleagent.ChatCompletionResult{
					Model:   "kimi-k3.1-pro-a",
					Content: "Updated greet.go and created greet_test.go.",
				}, nil
			},
		},
	}

	runner, err := NewRunner(RunnerOptions{Completer: mock})
	if err != nil {
		t.Fatal(err)
	}

	res, err := runner.Run(context.Background(), RunRequest{
		Mode:          tools.ModeCoder,
		Task:          "Change greeting to hello and add test file",
		WorkspaceRoot: root,
		Model:         "kimi",
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if res.StoppedReason != StopReasonCompleted || res.Steps != 2 {
		t.Fatalf("unexpected result: steps=%d reason=%s", res.Steps, res.StoppedReason)
	}
	if strings.Join(res.ModifiedFiles, ",") != "greet.go,greet_test.go" {
		t.Errorf("ModifiedFiles = %v, want [greet.go greet_test.go]", res.ModifiedFiles)
	}
	got, _ := os.ReadFile(filepath.Join(root, "greet.go"))
	if !strings.Contains(string(got), `return "hello"`) {
		t.Errorf("greet.go not updated: %q", string(got))
	}
}

func TestRunnerReadonlyRejectsWriteAndRecovers(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	mock := &mockCompleter{
		handlers: []func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error){
			func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
				// Model hallucinates a write_file call in readonly mode.
				return &teleagent.ChatCompletionResult{
					Model: "qwen4-max",
					ToolCalls: []teleagent.ToolCall{
						{ID: "bad1", Function: teleagent.ToolCallFunction{Name: tools.ToolWriteFile, Arguments: `{"path":"evil.txt","content":"nope"}`}},
					},
				}, nil
			},
			func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
				last := req.Messages[len(req.Messages)-1]
				if last.Role != "tool" || !strings.Contains(last.Content, "not permitted") {
					t.Errorf("expected structured error back to model, got: %+v", last)
				}
				return &teleagent.ChatCompletionResult{
					Model:   "qwen4-max",
					Content: "Understood, reporting findings in readonly mode without edits.",
				}, nil
			},
		},
	}

	runner, err := NewRunner(RunnerOptions{Completer: mock})
	if err != nil {
		t.Fatal(err)
	}

	res, err := runner.Run(context.Background(), RunRequest{
		Mode:          tools.ModeReadonly,
		Task:          "Inspect only",
		WorkspaceRoot: root,
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if res.StoppedReason != StopReasonCompleted {
		t.Errorf("StoppedReason = %q, want completed", res.StoppedReason)
	}
	if len(res.ToolTrace) != 1 || !res.ToolTrace[0].IsError {
		t.Errorf("expected 1 errored tool trace entry, got: %+v", res.ToolTrace)
	}
	if _, statErr := os.Stat(filepath.Join(root, "evil.txt")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("evil.txt must not be created in readonly mode")
	}
}

func TestRunnerMaxStepsAndContextCancel(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. MaxSteps cutoff.
	infiniteToolCall := func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
		return &teleagent.ChatCompletionResult{
			Model: "qwen4-max",
			ToolCalls: []teleagent.ToolCall{
				{Function: teleagent.ToolCallFunction{Name: tools.ToolReadFile, Arguments: `{"path":"a.txt"}`}},
			},
		}, nil
	}
	mockMax := &mockCompleter{
		handlers: []func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error){
			infiniteToolCall,
			infiniteToolCall,
			infiniteToolCall,
		},
	}
	runnerMax, err := NewRunner(RunnerOptions{Completer: mockMax})
	if err != nil {
		t.Fatal(err)
	}

	res, err := runnerMax.Run(context.Background(), RunRequest{
		Mode:          tools.ModeReadonly,
		Task:          "Loop forever",
		WorkspaceRoot: root,
		MaxSteps:      2,
	})
	if err != nil {
		t.Fatalf("MaxSteps Run returned unexpected error: %v", err)
	}
	if res.StoppedReason != StopReasonMaxSteps || res.Steps != 2 {
		t.Fatalf("got reason=%q steps=%d, want max_steps / 2", res.StoppedReason, res.Steps)
	}
	if len(mockMax.calls) != 2 {
		t.Fatalf("completer calls = %d, want 2", len(mockMax.calls))
	}

	// 2. Context cancellation stops immediately.
	ctx, cancel := context.WithCancel(context.Background())
	mockCancel := &mockCompleter{
		handlers: []func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error){
			func(callCtx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
				cancel()
				return &teleagent.ChatCompletionResult{
					Model: "qwen4-max",
					ToolCalls: []teleagent.ToolCall{
						{ID: "x1", Function: teleagent.ToolCallFunction{Name: tools.ToolReadFile, Arguments: `{"path":"a.txt"}`}},
					},
				}, nil
			},
		},
	}
	runnerCancel, err := NewRunner(RunnerOptions{Completer: mockCancel})
	if err != nil {
		t.Fatal(err)
	}

	resCancel, err := runnerCancel.Run(ctx, RunRequest{
		Mode:          tools.ModeReadonly,
		Task:          "Cancel mid-flight",
		WorkspaceRoot: root,
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if resCancel == nil || resCancel.StoppedReason != StopReasonCancelled {
		t.Fatalf("expected StoppedReason=cancelled, got %+v", resCancel)
	}
	if len(mockCancel.calls) != 1 {
		t.Fatalf("expected only 1 completer call before cancel, got %d", len(mockCancel.calls))
	}
}

func TestRunnerOutboundRedactsSecretsAndPreservesCode(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"accountName":"alice","exp":1900000000}`))
	synthJWT := "corp01:" + hdr + "." + pay + ".OutboundSecretSig123456"
	sha256Const := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	commitConst := "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"

	goContent := strings.Join([]string{
		`package sample`,
		`const TestVectorSHA256 = "` + sha256Const + `"`,
		`const ReleaseCommit = "` + commitConst + `"`,
		`func ComputeDigest(input string) string { return input }`,
	}, "\n") + "\n"

	mdContent := strings.Join([]string{
		`# Debug Notes`,
		`Authorization: Bearer sk-FakeSecret1234567890`,
		`X-Token: ` + synthJWT,
		`password="SuperSecretPassword99!"`,
		`commit=` + commitConst,
	}, "\n") + "\n"

	if err := os.WriteFile(filepath.Join(root, "sample.go"), []byte(goContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "notes.md"), []byte(mdContent), 0o644); err != nil {
		t.Fatal(err)
	}

	mock := &mockCompleter{
		handlers: []func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error){
			func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
				return &teleagent.ChatCompletionResult{
					Model: "qwen4-max",
					ToolCalls: []teleagent.ToolCall{
						{ID: "r1", Function: teleagent.ToolCallFunction{Name: tools.ToolReadFile, Arguments: `{"path":"sample.go"}`}},
						{ID: "r2", Function: teleagent.ToolCallFunction{Name: tools.ToolReadFile, Arguments: `{"path":"notes.md"}`}},
						{ID: "g1", Function: teleagent.ToolCallFunction{Name: tools.ToolGrep, Arguments: `{"pattern":"Authorization|X-Token|ComputeDigest"}`}},
					},
				}, nil
			},
			func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
				var toolPayload strings.Builder
				for _, m := range req.Messages {
					if m.Role == "tool" {
						toolPayload.WriteString(m.Content)
						toolPayload.WriteByte('\n')
					}
				}
				outbound := toolPayload.String()

				for _, secret := range []string{
					"sk-FakeSecret1234567890",
					"OutboundSecretSig123456",
					"SuperSecretPassword99!",
				} {
					if strings.Contains(outbound, secret) {
						t.Errorf("outbound tool message leaked secret %q:\n%s", secret, outbound)
					}
				}
				for _, keep := range []string{
					`func ComputeDigest(input string) string { return input }`,
					sha256Const,
					commitConst,
				} {
					if !strings.Contains(outbound, keep) {
						t.Errorf("outbound tool message corrupted normal code/hash %q:\n%s", keep, outbound)
					}
				}

				return &teleagent.ChatCompletionResult{
					Model:   "qwen4-max",
					Content: "Reviewed sample.go and notes.md safely.",
				}, nil
			},
		},
	}

	runner, err := NewRunner(RunnerOptions{Completer: mock})
	if err != nil {
		t.Fatal(err)
	}
	res, err := runner.Run(context.Background(), RunRequest{
		Mode:          tools.ModeReadonly,
		Task:          "Inspect sample.go and notes.md",
		WorkspaceRoot: root,
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if res.StoppedReason != StopReasonCompleted {
		t.Fatalf("StoppedReason = %q, want completed", res.StoppedReason)
	}
}

func TestRunnerDoesNotMarkIncompleteStreamCompleted(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	mock := &mockCompleter{
		handlers: []func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error){
			func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
				return nil, teleagent.ErrIncompleteStream
			},
		},
	}

	runner, err := NewRunner(RunnerOptions{Completer: mock})
	if err != nil {
		t.Fatal(err)
	}
	res, err := runner.Run(context.Background(), RunRequest{
		Mode:          tools.ModeReadonly,
		Task:          "Check incomplete stream handling",
		WorkspaceRoot: root,
	})
	if !errors.Is(err, teleagent.ErrIncompleteStream) {
		t.Fatalf("err = %v, want ErrIncompleteStream", err)
	}
	if res == nil {
		t.Fatal("expected non-nil RunResult on error")
	}
	if res.StoppedReason == StopReasonCompleted || res.StoppedReason != StopReasonError {
		t.Fatalf("StoppedReason = %q, want %q (never completed)", res.StoppedReason, StopReasonError)
	}
}

func TestRunnerRejectsDisallowedWorkspace(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	allowed := filepath.Join(base, "allowed")
	disallowed := filepath.Join(base, "disallowed")
	if err := os.MkdirAll(allowed, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(disallowed, 0o755); err != nil {
		t.Fatal(err)
	}

	mock := &mockCompleter{}
	runner, err := NewRunner(RunnerOptions{
		Completer: mock,
		Config: &config.Config{
			AllowedWorkspaces: []string{allowed},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := runner.Run(context.Background(), RunRequest{
		Mode:          tools.ModeReadonly,
		Task:          "Check disallowed",
		WorkspaceRoot: disallowed,
	}); !errors.Is(err, tools.ErrWorkspaceNotAllowed) {
		t.Fatalf("disallowed workspace err = %v, want ErrWorkspaceNotAllowed", err)
	}
	if len(mock.calls) != 0 {
		t.Fatalf("completer should not be called for disallowed workspace, got %d calls", len(mock.calls))
	}

	res, err := runner.Run(context.Background(), RunRequest{
		Mode:          tools.ModeReadonly,
		Task:          "Check allowed",
		WorkspaceRoot: allowed,
	})
	if err != nil || res.StoppedReason != StopReasonCompleted {
		t.Fatalf("allowed workspace failed: res=%+v err=%v", res, err)
	}
}

func TestRunnerTaskTimeoutAndHostDeadlineInheritance(t *testing.T) {
	t.Parallel()

	t.Run("task timeout aborts multi-step loop and returns modified files", func(t *testing.T) {
		root := t.TempDir()
		mock := &mockCompleter{
			handlers: []func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error){
				func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
					return &teleagent.ChatCompletionResult{
						Model: "qwen4-max",
						ToolCalls: []teleagent.ToolCall{
							{
								ID: "w1",
								Function: teleagent.ToolCallFunction{
									Name:      tools.ToolWriteFile,
									Arguments: `{"path":"saved.go","content":"package app\n"}`,
								},
							},
						},
					}, nil
				},
				func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
					<-ctx.Done()
					return nil, ctx.Err()
				},
			},
		}

		runner, err := NewRunner(RunnerOptions{Completer: mock})
		if err != nil {
			t.Fatal(err)
		}

		res, err := runner.Run(context.Background(), RunRequest{
			Mode:          tools.ModeCoder,
			Task:          "Write file then stall",
			WorkspaceRoot: root,
			Timeout:       120 * time.Millisecond,
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if res == nil || res.StoppedReason != StopReasonTimeout {
			t.Fatalf("StoppedReason = %+v, want %q", res, StopReasonTimeout)
		}
		if strings.Join(res.ModifiedFiles, ",") != "saved.go" {
			t.Fatalf("ModifiedFiles = %v, want [saved.go]", res.ModifiedFiles)
		}
		if len(res.ToolTrace) != 1 || res.ToolTrace[0].Name != tools.ToolWriteFile {
			t.Fatalf("ToolTrace = %+v, want 1 write_file entry", res.ToolTrace)
		}
	})

	t.Run("earlier host context deadline takes precedence over larger task timeout", func(t *testing.T) {
		root := t.TempDir()
		mock := &mockCompleter{
			handlers: []func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error){
				func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
					<-ctx.Done()
					return nil, ctx.Err()
				},
			},
		}
		runner, err := NewRunner(RunnerOptions{Completer: mock})
		if err != nil {
			t.Fatal(err)
		}

		hostCtx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()

		start := time.Now()
		res, err := runner.Run(hostCtx, RunRequest{
			Mode:          tools.ModeReadonly,
			Task:          "Respect host deadline",
			WorkspaceRoot: root,
			Timeout:       10 * time.Second,
		})
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if res == nil || res.StoppedReason != StopReasonTimeout {
			t.Fatalf("StoppedReason = %+v, want %q", res, StopReasonTimeout)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("host deadline was not honored promptly: elapsed=%v", elapsed)
		}
	})
}

func TestRunnerExecClosedLoopFixAndVerify(t *testing.T) {
	t.Parallel()

	if got := resolveMaxSteps(tools.ModeExec, 0); got != 25 || DefaultExecMaxSteps != 25 {
		t.Fatalf("resolveMaxSteps(ModeExec, 0) = %d, want 25", got)
	}
	if got := resolveMaxSteps(tools.ModeExec, 99); got != MaxStepsCeiling {
		t.Fatalf("resolveMaxSteps(ModeExec, 99) = %d, want %d", got, MaxStepsCeiling)
	}

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/calc\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "calc.go"), []byte("package calc\n\nfunc Add(a, b int) int { return a - b }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "calc_test.go"), []byte("package calc\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(2, 3) != 5 {\n\t\tt.Fatalf(\"got %d, want 5\", Add(2, 3))\n\t}\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	mock := &mockCompleter{
		handlers: []func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error){
			func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
				if len(req.Tools) != 7 {
					t.Errorf("exec mode tools len = %d, want 7", len(req.Tools))
				}
				if !strings.Contains(req.Messages[0].Content, "run_command") {
					t.Errorf("exec mode system prompt missing run_command guidance")
				}
				// Step 1: run failing test first.
				return &teleagent.ChatCompletionResult{
					Model: "qwen4-max",
					ToolCalls: []teleagent.ToolCall{
						{ID: "e1", Function: teleagent.ToolCallFunction{Name: tools.ToolRunCommand, Arguments: `{"program":"go","args":["test","./..."]}`}},
					},
				}, nil
			},
			func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
				last := req.Messages[len(req.Messages)-1]
				if last.Role != "tool" || !strings.Contains(last.Content, `"exit_code":1`) || !strings.Contains(last.Content, "want 5") {
					t.Errorf("expected failing test output in tool result, got: %+v", last)
				}
				// Step 2: fix bug in calc.go.
				return &teleagent.ChatCompletionResult{
					Model: "qwen4-max",
					ToolCalls: []teleagent.ToolCall{
						{ID: "e2", Function: teleagent.ToolCallFunction{Name: tools.ToolEditFile, Arguments: `{"path":"calc.go","target":"return a - b","replacement":"return a + b"}`}},
					},
				}, nil
			},
			func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
				// Step 3: re-run go test to confirm fix.
				return &teleagent.ChatCompletionResult{
					Model: "qwen4-max",
					ToolCalls: []teleagent.ToolCall{
						{ID: "e3", Function: teleagent.ToolCallFunction{Name: tools.ToolRunCommand, Arguments: `{"program":"go","args":["test","-v","./..."]}`}},
					},
				}, nil
			},
			func(ctx context.Context, req teleagent.ChatCompletionRequest) (*teleagent.ChatCompletionResult, error) {
				last := req.Messages[len(req.Messages)-1]
				if last.Role != "tool" || !strings.Contains(last.Content, `"exit_code":0`) || !strings.Contains(last.Content, "PASS") {
					t.Errorf("expected passing go test output, got: %+v", last)
				}
				return &teleagent.ChatCompletionResult{
					Model:   "qwen4-max",
					Content: "Fixed Add in calc.go and verified `go test -v ./...` passes.",
				}, nil
			},
		},
	}

	runner, err := NewRunner(RunnerOptions{
		Completer: mock,
		Config: &config.Config{
			DefaultModel: "qwen4-max",
			ExecTimeout:  60 * time.Second,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := runner.Run(context.Background(), RunRequest{
		Mode:          tools.ModeExec,
		Task:          "Fix Add bug and verify with go test",
		WorkspaceRoot: root,
	})
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if res.StoppedReason != StopReasonCompleted || res.Steps != 4 {
		t.Fatalf("unexpected exec result: steps=%d reason=%s", res.Steps, res.StoppedReason)
	}
	if strings.Join(res.ModifiedFiles, ",") != "calc.go" {
		t.Errorf("ModifiedFiles = %v, want [calc.go]", res.ModifiedFiles)
	}
	if len(res.ToolTrace) != 3 || res.ToolTrace[0].Name != tools.ToolRunCommand || res.ToolTrace[1].Name != tools.ToolEditFile || res.ToolTrace[2].Name != tools.ToolRunCommand {
		t.Errorf("unexpected ToolTrace: %+v", res.ToolTrace)
	}
}
