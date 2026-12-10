package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/auth"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/config"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/guard"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/mcp"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/teleagent"
)

// version can be overridden at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	sub := "serve"
	var subArgs []string
	if len(args) > 0 {
		sub = args[0]
		subArgs = args[1:]
	}

	switch sub {
	case "serve":
		return runServe(subArgs)
	case "login":
		return runLogin(subArgs)
	case "status":
		return runStatus(subArgs)
	case "ask":
		return runAsk(subArgs)
	case "reset":
		return runReset(subArgs)
	case "version", "--version", "-v":
		fmt.Printf("agy-teleagent-mcp %s\n", version)
		return 0
	case "help", "-h", "--help":
		printUsage(os.Stdout)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", sub)
		printUsage(os.Stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `agy-teleagent-mcp (%s) — Antigravity stdio MCP server & CLI for TeleAgent

Usage:
  agy-teleagent-mcp [command] [flags]

Commands:
  serve    Start the stdio JSON-RPC 2.0 MCP server (default when no command is given)
  login    Interactive browser popup login (login --browser) or save X-Token / channel_key to auth.json (0600)
  status   Show account, expiry, points balance, models, and circuit breaker state
  ask      Send a single controlled chat completion prompt for verification
  reset    Explicitly reset the persistent risk circuit breaker
  version  Print version information
`, version)
}

func initRuntime() (*config.Config, *teleagent.Client, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, nil, err
	}
	client, err := teleagent.NewClient(teleagent.ClientOptions{
		Config: cfg,
	})
	if err != nil {
		return nil, nil, err
	}
	return cfg, client, nil
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	noStream := fs.Bool("no-stream", false, "disable SSE streaming for upstream chat completions")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, client, err := initRuntime()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[agy-teleagent-mcp] init error: %s\n", auth.RedactText(err.Error()))
		return 1
	}

	srv, err := mcp.NewServer(mcp.ServerOptions{
		Config:        cfg,
		Backend:       client,
		In:            os.Stdin,
		Out:           os.Stdout,
		LogWriter:     os.Stderr,
		Version:       version,
		DisableStream: *noStream,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "[agy-teleagent-mcp] server init error: %s\n", auth.RedactText(err.Error()))
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := srv.Serve(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "[agy-teleagent-mcp] serve error: %s\n", auth.RedactText(err.Error()))
		return 1
	}
	return 0
}

func runLogin(args []string) int {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	tokenFlag := fs.String("token", "", "X-Token (<tenant>:<JWT>) or callback URL containing token=")
	fromStdin := fs.Bool("stdin", false, "read X-Token or callback URL securely from stdin")
	useBrowser := fs.Bool("browser", false, "launch an isolated Chromium/Edge/Chrome login window and capture X-Token automatically")
	browserPath := fs.String("browser-path", "", "optional path to Chromium/Edge/Chrome executable for --browser")
	browserTimeoutSec := fs.Int("browser-timeout", int(auth.DefaultBrowserLoginTimeout/time.Second), "browser login timeout in seconds")
	channelKey := fs.String("channel-key", "", "static sk-* gateway channel key")
	asarPath := fs.String("asar", "", "path to official TeleAgent app.asar for read-only channel key extraction")
	autoAsar := fs.Bool("auto-asar", false, "auto-detect common Windows TeleAgent app.asar paths (read-only)")
	resetCircuit := fs.Bool("reset-circuit", true, "reset the persistent circuit breaker after saving credentials")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *useBrowser && (strings.TrimSpace(*tokenFlag) != "" || *fromStdin) {
		fmt.Fprintln(os.Stderr, "error: --browser cannot be combined with --token or --stdin")
		return 2
	}

	cfg, client, err := initRuntime()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %s\n", auth.RedactText(err.Error()))
		return 1
	}

	tokenInput := strings.TrimSpace(*tokenFlag)
	if *useBrowser {
		timeout := auth.DefaultBrowserLoginTimeout
		if *browserTimeoutSec > 0 {
			timeout = time.Duration(*browserTimeoutSec) * time.Second
		}
		authURL := mcp.OfficialAuthURL
		if base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/"); base != "" {
			authURL = base + "/cowork/auth"
		}

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		fmt.Fprintln(os.Stderr, "正在打开独立官方登录窗口，请完成登录（登录成功后将自动捕获凭据并关闭窗口，按 Ctrl+C 可取消）...")
		captured, loginErr := auth.BrowserLogin(ctx, auth.BrowserLoginOptions{
			AuthURL:     authURL,
			BrowserPath: *browserPath,
			DataDir:     cfg.DataDir,
			Timeout:     timeout,
			LogWriter:   os.Stderr,
		})
		if loginErr != nil {
			switch {
			case errors.Is(loginErr, auth.ErrNoBrowserFound):
				fmt.Fprintf(os.Stderr, "browser login unavailable: %s\n", auth.RedactText(loginErr.Error()))
			case errors.Is(loginErr, auth.ErrBrowserLoginCancelled):
				fmt.Fprintln(os.Stderr, "browser login cancelled")
			default:
				fmt.Fprintf(os.Stderr, "browser login failed: %s\n", auth.RedactText(loginErr.Error()))
			}
			return 1
		}
		tokenInput = captured
	} else if *fromStdin {
		raw, readErr := io.ReadAll(io.LimitReader(os.Stdin, 64*1024))
		if readErr != nil {
			fmt.Fprintf(os.Stderr, "error reading token from stdin: %v\n", readErr)
			return 1
		}
		tokenInput = strings.TrimSpace(string(raw))
	}

	if tokenInput == "" {
		fmt.Print(mcp.FormatLoginGuidance(cfg))
		return 0
	}

	res, err := mcp.ExecuteLogin(cfg, client, mcp.LoginInput{
		TokenInput:     tokenInput,
		ChannelKey:     *channelKey,
		ScanAsarPath:   *asarPath,
		AutoDetectAsar: *autoAsar,
		ResetCircuit:   *resetCircuit,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "login failed: %s\n", auth.RedactText(err.Error()))
		return 1
	}

	fmt.Print(mcp.FormatLoginResult(res))
	return 0
}

func runStatus(args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	offline := fs.Bool("offline", false, "inspect local status only without contacting TeleAgent gateway")
	asJSON := fs.Bool("json", false, "output status as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, client, err := initRuntime()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %s\n", auth.RedactText(err.Error()))
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	report := mcp.CollectStatus(ctx, cfg, client, !*offline)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(os.Stderr, "encode status json: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Print(mcp.FormatStatusReport(report))
	return 0
}

func runAsk(args []string) int {
	fs := flag.NewFlagSet("ask", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	model := fs.String("model", "", "model ID or alias (kimi, qwen, xing, flagship, pro, flash)")
	prompt := fs.String("prompt", "", "user prompt to send")
	system := fs.String("system", "", "optional system prompt")
	noStream := fs.Bool("no-stream", false, "disable SSE streaming")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	promptText := strings.TrimSpace(*prompt)
	if promptText == "" {
		fmt.Fprintln(os.Stderr, "error: --prompt is required")
		return 2
	}

	cfg, client, err := initRuntime()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %s\n", auth.RedactText(err.Error()))
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var msgs []teleagent.ChatMessage
	if sys := strings.TrimSpace(*system); sys != "" {
		msgs = append(msgs, teleagent.ChatMessage{Role: "system", Content: sys})
	}
	msgs = append(msgs, teleagent.ChatMessage{Role: "user", Content: promptText})

	res, err := client.ChatCompletions(ctx, teleagent.ChatCompletionRequest{
		Model:    cfg.ResolveModel(*model),
		Messages: msgs,
		Stream:   !*noStream,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "ask failed: %s\n", auth.RedactText(err.Error()))
		return 1
	}

	fmt.Println(strings.TrimSpace(res.Content))
	if res.Usage != nil && res.Usage.TotalTokens > 0 {
		fmt.Fprintf(os.Stderr, "[model=%s prompt=%d completion=%d total=%d]\n",
			res.Model, res.Usage.PromptTokens, res.Usage.CompletionTokens, res.Usage.TotalTokens)
	}
	return 0
}

func runReset(args []string) int {
	fs := flag.NewFlagSet("reset", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %s\n", auth.RedactText(err.Error()))
		return 1
	}
	g, err := guard.New(guard.Options{DataDir: cfg.DataDir})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %s\n", auth.RedactText(err.Error()))
		return 1
	}
	if err := g.Reset(); err != nil {
		fmt.Fprintf(os.Stderr, "reset failed: %s\n", auth.RedactText(err.Error()))
		return 1
	}

	if st, stErr := auth.LoadState(cfg.DataDir); stErr == nil && st != nil {
		st.CircuitOpen = false
		st.CircuitCode = 0
		st.CircuitReason = ""
		_ = auth.SaveState(cfg.DataDir, st)
	}

	fmt.Printf("circuit breaker reset to CLOSED (data_dir=%s)\n", cfg.DataDir)
	return 0
}
