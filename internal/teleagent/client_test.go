package teleagent

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/auth"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/config"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/guard"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/signer"
)

type instantClock struct {
	mu  sync.Mutex
	now time.Time
}

func newInstantClock(t time.Time) *instantClock { return &instantClock{now: t} }

func (c *instantClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *instantClock) Wait(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
	return nil
}

func makeMockToken(t *testing.T, tenant, sigSuffix string, exp time.Time) string {
	t.Helper()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payBytes, err := json.Marshal(map[string]any{
		"tenant":      tenant,
		"accountName": "tester",
		"accountId":   "acc-42",
		"exp":         exp.Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	pay := base64.RawURLEncoding.EncodeToString(payBytes)
	return tenant + ":" + hdr + "." + pay + ".MockSig" + sigSuffix
}

func verifyGatewaySignature(t *testing.T, r *http.Request, body []byte, wantChannelKey string) {
	t.Helper()
	if got := r.Header.Get(signer.HeaderAuthorization); got != "Bearer "+wantChannelKey {
		t.Errorf("Authorization = %q, want Bearer %s", got, wantChannelKey)
	}
	if got := r.Header.Get(signer.HeaderRouteTarget); got != signer.RouteTargetOpsGateway {
		t.Errorf("X-Route-Target = %q", got)
	}
	if got := r.Header.Get(signer.HeaderSignVersion); got != signer.SignVersion {
		t.Errorf("X-Superagent-Sign-Version = %q", got)
	}

	recomputed, err := signer.Sign(signer.SignInput{
		Token:      r.Header.Get(signer.HeaderToken),
		InstallID:  r.Header.Get(signer.HeaderInstallID),
		AppVersion: r.Header.Get(signer.HeaderAppVersion),
		Method:     r.Method,
		RequestURI: r.URL.RequestURI(),
		Timestamp:  r.Header.Get(signer.HeaderTimestamp),
		Nonce:      r.Header.Get(signer.HeaderNonce),
		RawBody:    body,
	})
	if err != nil {
		t.Errorf("server sign recompute error: %v", err)
		return
	}
	if !hmac.Equal([]byte(recomputed.Signature), []byte(r.Header.Get(signer.HeaderSignature))) {
		t.Errorf("gateway signature mismatch: got %q want %q", r.Header.Get(signer.HeaderSignature), recomputed.Signature)
	}
}

func setupTestClient(t *testing.T, baseURL string, now time.Time, creds *auth.Credentials) (*Client, string) {
	t.Helper()
	dir := t.TempDir()
	if creds != nil {
		if _, err := auth.EnsureDeviceIdentity(creds); err != nil {
			t.Fatal(err)
		}
		if err := auth.SaveCredentials(dir, creds); err != nil {
			t.Fatal(err)
		}
	}

	cfg := &config.Config{
		DataDir:         dir,
		BaseURL:         baseURL,
		AppVersion:      "3.1.1",
		ChannelKey:      "sk-MockChannelKey000001",
		DefaultModel:    "qwen4-max",
		MaxConcurrency:  2,
		MinInterval:     500 * time.Millisecond,
		JitterMax:       0,
		InferTimeout:    10 * time.Second,
		BusinessTimeout: 5 * time.Second,
	}
	clk := newInstantClock(now)
	g, err := guard.New(guard.Options{
		DataDir:        dir,
		MaxConcurrency: 2,
		MinInterval:    500 * time.Millisecond,
		JitterMax:      0,
		Clock:          clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(ClientOptions{
		Config:  cfg,
		Guard:   g,
		NowFunc: clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client, dir
}

func TestChatCompletionsStreamingAndNonStreaming(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	token := makeMockToken(t, "corp01", "Initial123", now.Add(5*24*time.Hour))
	channelKey := "sk-MockChannelKey000001"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		verifyGatewaySignature(t, r, body, channelKey)

		var reqBody struct {
			Model  string `json:"model"`
			Stream bool   `json:"stream"`
		}
		if err := json.Unmarshal(body, &reqBody); err != nil {
			t.Fatalf("unmarshal req: %v", err)
		}

		if reqBody.Stream {
			if reqBody.Model != "kimi-k3.1-pro-a" {
				t.Errorf("stream model = %q, want kimi-k3.1-pro-a", reqBody.Model)
			}
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			flusher, _ := w.(http.Flusher)

			events := []string{
				`{"id":"cmpl-1","model":"kimi-k3.1-pro-a","created":1765000000,"choices":[{"index":0,"delta":{"role":"assistant","reasoning_content":"Step 1: "}}]}`,
				`{"id":"cmpl-1","model":"kimi-k3.1-pro-a","created":1765000000,"choices":[{"index":0,"delta":{"reasoning_content":"check file."}}]}`,
				`{"id":"cmpl-1","model":"kimi-k3.1-pro-a","created":1765000000,"choices":[{"index":0,"delta":{"content":"Calling "}}]}`,
				`{"id":"cmpl-1","model":"kimi-k3.1-pro-a","created":1765000000,"choices":[{"index":0,"delta":{"content":"tools now."}}]}`,
				`{"id":"cmpl-1","model":"kimi-k3.1-pro-a","created":1765000000,"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"read_file","arguments":"{\"path\":"}}]}}]}`,
				`{"id":"cmpl-1","model":"kimi-k3.1-pro-a","created":1765000000,"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"TASK.md\"}"}},{"index":1,"id":"call_2","type":"function","function":{"name":"list_dir","arguments":"{\"dir\":\".\"}"}}]}}]}`,
				`{"id":"cmpl-1","model":"kimi-k3.1-pro-a","created":1765000000,"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":120,"completion_tokens":45,"total_tokens":165}}`,
				`[DONE]`,
			}
			for _, ev := range events {
				_, _ = fmt.Fprintf(w, "data: %s\n\n", ev)
				if flusher != nil {
					flusher.Flush()
				}
			}
			return
		}

		// Non-streaming path.
		if reqBody.Model != "qwen4-max" {
			t.Errorf("non-stream model = %q, want qwen4-max", reqBody.Model)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id":"cmpl-2",
			"model":"qwen4-max",
			"created":1765000010,
			"choices":[{
				"index":0,
				"finish_reason":"stop",
				"message":{"role":"assistant","reasoning_content":"quick check","content":"pong"}
			}],
			"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}
		}`))
	}))
	defer srv.Close()

	client, _ := setupTestClient(t, srv.URL+"/superCowork/sapi", now, &auth.Credentials{
		Token:     token,
		ExpiresAt: now.Add(5 * 24 * time.Hour),
	})

	// 1. Streaming call with alias "kimi" and OnDelta capture.
	var deltaCount int
	streamRes, err := client.ChatCompletions(context.Background(), ChatCompletionRequest{
		Model:    "kimi",
		Stream:   true,
		Messages: []ChatMessage{{Role: "user", Content: "inspect repo"}},
		OnDelta: func(d StreamDelta) {
			deltaCount++
		},
	})
	if err != nil {
		t.Fatalf("streaming ChatCompletions error: %v", err)
	}
	if streamRes.Content != "Calling tools now." {
		t.Errorf("Content = %q", streamRes.Content)
	}
	if streamRes.ReasoningContent != "Step 1: check file." {
		t.Errorf("ReasoningContent = %q", streamRes.ReasoningContent)
	}
	if streamRes.FinishReason != "tool_calls" {
		t.Errorf("FinishReason = %q", streamRes.FinishReason)
	}
	if streamRes.Usage == nil || streamRes.Usage.TotalTokens != 165 {
		t.Errorf("Usage = %+v, want total_tokens=165", streamRes.Usage)
	}
	if deltaCount != 4 {
		t.Errorf("deltaCount = %d, want 4", deltaCount)
	}
	if len(streamRes.ToolCalls) != 2 {
		t.Fatalf("ToolCalls len = %d, want 2", len(streamRes.ToolCalls))
	}
	if streamRes.ToolCalls[0].ID != "call_1" || streamRes.ToolCalls[0].Function.Name != "read_file" || streamRes.ToolCalls[0].Function.Arguments != `{"path":"TASK.md"}` {
		t.Errorf("ToolCalls[0] = %+v", streamRes.ToolCalls[0])
	}
	if streamRes.ToolCalls[1].ID != "call_2" || streamRes.ToolCalls[1].Function.Name != "list_dir" || streamRes.ToolCalls[1].Function.Arguments != `{"dir":"."}` {
		t.Errorf("ToolCalls[1] = %+v", streamRes.ToolCalls[1])
	}

	// 2. Non-streaming call with empty model (fallback to qwen4-max).
	nonStreamRes, err := client.ChatCompletions(context.Background(), ChatCompletionRequest{
		Stream:   false,
		Messages: []ChatMessage{{Role: "user", Content: "ping"}},
	})
	if err != nil {
		t.Fatalf("non-streaming ChatCompletions error: %v", err)
	}
	if nonStreamRes.Content != "pong" || nonStreamRes.ReasoningContent != "quick check" || nonStreamRes.FinishReason != "stop" {
		t.Fatalf("non-streaming result mismatch: %+v", nonStreamRes)
	}
}

func TestBusinessEndpointsAndSyncState(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	token := makeMockToken(t, "corp01", "Biz123", now.Add(5*24*time.Hour))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Business APIs must send O6 headers and NEVER attach gateway two-round signature.
		if r.Header.Get(signer.HeaderSignature) != "" || r.Header.Get(signer.HeaderSignVersion) != "" {
			t.Errorf("business endpoint %s unexpectedly carried gateway signature headers", r.URL.Path)
		}
		if r.Header.Get(signer.HeaderToken) != token {
			t.Errorf("business endpoint %s missing X-Token", r.URL.Path)
		}
		if r.Header.Get(signer.HeaderBizTimestamp) == "" || r.Header.Get(signer.HeaderBizNonce) == "" {
			t.Errorf("business endpoint %s missing O6 timestamp/nonce", r.URL.Path)
		}

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/superCowork/sapi/cowork/user_info":
			_, _ = w.Write([]byte(`{"code":0,"data":{"accountId":"u-77","userName":"alice_ent","phone":"138****0000"}}`))
		case "/superCowork/sapi/user/portal/companyStore/userCenter":
			_, _ = w.Write([]byte(`{"code":0,"data":{"current_points_balance":1200.5,"plan_display_name":"Standard","max_concurrent_tasks":2,"activities":[{"name":"monthly","balance":1200.5,"expire_days":20}]}}`))
		case "/superCowork/sapi/api/v1/model-options":
			if r.URL.Query().Get("language") != "zh-CN" {
				t.Errorf("language query = %q, want zh-CN", r.URL.Query().Get("language"))
			}
			_, _ = w.Write([]byte(`{"code":0,"data":{"groups":[{"category":"frontier","models":[{"modelID":"kimi-k3.1-pro-a","displayName":"Kimi K3.1 Pro","creditMultiplier":4.3,"limits":{"context":200000,"output":65536},"behavior":{"toolStream":true}},{"modelID":"xing4.1-preview","displayName":"Xing4.1-Preview","tags":["limited_time_free"],"limits":{"context":1024000,"output":128000},"behavior":{"toolStream":true}}]}]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, dir := setupTestClient(t, srv.URL+"/superCowork/sapi", now, &auth.Credentials{
		Token:             token,
		ExpiresAt:         now.Add(5 * 24 * time.Hour),
		AbsoluteExpiresAt: now.Add(80 * 24 * time.Hour),
	})

	st, err := client.SyncState(context.Background())
	if err != nil {
		t.Fatalf("SyncState error: %v", err)
	}
	if !st.Authenticated || st.AccountName != "alice_ent" || st.PointsBalance != 1200.5 || st.PlanDisplayName != "Standard" || st.MaxConcurrentTasks != 2 {
		t.Fatalf("unexpected synced state: %+v", st)
	}
	if len(st.Models) != 2 || st.Models[0].ID != "kimi-k3.1-pro-a" || !st.Models[1].LimitedTimeFree {
		t.Fatalf("unexpected synced models: %+v", st.Models)
	}

	rawState, err := os.ReadFile(auth.StateFilePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawState), "MockSigBiz123") || strings.Contains(string(rawState), "sk-MockChannelKey") {
		t.Fatalf("state.json leaked secret material: %s", string(rawState))
	}
}

func TestTokenRefreshSingleflightAnd40114Replay(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	oldToken := makeMockToken(t, "corp01", "OldTok", now.Add(12*time.Hour))
	newToken := makeMockToken(t, "corp01", "NewTok", now.Add(7*24*time.Hour))

	var refreshCalls atomic.Int32
	refreshGate := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/superCowork/sapi/cowork/auth/token-refresh":
			refreshCalls.Add(1)
			<-refreshGate
			absExp := now.Add(90 * 24 * time.Hour).Unix()
			_, _ = fmt.Fprintf(w, `{"code":0,"data":{"accessToken":%q,"expiresIn":604799,"absoluteExpiresAt":%d}}`, newToken, absExp)
		case "/superCowork/sapi/api/v1/chat/completions":
			if r.Header.Get(signer.HeaderToken) == oldToken {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"code":40114,"message":"token expired"}`))
				return
			}
			body, _ := io.ReadAll(r.Body)
			verifyGatewaySignature(t, r, body, "sk-MockChannelKey000001")
			_, _ = w.Write([]byte(`{"id":"ok","model":"qwen4-max","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"replayed-ok"}}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. Concurrent RefreshToken singleflight deduplication.
	client, dir := setupTestClient(t, srv.URL+"/superCowork/sapi", now, &auth.Credentials{
		Token:     oldToken,
		ExpiresAt: now.Add(5 * 24 * time.Hour),
	})

	const workers = 5
	var wg sync.WaitGroup
	results := make([]string, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, err := client.RefreshToken(context.Background())
			errs[idx] = err
			if c != nil {
				results[idx] = c.Token
			}
		}(i)
	}

	// Wait briefly until first refresh request reaches the mock server, then release gate.
	deadline := time.Now().Add(2 * time.Second)
	for refreshCalls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	close(refreshGate)
	wg.Wait()

	if got := refreshCalls.Load(); got != 1 {
		t.Fatalf("token-refresh HTTP calls = %d, want 1 (singleflight)", got)
	}
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d error: %v", i, errs[i])
		}
		if results[i] != newToken {
			t.Fatalf("worker %d token = %q, want new token", i, results[i])
		}
	}

	// Verify atomically persisted back to auth.json.
	persisted, err := auth.LoadCredentials(dir)
	if err != nil {
		t.Fatal(err)
	}
	if persisted.Token != newToken {
		t.Fatalf("persisted token not updated")
	}

	// 2. Test 40114 single controlled replay on ChatCompletions.
	refreshCalls.Store(0)
	client2, _ := setupTestClient(t, srv.URL+"/superCowork/sapi", now, &auth.Credentials{
		Token:     oldToken,
		ExpiresAt: now.Add(5 * 24 * time.Hour), // >24h so EnsureFreshToken does not preemptively refresh
	})
	res, err := client2.ChatCompletions(context.Background(), ChatCompletionRequest{
		Stream:   false,
		Messages: []ChatMessage{{Role: "user", Content: "hi"}},
	})
	if err != nil {
		t.Fatalf("ChatCompletions with 40114 replay failed: %v", err)
	}
	if res.Content != "replayed-ok" {
		t.Fatalf("Content = %q, want replayed-ok", res.Content)
	}
	if got := refreshCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 refresh call on 40114 replay, got %d", got)
	}
}

func TestRiskErrorTripsCircuitAndBlocksSubsequentCalls(t *testing.T) {
	t.Parallel()

	for _, riskCode := range []int{40113, 40105} {
		riskCode := riskCode
		t.Run(fmt.Sprintf("code_%d", riskCode), func(t *testing.T) {
			t.Parallel()

			now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
			token := makeMockToken(t, "corp01", "RiskTok", now.Add(5*24*time.Hour))
			var serverHits atomic.Int32

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				serverHits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = fmt.Fprintf(w, `{"code":%d,"message":"risk rejected for token=%s"}`, riskCode, token)
			}))
			defer srv.Close()

			client, _ := setupTestClient(t, srv.URL+"/superCowork/sapi", now, &auth.Credentials{
				Token:     token,
				ExpiresAt: now.Add(5 * 24 * time.Hour),
			})

			_, err := client.ChatCompletions(context.Background(), ChatCompletionRequest{
				Stream:   true,
				Messages: []ChatMessage{{Role: "user", Content: "test"}},
			})
			if !errors.Is(err, guard.ErrCircuitOpen) {
				t.Fatalf("first call err = %v, want guard.ErrCircuitOpen", err)
			}
			if strings.Contains(err.Error(), "MockSigRiskTok") {
				t.Fatalf("error message leaked raw token: %v", err)
			}
			if hits := serverHits.Load(); hits != 1 {
				t.Fatalf("serverHits = %d, want 1 (must NEVER retry risk error)", hits)
			}

			// Subsequent requests must be blocked locally without contacting the server.
			if _, err := client.ChatCompletions(context.Background(), ChatCompletionRequest{
				Stream:   false,
				Messages: []ChatMessage{{Role: "user", Content: "blocked"}},
			}); !errors.Is(err, guard.ErrCircuitOpen) {
				t.Fatalf("subsequent ChatCompletions err = %v, want ErrCircuitOpen", err)
			}
			if _, err := client.GetUserCenter(context.Background()); !errors.Is(err, guard.ErrCircuitOpen) {
				t.Fatalf("subsequent GetUserCenter err = %v, want ErrCircuitOpen", err)
			}
			if _, err := client.RefreshToken(context.Background()); !errors.Is(err, guard.ErrCircuitOpen) {
				t.Fatalf("subsequent RefreshToken err = %v, want ErrCircuitOpen", err)
			}
			if hits := serverHits.Load(); hits != 1 {
				t.Fatalf("circuit open failed to block outbound requests: serverHits = %d", hits)
			}
		})
	}
}

func TestReloginRequiredCodesDoNotRefresh(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	token := makeMockToken(t, "corp01", "Revoked", now.Add(5*24*time.Hour))
	var refreshCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/superCowork/sapi/cowork/auth/token-refresh" {
			refreshCalls.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":40115,"message":"SESSION_NOT_FOUND"}`))
	}))
	defer srv.Close()

	client, _ := setupTestClient(t, srv.URL+"/superCowork/sapi", now, &auth.Credentials{
		Token:     token,
		ExpiresAt: now.Add(5 * 24 * time.Hour),
	})

	_, err := client.GetUserInfo(context.Background())
	if !errors.Is(err, ErrReloginRequired) {
		t.Fatalf("err = %v, want ErrReloginRequired", err)
	}
	if refreshCalls.Load() != 0 {
		t.Fatalf("40115 must not trigger token-refresh, got %d calls", refreshCalls.Load())
	}
}

func TestEnsureFreshTokenAutoRefreshAndAbsoluteExpiry(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	expiringToken := makeMockToken(t, "corp01", "NearExp", now.Add(6*time.Hour))
	freshToken := makeMockToken(t, "corp01", "AutoNew", now.Add(7*24*time.Hour))
	var refreshCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refreshCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"code":0,"data":{"accessToken":%q,"expiresIn":604799,"absoluteExpiresAt":%d}}`, freshToken, now.Add(80*24*time.Hour).Unix())
	}))
	defer srv.Close()

	// 1. Remaining < 24h triggers automatic controlled refresh.
	client, _ := setupTestClient(t, srv.URL+"/superCowork/sapi", now, &auth.Credentials{
		Token:             expiringToken,
		ExpiresAt:         now.Add(6 * time.Hour),
		AbsoluteExpiresAt: now.Add(30 * 24 * time.Hour),
	})
	creds, err := client.EnsureFreshToken(context.Background())
	if err != nil {
		t.Fatalf("EnsureFreshToken error: %v", err)
	}
	if creds.Token != freshToken || refreshCalls.Load() != 1 {
		t.Fatalf("expected auto refresh to freshToken (calls=%d)", refreshCalls.Load())
	}

	// 2. Past AbsoluteExpiresAt returns ErrReloginRequired without calling refresh.
	refreshCalls.Store(0)
	clientExpired, _ := setupTestClient(t, srv.URL+"/superCowork/sapi", now, &auth.Credentials{
		Token:             expiringToken,
		ExpiresAt:         now.Add(6 * time.Hour),
		AbsoluteExpiresAt: now.Add(-1 * time.Minute),
	})
	if _, err := clientExpired.EnsureFreshToken(context.Background()); !errors.Is(err, ErrReloginRequired) {
		t.Fatalf("err = %v, want ErrReloginRequired", err)
	}
	if refreshCalls.Load() != 0 {
		t.Fatalf("past AbsoluteExpiresAt must not call refresh, got %d", refreshCalls.Load())
	}
}

func TestCredentialsAutoReloadOnExternalChange(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	tokenV1 := makeMockToken(t, "corp01", "Version1", now.Add(5*24*time.Hour))
	tokenV2 := makeMockToken(t, "corp01", "Version2LongerSuffix", now.Add(6*24*time.Hour))

	var lastSeenToken atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastSeenToken.Store(r.Header.Get(signer.HeaderToken))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"data":{"accountId":"u-1","userName":"alice"}}`))
	}))
	defer srv.Close()

	client, dir := setupTestClient(t, srv.URL+"/superCowork/sapi", now, &auth.Credentials{
		Token:     tokenV1,
		ExpiresAt: now.Add(5 * 24 * time.Hour),
	})

	// First request loads and caches tokenV1.
	if _, err := client.GetUserInfo(context.Background()); err != nil {
		t.Fatalf("first GetUserInfo error: %v", err)
	}
	if got, _ := lastSeenToken.Load().(string); got != tokenV1 {
		t.Fatalf("first call token = %q, want tokenV1", got)
	}

	// Simulate external process (CLI or agy-webui) updating auth.json on disk.
	updatedCreds := &auth.Credentials{
		Token:     tokenV2,
		DeviceID:  "aabbccddeeff",
		InstallID: "11111111-2222-4333-8444-555555555555",
		ExpiresAt: now.Add(6 * 24 * time.Hour),
	}
	if err := auth.SaveCredentials(dir, updatedCreds); err != nil {
		t.Fatalf("SaveCredentials v2 error: %v", err)
	}
	// Bump mtime explicitly so even coarse filesystems observe the change immediately.
	futureMod := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(auth.AuthFilePath(dir), futureMod, futureMod); err != nil {
		t.Fatalf("Chtimes error: %v", err)
	}

	// Subsequent call must detect the disk update and reload tokenV2 automatically.
	if _, err := client.GetUserInfo(context.Background()); err != nil {
		t.Fatalf("second GetUserInfo error: %v", err)
	}
	if got, _ := lastSeenToken.Load().(string); got != tokenV2 {
		t.Fatalf("second call token = %q, want auto-reloaded tokenV2", got)
	}

	// Removing auth.json externally must invalidate cached credentials.
	if err := os.Remove(auth.AuthFilePath(dir)); err != nil {
		t.Fatalf("remove auth.json: %v", err)
	}
	if _, err := client.GetUserInfo(context.Background()); !errors.Is(err, ErrNotAuthenticated) {
		t.Fatalf("after removing auth.json err = %v, want ErrNotAuthenticated", err)
	}
}

func TestUserCenterAndModelOptionsStringNumbers(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	token := makeMockToken(t, "corp01", "StrNum", now.Add(5*24*time.Hour))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, endpointUserCenter):
			_, _ = w.Write([]byte(`{
				"code": 0,
				"data": {
					"current_points_balance": "2500.5",
					"plan_display_name": "Standard Plan",
					"max_concurrent_tasks": "2",
					"activities": [
						{"name": "monthly", "balance": "2500", "expire_days": "30"},
						{"name": "bonus", "balance": 0.5, "expireDays": "7.0"}
					]
				}
			}`))
		case strings.HasSuffix(r.URL.Path, "/api/v1/model-options"):
			_, _ = w.Write([]byte(`{
				"code": 0,
				"data": {
					"groups": [{
						"category": "frontier",
						"models": [{
							"modelID": "qwen4-max",
							"displayName": "Qwen4-Max",
							"creditMultiplier": "2.1",
							"limits": {"context": "200000", "input": "", "output": "65536"},
							"behavior": {"toolStream": true}
						}]
					}]
				}
			}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, _ := setupTestClient(t, srv.URL+"/superCowork/sapi", now, &auth.Credentials{
		Token:     token,
		ExpiresAt: now.Add(5 * 24 * time.Hour),
	})

	uc, err := client.GetUserCenter(context.Background())
	if err != nil {
		t.Fatalf("GetUserCenter string-numbers error: %v", err)
	}
	if uc.CurrentPointsBalance != 2500.5 || uc.MaxConcurrentTasks != 2 || uc.PlanDisplayName != "Standard Plan" {
		t.Fatalf("unexpected UserCenter: %+v", uc)
	}
	if len(uc.Activities) != 2 || uc.Activities[0].Balance != 2500 || uc.Activities[0].ExpireDays != 30 || uc.Activities[1].ExpireDays != 7 {
		t.Fatalf("unexpected Activities: %+v", uc.Activities)
	}

	models, err := client.GetModelOptions(context.Background())
	if err != nil {
		t.Fatalf("GetModelOptions string-numbers error: %v", err)
	}
	if len(models) != 1 || models[0].CreditMultiplier != 2.1 || models[0].ContextWindow != 200000 || models[0].MaxOutput != 65536 {
		t.Fatalf("unexpected ModelOptions: %+v", models)
	}
}

func TestFlexNumbersEdgeCases(t *testing.T) {
	t.Parallel()

	// Empty string and null zero out cleanly; camelCase works.
	var uc UserCenter
	if err := json.Unmarshal([]byte(`{"currentPointsBalance": null, "maxConcurrentTasks": "", "planDisplayName": "Pro"}`), &uc); err != nil {
		t.Fatalf("unexpected error on null/empty: %v", err)
	}
	if uc.CurrentPointsBalance != 0 || uc.MaxConcurrentTasks != 0 || uc.PlanDisplayName != "Pro" {
		t.Fatalf("unexpected zeroed UserCenter: %+v", uc)
	}

	// Non-numeric strings and non-scalar tokens must fail explicitly.
	for _, bad := range []string{
		`{"current_points_balance": "not-a-number"}`,
		`{"max_concurrent_tasks": "abc"}`,
		`{"current_points_balance": "NaN"}`,
		`{"current_points_balance": {"nested": 1}}`,
		`{"max_concurrent_tasks": true}`,
	} {
		var dst UserCenter
		if err := json.Unmarshal([]byte(bad), &dst); err == nil {
			t.Fatalf("expected error for invalid payload %s, got %+v", bad, dst)
		}
	}
}

func TestSSEIncompleteStreamAndToolCalls(t *testing.T) {
	t.Parallel()

	t.Run("normal DONE completion succeeds", func(t *testing.T) {
		stream := "data: {\"id\":\"c1\",\"model\":\"qwen4-max\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"}}]}\n\n" +
			"data: [DONE]\n\n"
		res, env, err := parseSSEChatStream(strings.NewReader(stream), nil)
		if err != nil || env != nil {
			t.Fatalf("unexpected error: env=%+v err=%v", env, err)
		}
		if res.Content != "hello" {
			t.Fatalf("Content = %q, want hello", res.Content)
		}
	})

	t.Run("finish_reason stop without DONE succeeds", func(t *testing.T) {
		stream := "data: {\"id\":\"c2\",\"model\":\"qwen4-max\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"done\"}}]}\n\n" +
			"data: {\"id\":\"c2\",\"model\":\"qwen4-max\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n"
		res, env, err := parseSSEChatStream(strings.NewReader(stream), nil)
		if err != nil || env != nil {
			t.Fatalf("unexpected error: env=%+v err=%v", env, err)
		}
		if res.Content != "done" || res.FinishReason != "stop" {
			t.Fatalf("unexpected res: %+v", res)
		}
	})

	t.Run("partial content then immediate EOF returns ErrIncompleteStream", func(t *testing.T) {
		stream := "data: {\"id\":\"c3\",\"model\":\"qwen4-max\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"half answer\"}}]}\n\n"
		_, env, err := parseSSEChatStream(strings.NewReader(stream), nil)
		if env != nil {
			t.Fatalf("unexpected error envelope: %+v", env)
		}
		if !errors.Is(err, ErrIncompleteStream) {
			t.Fatalf("err = %v, want ErrIncompleteStream", err)
		}
	})

	t.Run("truncated tool_calls arguments at EOF returns ErrIncompleteStream", func(t *testing.T) {
		stream := "data: {\"id\":\"c4\",\"model\":\"qwen4-max\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"main.go\"}}]}}]}\n\n" +
			"data: [DONE]\n\n"
		_, _, err := parseSSEChatStream(strings.NewReader(stream), nil)
		if !errors.Is(err, ErrIncompleteStream) {
			t.Fatalf("err = %v, want ErrIncompleteStream", err)
		}
	})

	t.Run("tool_call missing function name returns ErrIncompleteStream", func(t *testing.T) {
		stream := "data: {\"id\":\"c5\",\"model\":\"qwen4-max\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"arguments\":\"{\\\"path\\\":\\\"a.go\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n" +
			"data: [DONE]\n\n"
		_, _, err := parseSSEChatStream(strings.NewReader(stream), nil)
		if !errors.Is(err, ErrIncompleteStream) {
			t.Fatalf("err = %v, want ErrIncompleteStream", err)
		}
	})
}

func TestHTTPClientBlocksCredentialRedirects(t *testing.T) {
	t.Parallel()

	var targetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":0,"data":{"userName":"should_never_reach"}}`))
	}))
	defer targetSrv.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+r.URL.RequestURI(), http.StatusFound)
	}))
	defer redirectSrv.Close()

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	token := makeMockToken(t, "corp01", "RedirSecret", now.Add(5*24*time.Hour))

	// 1. Default HTTP client blocks redirects on both business and chat endpoints.
	client, _ := setupTestClient(t, redirectSrv.URL+"/superCowork/sapi", now, &auth.Credentials{
		Token:     token,
		ExpiresAt: now.Add(5 * 24 * time.Hour),
	})

	if _, err := client.GetUserInfo(context.Background()); !errors.Is(err, ErrRedirectBlocked) {
		t.Fatalf("GetUserInfo err = %v, want ErrRedirectBlocked", err)
	}
	if _, err := client.ChatCompletions(context.Background(), ChatCompletionRequest{
		Stream:   false,
		Messages: []ChatMessage{{Role: "user", Content: "hi"}},
	}); !errors.Is(err, ErrRedirectBlocked) {
		t.Fatalf("ChatCompletions err = %v, want ErrRedirectBlocked", err)
	}
	if hits := targetHits.Load(); hits != 0 {
		t.Fatalf("redirect target received %d requests, want 0", hits)
	}

	// 2. Caller-provided HTTPClient with nil CheckRedirect is shallow-copied and still protected without mutating caller's client.
	callerHTTP := &http.Client{Timeout: 5 * time.Second}
	dir := t.TempDir()
	creds := &auth.Credentials{Token: token, ExpiresAt: now.Add(5 * 24 * time.Hour)}
	if _, err := auth.EnsureDeviceIdentity(creds); err != nil {
		t.Fatal(err)
	}
	if err := auth.SaveCredentials(dir, creds); err != nil {
		t.Fatal(err)
	}
	clk := newInstantClock(now)
	g, err := guard.New(guard.Options{DataDir: dir, MinInterval: 500 * time.Millisecond, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	customClient, err := NewClient(ClientOptions{
		Config: &config.Config{
			DataDir:      dir,
			BaseURL:      redirectSrv.URL + "/superCowork/sapi",
			ChannelKey:   "sk-MockChannelKey000001",
			DefaultModel: "qwen4-max",
		},
		Guard:      g,
		HTTPClient: callerHTTP,
		NowFunc:    clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if callerHTTP.CheckRedirect != nil {
		t.Fatal("NewClient mutated caller-owned HTTPClient.CheckRedirect")
	}
	if _, err := customClient.GetUserInfo(context.Background()); !errors.Is(err, ErrRedirectBlocked) {
		t.Fatalf("customClient GetUserInfo err = %v, want ErrRedirectBlocked", err)
	}
	if hits := targetHits.Load(); hits != 0 {
		t.Fatalf("redirect target received %d requests from customClient, want 0", hits)
	}
}

func TestFlexIntPrecisionAndBoundaries(t *testing.T) {
	t.Parallel()

	type box struct {
		V flexInt `json:"v"`
	}

	// Exact integer, negative, integral decimal, and scientific notation.
	validCases := []struct {
		raw  string
		want int
	}{
		{`{"v": 0}`, 0},
		{`{"v": -42}`, -42},
		{`{"v": "-42"}`, -42},
		{`{"v": "3.0"}`, 3},
		{`{"v": 3.0}`, 3},
		{`{"v": "-7.0"}`, -7},
		{`{"v": "1e3"}`, 1000},
	}
	if strconv.IntSize == 64 {
		// 2^53 + 1 cannot be represented accurately by float64; ParseInt must keep exact precision.
		validCases = append(validCases,
			struct {
				raw  string
				want int
			}{`{"v": 9007199254740993}`, 9007199254740993},
			struct {
				raw  string
				want int
			}{`{"v": "9007199254740993"}`, 9007199254740993},
		)
	}

	for _, tc := range validCases {
		var b box
		if err := json.Unmarshal([]byte(tc.raw), &b); err != nil {
			t.Fatalf("Unmarshal(%s) unexpected error: %v", tc.raw, err)
		}
		if int(b.V) != tc.want {
			t.Fatalf("Unmarshal(%s) = %d, want %d", tc.raw, int(b.V), tc.want)
		}
	}

	// Fractional values and integer overflows must fail explicitly.
	invalidCases := []string{
		`{"v": "3.5"}`,
		`{"v": 3.5}`,
		`{"v": "-1.25"}`,
		`{"v": 9223372036854775808}`,
		`{"v": "9223372036854775808"}`,
		`{"v": "-9223372036854775809"}`,
		`{"v": "1e30"}`,
		`{"v": "-1e30"}`,
		`{"v": "Infinity"}`,
		`{"v": "NaN"}`,
	}
	for _, raw := range invalidCases {
		var b box
		if err := json.Unmarshal([]byte(raw), &b); err == nil {
			t.Fatalf("Unmarshal(%s) expected error, got %d", raw, int(b.V))
		}
	}
}

func makeMockTokenForAccount(t *testing.T, tenant, accountName, accountID, sigSuffix string, exp time.Time) string {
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
	return tenant + ":" + hdr + "." + pay + ".MockSig" + sigSuffix
}

func TestSyncStatePreservesSameAccountCacheAndHandlesZeroAndSwitch(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	aliceTok := makeMockTokenForAccount(t, "corp01", "alice", "acc-alice", "AliceSecret99", now.Add(5*24*time.Hour))
	bobTok := makeMockTokenForAccount(t, "corp02", "bob", "acc-bob", "BobSecret88", now.Add(5*24*time.Hour))

	var mode atomic.Int32 // 0=ok(2500.5), 1=userCenter 503, 2=ok(0), 3=bob userCenter 503
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		curMode := mode.Load()
		switch {
		case strings.HasSuffix(r.URL.Path, endpointUserInfo):
			if curMode == 3 {
				_, _ = w.Write([]byte(`{"code":0,"data":{"accountId":"acc-bob","userName":"bob"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"data":{"accountId":"acc-alice","userName":"alice"}}`))
		case strings.HasSuffix(r.URL.Path, endpointUserCenter):
			switch curMode {
			case 0:
				_, _ = w.Write([]byte(`{"code":0,"data":{"current_points_balance":2500.5,"plan_display_name":"Standard Plan","max_concurrent_tasks":2}}`))
			case 1, 3:
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"code":50300,"message":"temporary backend unavailable for token ` + aliceTok + `"}`))
			case 2:
				_, _ = w.Write([]byte(`{"code":0,"data":{"current_points_balance":0,"plan_display_name":"Standard Plan","max_concurrent_tasks":2}}`))
			}
		case strings.HasSuffix(r.URL.Path, "/api/v1/model-options"):
			_, _ = w.Write([]byte(`{"code":0,"data":{"groups":[{"category":"frontier","models":[{"modelID":"qwen4-max","displayName":"Qwen4-Max","creditMultiplier":2.1,"limits":{"context":200000,"output":65536},"behavior":{"toolStream":true}}]}]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, dir := setupTestClient(t, srv.URL+"/superCowork/sapi", now, &auth.Credentials{
		Token:       aliceTok,
		Tenant:      "corp01",
		AccountID:   "acc-alice",
		AccountName: "alice",
		ExpiresAt:   now.Add(5 * 24 * time.Hour),
	})

	// 1. Initial successful SyncState caches balance 2500.5 and timestamps.
	st1, err := client.SyncState(context.Background())
	if err != nil {
		t.Fatalf("step 1 SyncState error: %v", err)
	}
	if st1.PointsBalance != 2500.5 || st1.PointsUpdatedAt.IsZero() || st1.ModelsUpdatedAt.IsZero() {
		t.Fatalf("step 1 unexpected state: %+v", st1)
	}
	if st1.LastRefreshError != "" || st1.LastErrorCode != 0 {
		t.Fatalf("step 1 expected clean error fields, got code=%d err=%q", st1.LastErrorCode, st1.LastRefreshError)
	}

	// 2. Subsequent SyncState where userCenter returns 503 must preserve cached 2500.5 and record redacted LastRefreshError.
	mode.Store(1)
	st2, err := client.SyncState(context.Background())
	if err == nil {
		t.Fatal("step 2 expected error on userCenter 503")
	}
	if st2.PointsBalance != 2500.5 || !st2.PointsUpdatedAt.Equal(st1.PointsUpdatedAt) || st2.PlanDisplayName != "Standard Plan" {
		t.Fatalf("step 2 did not preserve cached balance/plan: %+v", st2)
	}
	if st2.LastRefreshError == "" || strings.Contains(st2.LastRefreshError, "AliceSecret99") {
		t.Fatalf("step 2 LastRefreshError missing or leaked secret: %q", st2.LastRefreshError)
	}
	diskSt2, loadErr := auth.LoadState(dir)
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if diskSt2.PointsBalance != 2500.5 || !diskSt2.PointsUpdatedAt.Equal(st1.PointsUpdatedAt) || diskSt2.LastRefreshError == "" {
		t.Fatalf("step 2 persisted state.json lost cache or refresh error: %+v", diskSt2)
	}

	// 3. When userCenter succeeds with a genuine 0 balance, update to 0 and clear LastRefreshError/LastErrorCode.
	mode.Store(2)
	st3, err := client.SyncState(context.Background())
	if err != nil {
		t.Fatalf("step 3 SyncState error: %v", err)
	}
	if st3.PointsBalance != 0 || st3.PointsUpdatedAt.IsZero() {
		t.Fatalf("step 3 expected genuine 0 balance with PointsUpdatedAt, got %+v", st3)
	}
	if st3.LastRefreshError != "" || st3.LastErrorCode != 0 {
		t.Fatalf("step 3 expected cleared errors, got code=%d err=%q", st3.LastErrorCode, st3.LastRefreshError)
	}

	// Restore non-zero balance for Alice before switching accounts so we can verify zero cross-account inheritance.
	mode.Store(0)
	if _, err := client.SyncState(context.Background()); err != nil {
		t.Fatalf("restore alice balance error: %v", err)
	}

	// 4. Switch credentials to Bob while userCenter returns 503 -> Bob MUST NOT inherit Alice's cached balance or plan.
	bobCreds := &auth.Credentials{
		Token:       bobTok,
		DeviceID:    "aabbccddeeff",
		InstallID:   "11111111-2222-4333-8444-555555555555",
		Tenant:      "corp02",
		AccountID:   "acc-bob",
		AccountName: "bob",
		ExpiresAt:   now.Add(5 * 24 * time.Hour),
	}
	if err := auth.SaveCredentials(dir, bobCreds); err != nil {
		t.Fatal(err)
	}
	if _, err := client.LoadCredentials(); err != nil {
		t.Fatal(err)
	}

	mode.Store(3)
	st4, err := client.SyncState(context.Background())
	if err == nil {
		t.Fatal("step 4 expected error on Bob userCenter 503")
	}
	if st4.Tenant != "corp02" || st4.AccountID != "acc-bob" || st4.AccountName != "bob" {
		t.Fatalf("step 4 unexpected Bob identity: %+v", st4)
	}
	if st4.PointsBalance != 0 || !st4.PointsUpdatedAt.IsZero() || st4.PlanDisplayName != "" {
		t.Fatalf("step 4 leaked previous account cache to Bob: %+v", st4)
	}
	if st4.LastRefreshError == "" {
		t.Fatalf("step 4 expected LastRefreshError to distinguish failure from true 0 balance")
	}
}

func TestCircuitPersistenceFailureVisibleInClientErrorAndLog(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	token := makeMockToken(t, "corp01", "PersistFailTok", now.Add(5*24*time.Hour))
	var serverHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serverHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprintf(w, `{"code":40113,"message":"invalid signature for token=%s"}`, token)
	}))
	defer srv.Close()

	dir := t.TempDir()
	creds := &auth.Credentials{Token: token, ExpiresAt: now.Add(5 * 24 * time.Hour)}
	if _, err := auth.EnsureDeviceIdentity(creds); err != nil {
		t.Fatal(err)
	}
	if err := auth.SaveCredentials(dir, creds); err != nil {
		t.Fatal(err)
	}

	clk := newInstantClock(now)
	g, err := guard.New(guard.Options{
		DataDir:        dir,
		MaxConcurrency: 1,
		MinInterval:    500 * time.Millisecond,
		JitterMax:      0,
		Clock:          clk,
	})
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	client, err := NewClient(ClientOptions{
		Config: &config.Config{
			DataDir:      dir,
			BaseURL:      srv.URL + "/superCowork/sapi",
			AppVersion:   "3.1.1",
			ChannelKey:   "sk-MockChannelKey000001",
			DefaultModel: "qwen4-max",
		},
		Guard:     g,
		NowFunc:   clk.Now,
		LogWriter: &logBuf,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate circuit.json write failure by creating a directory at circuit.json.
	if err := os.Mkdir(guard.CircuitFilePath(dir), 0o700); err != nil {
		t.Fatal(err)
	}

	_, err = client.ChatCompletions(context.Background(), ChatCompletionRequest{
		Stream:   false,
		Messages: []ChatMessage{{Role: "user", Content: "hi"}},
	})
	if !errors.Is(err, guard.ErrCircuitOpen) {
		t.Fatalf("err = %v, want guard.ErrCircuitOpen", err)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *APIError, got %T", err)
	}
	if !apiErr.Tripped || !strings.Contains(apiErr.Message, "circuit persistence failed") {
		t.Fatalf("expected Tripped=true and persistence failure warning in APIError.Message, got %+v", apiErr)
	}
	if strings.Contains(apiErr.Message, "PersistFailTok") {
		t.Fatalf("APIError.Message leaked raw token: %q", apiErr.Message)
	}
	if !strings.Contains(logBuf.String(), "circuit persistence failed") {
		t.Fatalf("expected persistence failure warning in LogWriter, got %q", logBuf.String())
	}
	if strings.Contains(logBuf.String(), "PersistFailTok") {
		t.Fatalf("LogWriter leaked raw token: %q", logBuf.String())
	}

	// Subsequent request must remain blocked in-memory without contacting the server.
	if _, err := client.GetUserInfo(context.Background()); !errors.Is(err, guard.ErrCircuitOpen) {
		t.Fatalf("subsequent call err = %v, want ErrCircuitOpen", err)
	}
	if hits := serverHits.Load(); hits != 1 {
		t.Fatalf("serverHits = %d, want 1", hits)
	}
}

func TestCrossClientConcurrentRefreshCallsUpstreamOnce(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	oldToken := makeMockToken(t, "corp01", "SharedOld1", now.Add(6*time.Hour))
	newToken := makeMockToken(t, "corp01", "SharedNew2", now.Add(7*24*time.Hour))

	var refreshCalls atomic.Int32
	refreshReached := make(chan struct{}, 4)
	releaseRefresh := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/superCowork/sapi"+endpointTokenRefresh {
			http.NotFound(w, r)
			return
		}
		refreshCalls.Add(1)
		refreshReached <- struct{}{}
		<-releaseRefresh
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"code":0,"data":{"accessToken":%q,"expiresIn":604799,"absoluteExpiresAt":%d}}`, newToken, now.Add(89*24*time.Hour).Unix())
	}))
	defer srv.Close()

	dir := t.TempDir()
	initCreds := &auth.Credentials{
		Token:     oldToken,
		Version:   1,
		SessionID: "11111111-2222-4333-8444-aaaaaaaaaaaa",
		ExpiresAt: now.Add(6 * time.Hour),
	}
	if _, err := auth.EnsureDeviceIdentity(initCreds); err != nil {
		t.Fatal(err)
	}
	if err := auth.SaveCredentials(dir, initCreds); err != nil {
		t.Fatal(err)
	}

	newSharedClient := func() *Client {
		clk := newInstantClock(now)
		g, err := guard.New(guard.Options{
			DataDir:        dir,
			MaxConcurrency: 1,
			MinInterval:    500 * time.Millisecond,
			JitterMax:      0,
			Clock:          clk,
		})
		if err != nil {
			t.Fatal(err)
		}
		c, err := NewClient(ClientOptions{
			Config: &config.Config{
				DataDir:         dir,
				BaseURL:         srv.URL + "/superCowork/sapi",
				AppVersion:      "3.1.1",
				ChannelKey:      "sk-MockChannelKey000001",
				DefaultModel:    "qwen4-max",
				MaxConcurrency:  1,
				MinInterval:     500 * time.Millisecond,
				JitterMax:       0,
				InferTimeout:    10 * time.Second,
				BusinessTimeout: 5 * time.Second,
			},
			Guard:   g,
			NowFunc: clk.Now,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.LoadCredentials(); err != nil {
			t.Fatal(err)
		}
		return c
	}

	clientA := newSharedClient()
	clientB := newSharedClient()

	var (
		wg          sync.WaitGroup
		resA, resB  *auth.Credentials
		errA, errB  error
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		resA, errA = clientA.RefreshToken(context.Background())
	}()
	go func() {
		defer wg.Done()
		resB, errB = clientB.RefreshToken(context.Background())
	}()

	select {
	case <-refreshReached:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for first refresh request")
	}
	// Let the second client queue on refresh.lock before releasing the first refresh response.
	time.Sleep(60 * time.Millisecond)
	close(releaseRefresh)
	wg.Wait()

	if errA != nil || errB != nil {
		t.Fatalf("refresh errors: errA=%v errB=%v", errA, errB)
	}
	if got := refreshCalls.Load(); got != 1 {
		t.Fatalf("upstream token-refresh calls = %d, want 1", got)
	}
	if resA.Token != newToken || resB.Token != newToken {
		t.Fatalf("both clients must receive newToken: A=%q B=%q", resA.Token, resB.Token)
	}
	if resA.Version != 2 || resB.Version != 2 {
		t.Fatalf("expected Version=2 on both clients, got A=%d B=%d", resA.Version, resB.Version)
	}
	if resA.SessionID != initCreds.SessionID || resB.SessionID != initCreds.SessionID {
		t.Fatalf("refresh must preserve SessionID: A=%q B=%q want=%q", resA.SessionID, resB.SessionID, initCreds.SessionID)
	}

	diskCreds, err := auth.LoadCredentials(dir)
	if err != nil {
		t.Fatal(err)
	}
	if diskCreds.Token != newToken || diskCreds.Version != 2 || diskCreds.SessionID != initCreds.SessionID {
		t.Fatalf("unexpected persisted credentials: %+v", diskCreds)
	}
}
