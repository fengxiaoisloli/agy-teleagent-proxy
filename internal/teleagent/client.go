package teleagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/auth"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/config"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/guard"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/signer"
)

const (
	endpointChatCompletions = "/api/v1/chat/completions"
	endpointUserInfo        = "/cowork/user_info"
	endpointUserCenter      = "/user/portal/companyStore/userCenter"
	endpointModelOptions    = "/api/v1/model-options?language=zh-CN"
	endpointTokenRefresh    = "/cowork/auth/token-refresh"

	maxErrorBodyBytes = 64 * 1024
)

// ClientOptions configures a TeleAgent HTTP/SSE client.
type ClientOptions struct {
	Config     *config.Config
	Guard      *guard.Guard
	HTTPClient *http.Client
	NowFunc    func() time.Time
	LogWriter  io.Writer
}

// Client talks to the TeleAgent cloud inference gateway and business APIs
// using Go stdlib net/http, v1 two-round signing, and risk guardrails.
type Client struct {
	cfg        *config.Config
	guard      *guard.Guard
	httpClient *http.Client
	nowFn      func() time.Time
	logWriter  io.Writer

	credsMu      sync.RWMutex
	creds        *auth.Credentials
	credsModTime time.Time
	credsSize    int64
	credsHasStat bool

	refreshMu     sync.Mutex
	refreshFlight *refreshFlight
}

type refreshFlight struct {
	done  chan struct{}
	creds *auth.Credentials
	err   error
}

// NewClient creates a TeleAgent Client. If opts.Guard is nil, a default Guard is initialized from cfg.
func NewClient(opts ClientOptions) (*Client, error) {
	if opts.Config == nil {
		return nil, fmt.Errorf("teleagent: config is required")
	}
	cfgCopy := *opts.Config
	cfgCopy.Normalize()

	g := opts.Guard
	if g == nil {
		var err error
		g, err = guard.New(guard.Options{
			DataDir:        cfgCopy.DataDir,
			MaxConcurrency: cfgCopy.MaxConcurrency,
			MinInterval:    cfgCopy.MinInterval,
			JitterMax:      cfgCopy.JitterMax,
		})
		if err != nil {
			return nil, fmt.Errorf("teleagent: init guard: %w", err)
		}
	}

	blockRedirect := func(_ *http.Request, _ []*http.Request) error {
		return ErrRedirectBlocked
	}
	var httpClient *http.Client
	if opts.HTTPClient == nil {
		// Use Go stdlib default crypto/tls & net/http transport without altering User-Agent,
		// and refuse 3xx redirects so X-Token / Authorization headers are never forwarded.
		httpClient = &http.Client{
			CheckRedirect: blockRedirect,
		}
	} else if opts.HTTPClient.CheckRedirect == nil {
		// Shallow-copy caller's client so caller-owned state is never mutated while still blocking redirects.
		cp := *opts.HTTPClient
		cp.CheckRedirect = blockRedirect
		httpClient = &cp
	} else {
		httpClient = opts.HTTPClient
	}

	nowFn := opts.NowFunc
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	logWriter := opts.LogWriter
	if logWriter == nil {
		logWriter = os.Stderr
	}

	return &Client{
		cfg:        &cfgCopy,
		guard:      g,
		httpClient: httpClient,
		nowFn:      nowFn,
		logWriter:  logWriter,
	}, nil
}

// Guard returns the underlying safety guard / circuit breaker.
func (c *Client) Guard() *guard.Guard {
	return c.guard
}

// LoadCredentials reloads credentials from disk (and ensures persistent device identity).
func (c *Client) LoadCredentials() (*auth.Credentials, error) {
	creds, err := auth.LoadCredentials(c.cfg.DataDir)
	if err != nil {
		if errors.Is(err, auth.ErrCredentialsNotFound) {
			return nil, ErrNotAuthenticated
		}
		return nil, err
	}
	if strings.TrimSpace(creds.Token) == "" {
		return nil, ErrNotAuthenticated
	}

	changed, err := auth.EnsureDeviceIdentity(creds)
	if err != nil {
		return nil, err
	}
	if changed {
		lockCtx, cancel := context.WithTimeout(context.Background(), auth.DefaultLockStaleAfter)
		releaseLock, lockErr := auth.AcquireFileLock(lockCtx, auth.AuthLockPath(c.cfg.DataDir), auth.DefaultLockStaleAfter)
		cancel()
		if lockErr != nil {
			return nil, lockErr
		}
		if fresh, loadErr := auth.LoadCredentials(c.cfg.DataDir); loadErr == nil && fresh != nil && strings.TrimSpace(fresh.Token) != "" {
			creds = fresh
			if stillChanged, idErr := auth.EnsureDeviceIdentity(creds); idErr != nil {
				releaseLock()
				return nil, idErr
			} else if stillChanged {
				if saveErr := auth.SaveCredentials(c.cfg.DataDir, creds); saveErr != nil {
					releaseLock()
					return nil, saveErr
				}
			}
		} else if saveErr := auth.SaveCredentials(c.cfg.DataDir, creds); saveErr != nil {
			releaseLock()
			return nil, saveErr
		}
		releaseLock()
	}

	modTime, size, hasStat := c.statAuthFile()
	c.credsMu.Lock()
	cp := *creds
	c.creds = &cp
	c.credsModTime = modTime
	c.credsSize = size
	c.credsHasStat = hasStat
	c.credsMu.Unlock()
	return creds, nil
}

func (c *Client) statAuthFile() (time.Time, int64, bool) {
	info, err := os.Stat(auth.AuthFilePath(c.cfg.DataDir))
	if err != nil {
		return time.Time{}, 0, false
	}
	return info.ModTime(), info.Size(), true
}

func (c *Client) currentCredentials() (*auth.Credentials, error) {
	c.credsMu.RLock()
	cached := c.creds
	cachedModTime := c.credsModTime
	cachedSize := c.credsSize
	cachedHasStat := c.credsHasStat
	c.credsMu.RUnlock()

	if cached != nil && strings.TrimSpace(cached.Token) != "" {
		info, err := os.Stat(auth.AuthFilePath(c.cfg.DataDir))
		if err == nil {
			if cachedHasStat && info.ModTime().Equal(cachedModTime) && info.Size() == cachedSize {
				cp := *cached
				return &cp, nil
			}
			// Disk file changed externally (e.g. CLI or agy-webui login/refresh); reload.
			return c.LoadCredentials()
		}
		if errors.Is(err, os.ErrNotExist) {
			c.credsMu.Lock()
			c.creds = nil
			c.credsHasStat = false
			c.credsMu.Unlock()
			return nil, ErrNotAuthenticated
		}
		// Transient stat error: fall back to cached credentials.
		cp := *cached
		return &cp, nil
	}
	return c.LoadCredentials()
}

func (c *Client) setCachedCredentials(creds *auth.Credentials) {
	if creds == nil {
		return
	}
	modTime, size, hasStat := c.statAuthFile()
	cp := *creds
	c.credsMu.Lock()
	c.creds = &cp
	c.credsModTime = modTime
	c.credsSize = size
	c.credsHasStat = hasStat
	c.credsMu.Unlock()
}

func (c *Client) resolveChannelKey(creds *auth.Credentials) string {
	if k := strings.TrimSpace(c.cfg.ChannelKey); k != "" {
		return k
	}
	if creds != nil {
		return strings.TrimSpace(creds.ChannelKey)
	}
	return ""
}

// EnsureFreshToken verifies authentication state and triggers a single controlled token refresh
// when remaining validity is below 24h and within the 90-day absolute session lifetime.
func (c *Client) EnsureFreshToken(ctx context.Context) (*auth.Credentials, error) {
	creds, err := c.currentCredentials()
	if err != nil {
		return nil, err
	}

	now := c.nowFn().UTC()
	if !creds.AbsoluteExpiresAt.IsZero() && !now.Before(creds.AbsoluteExpiresAt) {
		return nil, ErrReloginRequired
	}

	if creds.ExpiresAt.IsZero() {
		if claims, claimErr := auth.DecodeJWTClaims(creds.Token); claimErr == nil && !claims.ExpiresAt.IsZero() {
			creds.ExpiresAt = claims.ExpiresAt
		}
	}

	if !creds.ExpiresAt.IsZero() {
		remaining := creds.ExpiresAt.Sub(now)
		if remaining < AutoRefreshWindow {
			refreshed, refreshErr := c.RefreshToken(ctx)
			if refreshErr == nil {
				return refreshed, nil
			}
			// Hard failures (circuit open or relogin required) must fail immediately.
			if errors.Is(refreshErr, guard.ErrCircuitOpen) || errors.Is(refreshErr, ErrReloginRequired) {
				return nil, refreshErr
			}
			// If token is already expired, propagate the refresh error.
			if remaining <= 0 {
				return nil, refreshErr
			}
			// Token still has positive remaining time; tolerate transient refresh error.
		}
	}

	return creds, nil
}

// RefreshToken calls POST /cowork/auth/token-refresh with singleflight deduplication so concurrent
// callers never double-rotate and revoke each other's token within the 60s grace window.
func (c *Client) RefreshToken(ctx context.Context) (*auth.Credentials, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	// Pre-flight check: do not enter refresh if circuit is already open.
	if st := c.guard.Status(); st.Open {
		return nil, fmt.Errorf("%w (code=%d reason=%s)", guard.ErrCircuitOpen, st.Code, st.Reason)
	}

	c.refreshMu.Lock()
	if flight := c.refreshFlight; flight != nil {
		c.refreshMu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-flight.done:
			if flight.err != nil {
				return nil, flight.err
			}
			cp := *flight.creds
			return &cp, nil
		}
	}

	flight := &refreshFlight{done: make(chan struct{})}
	c.refreshFlight = flight
	c.refreshMu.Unlock()

	creds, err := c.doRefreshToken(ctx)

	c.refreshMu.Lock()
	flight.creds = creds
	flight.err = err
	close(flight.done)
	c.refreshFlight = nil
	c.refreshMu.Unlock()

	if err != nil {
		return nil, err
	}
	cp := *creds
	return &cp, nil
}

func (c *Client) cachedCredentialsSnapshot() *auth.Credentials {
	c.credsMu.RLock()
	defer c.credsMu.RUnlock()
	if c.creds == nil || strings.TrimSpace(c.creds.Token) == "" {
		return nil
	}
	cp := *c.creds
	return &cp
}

func (c *Client) clearCachedCredentials() {
	c.credsMu.Lock()
	c.creds = nil
	c.credsHasStat = false
	c.credsModTime = time.Time{}
	c.credsSize = 0
	c.credsMu.Unlock()
}

func credentialsAdvanced(base, disk *auth.Credentials) bool {
	if base == nil || disk == nil {
		return false
	}
	if disk.SessionID != "" && disk.SessionID != base.SessionID {
		return true
	}
	if disk.Version > base.Version {
		return true
	}
	if strings.TrimSpace(disk.Token) != "" && strings.TrimSpace(disk.Token) != strings.TrimSpace(base.Token) {
		return true
	}
	return false
}

func (c *Client) loadDiskCredentialsLocked(ctx context.Context) (*auth.Credentials, error) {
	releaseAuthLock, err := auth.AcquireFileLock(ctx, auth.AuthLockPath(c.cfg.DataDir), auth.DefaultLockStaleAfter)
	if err != nil {
		return nil, err
	}
	defer releaseAuthLock()

	creds, err := auth.LoadCredentials(c.cfg.DataDir)
	if err != nil {
		if errors.Is(err, auth.ErrCredentialsNotFound) {
			return nil, ErrNotAuthenticated
		}
		return nil, err
	}
	if strings.TrimSpace(creds.Token) == "" {
		return nil, ErrNotAuthenticated
	}
	if changed, idErr := auth.EnsureDeviceIdentity(creds); idErr != nil {
		return nil, idErr
	} else if changed {
		if saveErr := auth.SaveCredentials(c.cfg.DataDir, creds); saveErr != nil {
			return nil, saveErr
		}
	}
	return creds, nil
}

func (c *Client) doRefreshToken(ctx context.Context) (*auth.Credentials, error) {
	// Capture the starting credential snapshot before acquiring cross-process locks
	// so we can detect if another process already rotated or re-logged in.
	baseCreds := c.cachedCredentialsSnapshot()
	if baseCreds == nil {
		var err error
		baseCreds, err = c.LoadCredentials()
		if err != nil {
			return nil, err
		}
	}

	refreshCtx, cancel := context.WithTimeout(ctx, TokenRefreshTimeout)
	defer cancel()

	// Layer 1 lock: serialize concurrent token-refresh calls across processes sharing DataDir
	// so two processes never double-rotate and revoke each other's token after 60s.
	releaseRefreshLock, err := auth.AcquireFileLock(refreshCtx, auth.RefreshLockPath(c.cfg.DataDir), auth.DefaultLockStaleAfter)
	if err != nil {
		return nil, fmt.Errorf("teleagent: acquire refresh lock: %w", err)
	}
	defer releaseRefreshLock()

	diskCreds, err := c.loadDiskCredentialsLocked(refreshCtx)
	if err != nil {
		if errors.Is(err, ErrNotAuthenticated) {
			c.clearCachedCredentials()
		}
		return nil, err
	}
	if credentialsAdvanced(baseCreds, diskCreds) {
		c.setCachedCredentials(diskCreds)
		return diskCreds, nil
	}

	// Re-check circuit breaker after waiting for refresh.lock.
	if st := c.guard.Status(); st.Open {
		return nil, fmt.Errorf("%w (code=%d reason=%s)", guard.ErrCircuitOpen, st.Code, st.Reason)
	}

	release, err := c.guard.Acquire(refreshCtx)
	if err != nil {
		return nil, err
	}
	defer release()

	req, err := http.NewRequestWithContext(refreshCtx, http.MethodPost, c.cfg.BaseURL+endpointTokenRefresh, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("teleagent: build token-refresh request: %w", err)
	}
	if err := signer.ApplyBusinessHeaders(req, signer.BusinessHeaderParams{
		Token:      diskCreds.Token,
		DeviceID:   diskCreds.DeviceID,
		AppVersion: c.cfg.AppVersion,
	}); err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("teleagent: token-refresh request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("teleagent: read token-refresh response: %w", err)
	}

	if apiErr := c.checkResponseError(endpointTokenRefresh, resp.StatusCode, body); apiErr != nil {
		return nil, apiErr
	}

	newToken, expiresIn, absExp, err := parseTokenRefreshPayload(body)
	if err != nil {
		return nil, err
	}

	// Layer 2 short lock + CAS: ensure an external fresh login (ExecuteLogin) that arrived
	// while this refresh was in flight is NEVER overwritten by the stale refresh response.
	casCtx, casCancel := context.WithTimeout(context.Background(), auth.DefaultLockStaleAfter)
	defer casCancel()
	releaseAuthLock, err := auth.AcquireFileLock(casCtx, auth.AuthLockPath(c.cfg.DataDir), auth.DefaultLockStaleAfter)
	if err != nil {
		return nil, fmt.Errorf("teleagent: acquire auth lock for refresh commit: %w", err)
	}
	defer releaseAuthLock()

	latestDisk, loadErr := auth.LoadCredentials(c.cfg.DataDir)
	if loadErr != nil {
		if errors.Is(loadErr, auth.ErrCredentialsNotFound) {
			c.clearCachedCredentials()
			return nil, ErrNotAuthenticated
		}
		return nil, fmt.Errorf("teleagent: reload credentials before refresh commit: %w", loadErr)
	}
	if credentialsAdvanced(diskCreds, latestDisk) {
		// Another process wrote a newer session/version (e.g. fresh login) while refresh was in flight.
		// Discard the stale refresh token and adopt the newer disk credentials.
		c.setCachedCredentials(latestDisk)
		return latestDisk, nil
	}

	now := c.nowFn().UTC()
	updated := *diskCreds
	updated.Token = newToken
	updated.Version = diskCreds.Version + 1
	updated.LastRefreshedAt = now
	if expiresIn > 0 {
		updated.ExpiresAt = now.Add(time.Duration(expiresIn) * time.Second)
	}
	if !absExp.IsZero() {
		updated.AbsoluteExpiresAt = absExp
	}
	if claims, claimErr := auth.DecodeJWTClaims(newToken); claimErr == nil {
		if updated.ExpiresAt.IsZero() && !claims.ExpiresAt.IsZero() {
			updated.ExpiresAt = claims.ExpiresAt
		}
		if claims.Tenant != "" {
			updated.Tenant = claims.Tenant
		}
		if claims.AccountName != "" {
			updated.AccountName = claims.AccountName
		}
		if claims.AccountID != "" {
			updated.AccountID = claims.AccountID
		}
	}

	if err := auth.SaveCredentials(c.cfg.DataDir, &updated); err != nil {
		return nil, fmt.Errorf("teleagent: save refreshed credentials: %w", err)
	}
	c.setCachedCredentials(&updated)
	return &updated, nil
}

// ChatCompletions sends a signed POST /api/v1/chat/completions request using single-pass JSON serialization
// so the exact byte slice signed by v1 HMAC-SHA256 is transmitted on the wire.
// Supports both SSE streaming (stream: true) and non-streaming JSON responses.
func (c *Client) ChatCompletions(ctx context.Context, req ChatCompletionRequest) (*ChatCompletionResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	creds, err := c.EnsureFreshToken(ctx)
	if err != nil {
		return nil, err
	}

	channelKey := c.resolveChannelKey(creds)
	if channelKey == "" {
		return nil, ErrMissingChannelKey
	}

	reqCopy := req
	reqCopy.Model = c.cfg.ResolveModel(reqCopy.Model)

	// Single serialization: the exact rawBody slice is hashed for v1 signature and transmitted.
	rawBody, err := json.Marshal(reqCopy)
	if err != nil {
		return nil, fmt.Errorf("teleagent: marshal chat completion request: %w", err)
	}

	res, err := c.doChatCompletionsOnce(ctx, creds, channelKey, rawBody, reqCopy.Stream, reqCopy.OnDelta)
	if err != nil {
		var apiErr *APIError
		// Controlled single replay ONLY when 40114 (token expired); NEVER retry circuit-tripping codes.
		if errors.As(err, &apiErr) && apiErr.Code == CodeTokenExpired && !apiErr.Tripped {
			refreshed, refreshErr := c.RefreshToken(ctx)
			if refreshErr != nil {
				return nil, refreshErr
			}
			return c.doChatCompletionsOnce(ctx, refreshed, channelKey, rawBody, reqCopy.Stream, reqCopy.OnDelta)
		}
		return nil, err
	}
	return res, nil
}

func (c *Client) doChatCompletionsOnce(
	ctx context.Context,
	creds *auth.Credentials,
	channelKey string,
	rawBody []byte,
	expectStream bool,
	onDelta func(StreamDelta),
) (*ChatCompletionResult, error) {
	inferCtx, cancel := context.WithTimeout(ctx, c.cfg.InferTimeout)
	defer cancel()

	release, err := c.guard.Acquire(inferCtx)
	if err != nil {
		return nil, err
	}
	defer release()

	httpReq, err := http.NewRequestWithContext(
		inferCtx,
		http.MethodPost,
		c.cfg.BaseURL+endpointChatCompletions,
		bytes.NewReader(rawBody),
	)
	if err != nil {
		return nil, fmt.Errorf("teleagent: build chat completion request: %w", err)
	}
	httpReq.ContentLength = int64(len(rawBody))

	if _, err := signer.ApplyGatewayHeaders(httpReq, rawBody, signer.GatewayHeaderParams{
		Token:      creds.Token,
		ChannelKey: channelKey,
		DeviceID:   creds.DeviceID,
		InstallID:  creds.InstallID,
		AppVersion: c.cfg.AppVersion,
	}); err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("teleagent: chat completion request failed: %w", err)
	}
	defer resp.Body.Close()

	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	isSSE := strings.Contains(contentType, "text/event-stream")

	if resp.StatusCode != http.StatusOK || (!isSSE && !expectStream) || (!isSSE && strings.Contains(contentType, "application/json")) {
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if readErr != nil {
			return nil, fmt.Errorf("teleagent: read chat completion response: %w", readErr)
		}
		if apiErr := c.checkResponseError(endpointChatCompletions, resp.StatusCode, body); apiErr != nil {
			return nil, apiErr
		}
		return parseNonStreamChatResponse(body)
	}

	res, errEnv, parseErr := parseSSEChatStream(resp.Body, onDelta)
	if errEnv != nil {
		return nil, c.handleBusinessError(endpointChatCompletions, resp.StatusCode, errEnv.code, errEnv.message)
	}
	if parseErr != nil {
		return nil, parseErr
	}
	return res, nil
}

// GetUserInfo calls GET /cowork/user_info using O6() business headers.
func (c *Client) GetUserInfo(ctx context.Context) (*UserInfo, error) {
	body, err := c.doBusinessGET(ctx, endpointUserInfo)
	if err != nil {
		return nil, err
	}

	data := unwrapDataObject(body)
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("teleagent: parse user_info json: %w", err)
	}

	info := &UserInfo{
		AccountID:   firstString(raw, "accountId", "account_id", "userId", "user_id", "id"),
		AccountName: firstString(raw, "userName", "accountName", "user_name", "account_name", "nickName", "name"),
		Avatar:      firstString(raw, "avatar", "avatarUrl", "avatar_url"),
		Phone:       firstString(raw, "phone", "mobile"),
	}
	return info, nil
}

// GetUserCenter calls GET /user/portal/companyStore/userCenter using O6() business headers.
func (c *Client) GetUserCenter(ctx context.Context) (*UserCenter, error) {
	body, err := c.doBusinessGET(ctx, endpointUserCenter)
	if err != nil {
		return nil, err
	}

	data := unwrapDataObject(body)
	// UserCenter.UnmarshalJSON tolerates string-form numbers and snake_case /
	// camelCase field variants in a single pass.
	var uc UserCenter
	if err := json.Unmarshal(data, &uc); err != nil {
		return nil, fmt.Errorf("teleagent: parse userCenter json: %w", err)
	}
	return &uc, nil
}

// GetModelOptions calls GET /api/v1/model-options?language=zh-CN using O6() business headers.
func (c *Client) GetModelOptions(ctx context.Context) ([]ModelOption, error) {
	body, err := c.doBusinessGET(ctx, endpointModelOptions)
	if err != nil {
		return nil, err
	}

	data := unwrapDataObject(body)
	var payload struct {
		Groups []struct {
			Category string `json:"category"`
			ID       string `json:"id"`
			Models   []struct {
				ModelID          string   `json:"modelID"`
				ModelIDSnake     string   `json:"model_id"`
				ID               string   `json:"id"`
				DisplayName      string   `json:"displayName"`
				DisplayNameSnake string   `json:"display_name"`
				Category              string      `json:"category"`
				CreditMultiplier      flexFloat64 `json:"creditMultiplier"`
				CreditMultiplierSnake flexFloat64 `json:"credit_multiplier"`
				PointsMultiplier      flexFloat64 `json:"points_multiplier"`
				PointsMultiplierCamel flexFloat64 `json:"pointsMultiplier"`
				IsDefault             bool        `json:"isDefault"`
				IsDefaultSnake        bool        `json:"is_default"`
				LimitedTimeFree       bool        `json:"limitedTimeFree"`
				LimitedFreeSnake      bool        `json:"limited_time_free"`
				Tags                  []string    `json:"tags"`
				Limits                struct {
					Context flexInt `json:"context"`
					Input   flexInt `json:"input"`
					Output  flexInt `json:"output"`
				} `json:"limits"`
				Behavior struct {
					ToolStream bool `json:"toolStream"`
				} `json:"behavior"`
			} `json:"models"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("teleagent: parse model-options json: %w", err)
	}

	var out []ModelOption
	for _, grp := range payload.Groups {
		grpCat := grp.Category
		if grpCat == "" {
			grpCat = grp.ID
		}
		for _, m := range grp.Models {
			id := m.ModelID
			if id == "" {
				id = m.ModelIDSnake
			}
			if id == "" {
				id = m.ID
			}
			if id == "" {
				continue
			}
			disp := m.DisplayName
			if disp == "" {
				disp = m.DisplayNameSnake
			}
			cat := m.Category
			if cat == "" {
				cat = grpCat
			}
			mult := float64(m.CreditMultiplier)
			if mult == 0 {
				mult = float64(m.CreditMultiplierSnake)
			}
			if mult == 0 {
				mult = float64(m.PointsMultiplier)
			}
			if mult == 0 {
				mult = float64(m.PointsMultiplierCamel)
			}
			limitedFree := m.LimitedTimeFree || m.LimitedFreeSnake
			for _, tag := range m.Tags {
				if strings.EqualFold(tag, "limited_time_free") {
					limitedFree = true
				}
			}

			out = append(out, ModelOption{
				ID:               id,
				DisplayName:      disp,
				Category:         cat,
				ContextWindow:    int(m.Limits.Context),
				MaxInput:         int(m.Limits.Input),
				MaxOutput:        int(m.Limits.Output),
				ToolStream:       m.Behavior.ToolStream,
				CreditMultiplier: mult,
				LimitedTimeFree:  limitedFree,
				IsDefault:        m.IsDefault || m.IsDefaultSnake,
				Tags:             m.Tags,
			})
		}
	}
	return out, nil
}

// SyncState aggregates local auth/circuit state with remote account, points, and model metadata
// and atomically persists <DataDir>/state.json. When unauthenticated or circuit is open, it
// writes the local state snapshot without making any network requests.
// For the same authenticated account, previously cached points/plan/models are preserved across
// partial or full remote refresh failures so consumers can distinguish a true 0 balance from a refresh failure.
func (c *Client) SyncState(ctx context.Context) (*auth.State, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	now := c.nowFn().UTC()
	circuit := c.guard.Status()
	st := &auth.State{
		CircuitOpen:   circuit.Open,
		CircuitCode:   circuit.Code,
		CircuitReason: circuit.Reason,
		LastCheckedAt: now,
	}

	creds, err := c.currentCredentials()
	if err != nil {
		st.Authenticated = false
		st.Models = defaultModelSummaries()
		if saveErr := auth.SaveState(c.cfg.DataDir, st); saveErr != nil {
			return st, saveErr
		}
		if errors.Is(err, ErrNotAuthenticated) {
			return st, nil
		}
		return st, err
	}

	tenant := strings.TrimSpace(creds.Tenant)
	accountID := strings.TrimSpace(creds.AccountID)
	accountName := strings.TrimSpace(creds.AccountName)
	if tenant == "" || accountID == "" || accountName == "" {
		if claims, claimErr := auth.DecodeJWTClaims(creds.Token); claimErr == nil && claims != nil {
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

	st.Authenticated = true
	st.Tenant = tenant
	st.AccountID = accountID
	st.AccountName = accountName
	st.ExpiresAt = creds.ExpiresAt
	st.AbsoluteExpiresAt = creds.AbsoluteExpiresAt

	// Seed cached fields from existing state.json only when it belongs to the exact same account.
	if prevState, prevErr := auth.LoadState(c.cfg.DataDir); prevErr == nil && isSameStateAccount(prevState, tenant, accountID, accountName) {
		st.PointsBalance = prevState.PointsBalance
		st.PointsUpdatedAt = prevState.PointsUpdatedAt
		st.PlanDisplayName = prevState.PlanDisplayName
		st.MaxConcurrentTasks = prevState.MaxConcurrentTasks
		if len(prevState.Models) > 0 {
			st.Models = append([]auth.ModelSummary(nil), prevState.Models...)
		}
		st.ModelsUpdatedAt = prevState.ModelsUpdatedAt
		st.LastErrorCode = prevState.LastErrorCode
		st.LastRefreshError = prevState.LastRefreshError
	}

	// Never contact upstream if the circuit breaker is already open.
	if circuit.Open {
		if len(st.Models) == 0 {
			st.Models = defaultModelSummaries()
		}
		if saveErr := auth.SaveState(c.cfg.DataDir, st); saveErr != nil {
			return st, saveErr
		}
		return st, nil
	}

	var firstErr error
	recordErr := func(callErr error) {
		if callErr == nil {
			return
		}
		if firstErr == nil {
			firstErr = callErr
		}
		var apiErr *APIError
		if errors.As(callErr, &apiErr) && apiErr.Code != 0 {
			st.LastErrorCode = apiErr.Code
		}
		latestCircuit := c.guard.Status()
		st.CircuitOpen = latestCircuit.Open
		st.CircuitCode = latestCircuit.Code
		st.CircuitReason = latestCircuit.Reason
	}

	if info, callErr := c.GetUserInfo(ctx); callErr == nil {
		if strings.TrimSpace(info.AccountName) != "" {
			st.AccountName = strings.TrimSpace(info.AccountName)
		}
		if strings.TrimSpace(info.AccountID) != "" {
			st.AccountID = strings.TrimSpace(info.AccountID)
		}
	} else {
		recordErr(callErr)
	}

	if !st.CircuitOpen {
		if uc, callErr := c.GetUserCenter(ctx); callErr == nil {
			st.PointsBalance = uc.CurrentPointsBalance
			st.PointsUpdatedAt = now
			st.PlanDisplayName = uc.PlanDisplayName
			st.MaxConcurrentTasks = uc.MaxConcurrentTasks
		} else {
			recordErr(callErr)
		}
	}

	if !st.CircuitOpen {
		if models, callErr := c.GetModelOptions(ctx); callErr == nil && len(models) > 0 {
			summaries := make([]auth.ModelSummary, 0, len(models))
			for _, m := range models {
				summaries = append(summaries, auth.ModelSummary{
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
			st.Models = summaries
			st.ModelsUpdatedAt = now
		} else if callErr != nil {
			recordErr(callErr)
		}
	}

	if firstErr == nil {
		st.LastErrorCode = 0
		st.LastRefreshError = ""
	} else {
		st.LastRefreshError = auth.RedactText(firstErr.Error())
	}

	if len(st.Models) == 0 {
		st.Models = defaultModelSummaries()
	}

	if saveErr := auth.SaveState(c.cfg.DataDir, st); saveErr != nil {
		return st, saveErr
	}
	return st, firstErr
}

func isSameStateAccount(prev *auth.State, tenant, accountID, accountName string) bool {
	if prev == nil || !prev.Authenticated {
		return false
	}
	prevTenant := strings.TrimSpace(prev.Tenant)
	if prevTenant != "" && tenant != "" && !strings.EqualFold(prevTenant, tenant) {
		return false
	}
	prevID := strings.TrimSpace(prev.AccountID)
	if prevID != "" && accountID != "" {
		return prevID == accountID
	}
	prevName := strings.TrimSpace(prev.AccountName)
	if prevName != "" && accountName != "" {
		return prevName == accountName
	}
	return false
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

func (c *Client) doBusinessGET(ctx context.Context, endpoint string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	creds, err := c.EnsureFreshToken(ctx)
	if err != nil {
		return nil, err
	}

	body, err := c.doBusinessGETOnce(ctx, creds, endpoint)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.Code == CodeTokenExpired && !apiErr.Tripped {
			refreshed, refreshErr := c.RefreshToken(ctx)
			if refreshErr != nil {
				return nil, refreshErr
			}
			return c.doBusinessGETOnce(ctx, refreshed, endpoint)
		}
		return nil, err
	}
	return body, nil
}

func (c *Client) doBusinessGETOnce(ctx context.Context, creds *auth.Credentials, endpoint string) ([]byte, error) {
	bizCtx, cancel := context.WithTimeout(ctx, c.cfg.BusinessTimeout)
	defer cancel()

	release, err := c.guard.Acquire(bizCtx)
	if err != nil {
		return nil, err
	}
	defer release()

	req, err := http.NewRequestWithContext(bizCtx, http.MethodGet, c.cfg.BaseURL+endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("teleagent: build request %s: %w", endpoint, err)
	}
	if err := signer.ApplyBusinessHeaders(req, signer.BusinessHeaderParams{
		Token:      creds.Token,
		DeviceID:   creds.DeviceID,
		AppVersion: c.cfg.AppVersion,
	}); err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("teleagent: %s request failed: %w", endpoint, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("teleagent: read %s response: %w", endpoint, err)
	}
	if apiErr := c.checkResponseError(endpoint, resp.StatusCode, body); apiErr != nil {
		return nil, apiErr
	}
	return body, nil
}

type rawErrorEnvelope struct {
	code    int
	message string
}

func detectErrorEnvelope(body []byte) *rawErrorEnvelope {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil
	}

	var top map[string]any
	if err := json.Unmarshal(trimmed, &top); err != nil {
		return nil
	}

	// OpenAI style: {"error": {"code": ..., "message": ...}}
	if errVal, ok := top["error"]; ok && errVal != nil {
		switch ev := errVal.(type) {
		case map[string]any:
			code := parseFlexibleInt(ev["code"])
			msg := firstString(ev, "message", "msg")
			if msg == "" {
				msg = firstString(top, "message", "msg")
			}
			return &rawErrorEnvelope{code: code, message: msg}
		case string:
			if strings.TrimSpace(ev) != "" {
				return &rawErrorEnvelope{code: parseFlexibleInt(top["code"]), message: ev}
			}
		}
	}

	// TeleAgent business envelope: {"code": 40113, "message": "..."}
	if codeRaw, hasCode := top["code"]; hasCode {
		code := parseFlexibleInt(codeRaw)
		if code != 0 && code != 200 {
			msg := firstString(top, "message", "msg", "detail")
			return &rawErrorEnvelope{code: code, message: msg}
		}
	}
	return nil
}

func (c *Client) checkResponseError(endpoint string, httpStatus int, body []byte) *APIError {
	if env := detectErrorEnvelope(body); env != nil {
		return c.handleBusinessError(endpoint, httpStatus, env.code, env.message)
	}
	if httpStatus < 200 || httpStatus >= 300 {
		snippet := string(body)
		if len(snippet) > maxErrorBodyBytes {
			snippet = snippet[:maxErrorBodyBytes]
		}
		return c.handleBusinessError(endpoint, httpStatus, 0, strings.TrimSpace(snippet))
	}
	return nil
}

func (c *Client) handleBusinessError(endpoint string, httpStatus, code int, rawMsg string) *APIError {
	safeMsg := auth.RedactText(strings.TrimSpace(rawMsg))
	apiErr := &APIError{
		HTTPStatus: httpStatus,
		Code:       code,
		Message:    safeMsg,
		Endpoint:   endpoint,
	}

	if guard.IsCircuitTripCode(code) {
		apiErr.Tripped = true
		apiErr.Retryable = false
		apiErr.Category = guard.ErrCircuitOpen
		if tripErr := c.guard.Trip(code, safeMsg); tripErr != nil {
			safeTripErr := auth.RedactText(tripErr.Error())
			if c.logWriter != nil {
				_, _ = fmt.Fprintf(c.logWriter, "[teleagent] WARNING: circuit breaker tripped in-memory (code=%d), but circuit persistence failed: %s\n", code, safeTripErr)
			}
			if apiErr.Message != "" {
				apiErr.Message += "; "
			}
			apiErr.Message += "circuit persistence failed: " + safeTripErr
		}
		return apiErr
	}

	switch code {
	case CodeClockSkew:
		apiErr.Category = ErrClockSkew
	case CodeMissingToken:
		apiErr.Category = ErrNotAuthenticated
	case CodeTokenExpired:
		apiErr.Category = ErrTokenExpired
	case CodeSessionNotFound, CodeAbsoluteExpired:
		apiErr.Category = ErrReloginRequired
	case CodePermissionDenied:
		apiErr.Category = ErrPermissionDenied
	case CodeRateLimited:
		apiErr.Category = ErrRateLimited
		apiErr.Retryable = true
	case CodeServiceUnavailable:
		apiErr.Category = ErrUpstreamUnavailable
		apiErr.Retryable = true
	default:
		switch httpStatus {
		case http.StatusPaymentRequired:
			apiErr.Category = ErrPermissionDenied
		case http.StatusTooManyRequests:
			apiErr.Category = ErrRateLimited
			apiErr.Retryable = true
		case http.StatusServiceUnavailable:
			apiErr.Category = ErrUpstreamUnavailable
			apiErr.Retryable = true
		}
	}
	return apiErr
}

func unwrapDataObject(body []byte) []byte {
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err == nil && len(bytes.TrimSpace(envelope.Data)) > 0 && !bytes.Equal(bytes.TrimSpace(envelope.Data), []byte("null")) {
		return envelope.Data
	}
	return body
}

func parseTokenRefreshPayload(body []byte) (accessToken string, expiresIn int64, absExp time.Time, err error) {
	data := unwrapDataObject(body)
	var m map[string]any
	if unmarshalErr := json.Unmarshal(data, &m); unmarshalErr != nil {
		return "", 0, time.Time{}, fmt.Errorf("teleagent: parse token-refresh json: %w", unmarshalErr)
	}

	accessToken = firstString(m, "accessToken", "access_token", "token")
	if accessToken == "" {
		return "", 0, time.Time{}, fmt.Errorf("teleagent: token-refresh response missing accessToken")
	}

	expiresIn = int64(firstInt(m, "expiresIn", "expires_in"))
	absExp = parseFlexibleTime(m["absoluteExpiresAt"])
	if absExp.IsZero() {
		absExp = parseFlexibleTime(m["absolute_expires_at"])
	}
	return accessToken, expiresIn, absExp, nil
}

func parseFlexibleInt(v any) int {
	switch tv := v.(type) {
	case float64:
		return int(tv)
	case int:
		return tv
	case int64:
		return int(tv)
	case json.Number:
		if n, err := tv.Int64(); err == nil {
			return int(n)
		}
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(tv)); err == nil {
			return n
		}
	}
	return 0
}

func parseFlexibleTime(v any) time.Time {
	switch tv := v.(type) {
	case float64:
		return unixFlexible(int64(tv))
	case int64:
		return unixFlexible(tv)
	case json.Number:
		if n, err := tv.Int64(); err == nil {
			return unixFlexible(n)
		}
	case string:
		s := strings.TrimSpace(tv)
		if s == "" {
			return time.Time{}
		}
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t.UTC()
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return unixFlexible(n)
		}
	}
	return time.Time{}
}

func unixFlexible(n int64) time.Time {
	if n <= 0 {
		return time.Time{}
	}
	if n >= 1_000_000_000_000 {
		return time.UnixMilli(n).UTC()
	}
	return time.Unix(n, 0).UTC()
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch tv := v.(type) {
		case string:
			if s := strings.TrimSpace(tv); s != "" {
				return s
			}
		case float64:
			if tv != 0 {
				return strconv.FormatInt(int64(tv), 10)
			}
		}
	}
	return ""
}

func firstInt(m map[string]any, keys ...string) int {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if n := parseFlexibleInt(v); n != 0 {
				return n
			}
		}
	}
	return 0
}

