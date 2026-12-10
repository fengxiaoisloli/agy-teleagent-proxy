package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	// DefaultBrowserAuthURL is the official TeleAgent web login entry point.
	DefaultBrowserAuthURL = "https://agent.teleai.com.cn/superCowork/sapi/cowork/auth"
	// DefaultBrowserLoginTimeout is the default wait duration for interactive browser login.
	DefaultBrowserLoginTimeout = 5 * time.Minute
	// EnvBrowserPath overrides automatic Chromium/Edge/Chrome browser discovery.
	EnvBrowserPath = "AGY_TELEAGENT_BROWSER_PATH"

	defaultCookieOrigin       = "https://agent.teleai.com.cn"
	defaultCDPListPollDelay   = 150 * time.Millisecond
	defaultCookiePollInterval = 1 * time.Second
	browserGracefulExitWait   = 1500 * time.Millisecond
	browserForcedExitWait     = 3 * time.Second
	profileCleanupMaxAttempts = 20
	profileCleanupRetryDelay  = 100 * time.Millisecond
)

var (
	// ErrNoBrowserFound indicates no supported Chromium-based desktop browser could be located.
	ErrNoBrowserFound = errors.New("auth: no Chromium/Edge/Chrome browser found; on headless/NAS hosts, log in on a local browser and import via `agy-teleagent-mcp login --stdin`")
	// ErrBrowserLoginCancelled indicates the browser window was closed before login completed or the context was cancelled.
	ErrBrowserLoginCancelled = errors.New("auth: browser login cancelled before capturing token")
)

// newBrowserCommand is a package-level seam for offline testing without launching a real browser.
var newBrowserCommand = exec.CommandContext

// BrowserLoginOptions configures interactive zero-dependency browser login via local loopback CDP.
type BrowserLoginOptions struct {
	// AuthURL defaults to DefaultBrowserAuthURL.
	AuthURL string
	// BrowserPath optionally overrides automatic Chromium/Edge/Chrome discovery.
	BrowserPath string
	// DataDir is required; an isolated ephemeral profile is created at <DataDir>/.browser-login-*.
	// System %TEMP% is never used.
	DataDir string
	// Timeout defaults to DefaultBrowserLoginTimeout (5 minutes).
	Timeout time.Duration
	// LogWriter optionally receives redacted progress messages; defaults to io.Discard.
	LogWriter io.Writer
}

// FindBrowser locates a usable Chromium-based browser executable across Windows, macOS, and Linux.
// Search priority: explicitPath > AGY_TELEAGENT_BROWSER_PATH > platform standard locations / PATH.
func FindBrowser(explicitPath string) (string, error) {
	return findBrowser(explicitPath, runtime.GOOS, os.Getenv, exec.LookPath, isRegularFile)
}

func findBrowser(
	explicitPath string,
	goos string,
	getenv func(string) string,
	lookPath func(string) (string, error),
	fileExists func(string) bool,
) (string, error) {
	if p := strings.TrimSpace(explicitPath); p != "" {
		if fileExists(p) {
			return filepath.Clean(p), nil
		}
		if resolved, err := lookPath(p); err == nil && fileExists(resolved) {
			return filepath.Clean(resolved), nil
		}
		return "", fmt.Errorf("%w: configured browser path %q does not exist", ErrNoBrowserFound, p)
	}

	if envPath := strings.TrimSpace(getenv(EnvBrowserPath)); envPath != "" {
		if fileExists(envPath) {
			return filepath.Clean(envPath), nil
		}
		if resolved, err := lookPath(envPath); err == nil && fileExists(resolved) {
			return filepath.Clean(resolved), nil
		}
		return "", fmt.Errorf("%w: %s=%q does not exist", ErrNoBrowserFound, EnvBrowserPath, envPath)
	}

	switch goos {
	case "windows":
		for _, bin := range []string{"msedge", "chrome", "chromium"} {
			if resolved, err := lookPath(bin); err == nil && fileExists(resolved) {
				return filepath.Clean(resolved), nil
			}
		}
		envRoots := []string{
			strings.TrimSpace(getenv("ProgramFiles")),
			strings.TrimSpace(getenv("ProgramFiles(x86)")),
			strings.TrimSpace(getenv("LOCALAPPDATA")),
		}
		relPaths := [][]string{
			{"Microsoft", "Edge", "Application", "msedge.exe"},
			{"Google", "Chrome", "Application", "chrome.exe"},
			{"Chromium", "Application", "chrome.exe"},
		}
		for _, root := range envRoots {
			if root == "" {
				continue
			}
			for _, rel := range relPaths {
				cand := filepath.Join(append([]string{root}, rel...)...)
				if fileExists(cand) {
					return filepath.Clean(cand), nil
				}
			}
		}

	case "darwin":
		candidates := []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
		}
		if home := strings.TrimSpace(getenv("HOME")); home != "" {
			candidates = append(candidates,
				filepath.Join(home, "Applications", "Google Chrome.app", "Contents", "MacOS", "Google Chrome"),
				filepath.Join(home, "Applications", "Microsoft Edge.app", "Contents", "MacOS", "Microsoft Edge"),
				filepath.Join(home, "Applications", "Chromium.app", "Contents", "MacOS", "Chromium"),
			)
		}
		for _, cand := range candidates {
			if fileExists(cand) {
				return filepath.Clean(cand), nil
			}
		}
		for _, bin := range []string{"google-chrome", "chromium", "microsoft-edge"} {
			if resolved, err := lookPath(bin); err == nil && fileExists(resolved) {
				return filepath.Clean(resolved), nil
			}
		}

	default: // linux and other Unix-like platforms
		for _, bin := range []string{"google-chrome", "chromium", "chromium-browser", "microsoft-edge"} {
			if resolved, err := lookPath(bin); err == nil && fileExists(resolved) {
				return filepath.Clean(resolved), nil
			}
		}
	}

	return "", ErrNoBrowserFound
}

func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return !info.IsDir()
}

// BrowserLogin launches an isolated Chromium/Edge/Chrome app window with a temporary profile
// under opts.DataDir, attaches over loopback CDP (127.0.0.1), automatically captures the
// TeleAgent X-Token upon login completion, closes the window, and removes the temporary profile.
func BrowserLogin(ctx context.Context, opts BrowserLoginOptions) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	dataDir := strings.TrimSpace(opts.DataDir)
	if dataDir == "" {
		return "", errors.New("auth: browser login requires a non-empty DataDir (system temp directory is forbidden)")
	}

	authURL := strings.TrimSpace(opts.AuthURL)
	if authURL == "" {
		authURL = DefaultBrowserAuthURL
	}
	if _, err := url.ParseRequestURI(authURL); err != nil {
		return "", fmt.Errorf("auth: invalid browser login auth URL: %w", err)
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultBrowserLoginTimeout
	}

	logWriter := opts.LogWriter
	if logWriter == nil {
		logWriter = io.Discard
	}
	logf := func(format string, args ...any) {
		_, _ = fmt.Fprintf(logWriter, "[browser-login] "+format+"\n", args...)
	}

	browserPath, err := FindBrowser(opts.BrowserPath)
	if err != nil {
		return "", err
	}

	if err := os.MkdirAll(dataDir, dataDirPerm); err != nil {
		return "", fmt.Errorf("auth: ensure data dir for browser profile: %w", err)
	}

	profileDir, err := os.MkdirTemp(dataDir, ".browser-login-*")
	if err != nil {
		return "", fmt.Errorf("auth: create temporary browser profile under data dir: %w", err)
	}
	defer func() {
		if rmErr := removeDirWithRetry(profileDir); rmErr != nil {
			logf("warning: failed to remove temporary browser profile %s: %v", profileDir, rmErr)
		}
	}()

	port, err := allocateLoopbackPort()
	if err != nil {
		return "", fmt.Errorf("auth: allocate loopback CDP port: %w", err)
	}

	loginCtx, cancelLogin := context.WithTimeout(ctx, timeout)
	defer cancelLogin()

	procCtx, cancelProc := context.WithCancel(context.Background())
	defer cancelProc()

	args := []string{
		"--user-data-dir=" + profileDir,
		"--remote-debugging-address=127.0.0.1",
		fmt.Sprintf("--remote-debugging-port=%d", port),
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-extensions",
		"--window-size=520,760",
		"--app=" + authURL,
	}

	cmd := newBrowserCommand(procCtx, browserPath, args...)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard

	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("auth: launch browser %q: %w", filepath.Base(browserPath), err)
	}
	logf("launched browser window (%s) on loopback debug port %d", filepath.Base(browserPath), port)

	procExitCh := make(chan error, 1)
	go func() {
		procExitCh <- cmd.Wait()
	}()

	var processExited bool
	ensureBrowserStopped := func(gracefulRequested bool) {
		if processExited {
			return
		}
		if gracefulRequested {
			select {
			case <-procExitCh:
				processExited = true
				return
			case <-time.After(browserGracefulExitWait):
			}
		}
		cancelProc()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-procExitCh:
			processExited = true
		case <-time.After(browserForcedExitWait):
		}
	}
	defer func() {
		ensureBrowserStopped(false)
	}()

	directHTTP := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			Proxy: nil, // Bypass system HTTP_PROXY so 127.0.0.1 is never hijacked.
		},
	}
	defer directHTTP.CloseIdleConnections()

	wsURL, err := waitForCDPPageTarget(loginCtx, directHTTP, port, procExitCh)
	if err != nil {
		if errors.Is(err, ErrBrowserLoginCancelled) {
			processExited = true
		}
		return "", err
	}
	logf("connected to local browser CDP target; waiting for login completion")

	cookieURLs := buildCookieTargetURLs(authURL)
	token, gracefulClosed, err := captureTokenOverCDP(
		loginCtx,
		wsURL,
		cookieURLs,
		defaultCookiePollInterval,
		procExitCh,
		logf,
	)
	if errors.Is(err, ErrBrowserLoginCancelled) {
		processExited = true
	}
	ensureBrowserStopped(gracefulClosed)

	if err != nil {
		if errors.Is(err, context.Canceled) && ctx.Err() != nil {
			return "", ErrBrowserLoginCancelled
		}
		return "", err
	}

	logf("captured valid X-Token (%s); closing temporary browser", RedactToken(token))
	return token, nil
}

func allocateLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || addr.Port <= 0 {
		return 0, errors.New("unexpected TCP listener address")
	}
	return addr.Port, nil
}

func removeDirWithRetry(dir string) error {
	var lastErr error
	for i := 0; i < profileCleanupMaxAttempts; i++ {
		err := os.RemoveAll(dir)
		if err == nil || errors.Is(err, os.ErrNotExist) {
			return nil
		}
		lastErr = err
		time.Sleep(profileCleanupRetryDelay)
	}
	return lastErr
}

func buildCookieTargetURLs(authURL string) []string {
	urls := []string{defaultCookieOrigin}
	if u, err := url.Parse(authURL); err == nil && u.Scheme != "" && u.Host != "" {
		origin := u.Scheme + "://" + u.Host
		if !strings.EqualFold(origin, defaultCookieOrigin) {
			urls = append(urls, origin)
		}
	}
	return urls
}

type cdpTargetInfo struct {
	Type                 string `json:"type"`
	URL                  string `json:"url"`
	WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
}

func waitForCDPPageTarget(
	ctx context.Context,
	client *http.Client,
	port int,
	procExitCh <-chan error,
) (string, error) {
	listURL := fmt.Sprintf("http://127.0.0.1:%d/json/list", port)
	ticker := time.NewTicker(defaultCDPListPollDelay)
	defer ticker.Stop()

	for {
		if wsURL, ok := pollCDPTargetOnce(ctx, client, listURL); ok {
			return wsURL, nil
		}

		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-procExitCh:
			return "", ErrBrowserLoginCancelled
		case <-ticker.C:
		}
	}
}

func pollCDPTargetOnce(ctx context.Context, client *http.Client, listURL string) (string, bool) {
	reqCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, listURL, nil)
	if err != nil {
		return "", false
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", false
	}

	var targets []cdpTargetInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&targets); err != nil {
		return "", false
	}

	var fallback string
	for _, t := range targets {
		if !strings.EqualFold(strings.TrimSpace(t.Type), "page") {
			continue
		}
		wsURL := strings.TrimSpace(t.WebSocketDebuggerURL)
		if wsURL == "" {
			continue
		}
		// Prefer a real navigation page over about:blank or devtools:// targets.
		lowerURL := strings.ToLower(strings.TrimSpace(t.URL))
		if lowerURL != "" && lowerURL != "about:blank" && !strings.HasPrefix(lowerURL, "devtools://") {
			return wsURL, true
		}
		if fallback == "" {
			fallback = wsURL
		}
	}
	if fallback != "" {
		return fallback, true
	}
	return "", false
}

type cdpCommand struct {
	ID     int    `json:"id"`
	Method string `json:"method"`
	Params any    `json:"params,omitempty"`
}

type cdpMessage struct {
	ID     int             `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
}

type cdpCookie struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Domain string `json:"domain"`
}

// captureTokenOverCDP connects to a loopback CDP page WebSocket, enables Network & Page domains,
// watches redirect/header/navigation events, polls Network.getCookies, and returns the first
// verified TeleAgent X-Token. It returns gracefulClosed=true if Browser.close was sent.
func captureTokenOverCDP(
	ctx context.Context,
	wsURL string,
	cookieURLs []string,
	cookiePollInterval time.Duration,
	procExitCh <-chan error,
	logf func(string, ...any),
) (token string, gracefulClosed bool, err error) {
	if cookiePollInterval <= 0 {
		cookiePollInterval = defaultCookiePollInterval
	}
	if len(cookieURLs) == 0 {
		cookieURLs = []string{defaultCookieOrigin}
	}

	ws, err := dialCDPWS(ctx, wsURL)
	if err != nil {
		return "", false, fmt.Errorf("auth: connect to local CDP websocket: %w", err)
	}

	readCtx, cancelRead := context.WithCancel(ctx)
	msgCh := make(chan []byte, 64)
	readErrCh := make(chan error, 1)
	readDone := make(chan struct{})

	go func() {
		defer close(readDone)
		for {
			data, readErr := ws.ReadText(readCtx)
			if readErr != nil {
				readErrCh <- readErr
				return
			}
			select {
			case msgCh <- data:
			case <-readCtx.Done():
				return
			}
		}
	}()

	cleanupReader := func(sendBrowserClose bool) bool {
		closedGracefully := false
		if sendBrowserClose {
			closeCtx, cancelClose := context.WithTimeout(context.Background(), 500*time.Millisecond)
			if sendErr := ws.WriteJSON(closeCtx, cdpCommand{ID: 999999, Method: "Browser.close"}); sendErr == nil {
				closedGracefully = true
			}
			cancelClose()
		}
		cancelRead()
		_ = ws.Close()
		<-readDone
		return closedGracefully
	}

	nextID := 1
	sendCmd := func(method string, params any) (int, error) {
		id := nextID
		nextID++
		if writeErr := ws.WriteJSON(ctx, cdpCommand{
			ID:     id,
			Method: method,
			Params: params,
		}); writeErr != nil {
			return 0, writeErr
		}
		return id, nil
	}

	if _, err := sendCmd("Network.enable", nil); err != nil {
		cleanupReader(false)
		return "", false, fmt.Errorf("auth: enable CDP Network domain: %w", err)
	}
	if _, err := sendCmd("Page.enable", nil); err != nil {
		cleanupReader(false)
		return "", false, fmt.Errorf("auth: enable CDP Page domain: %w", err)
	}

	cookieReqIDs := make(map[int]struct{})
	cookieTicker := time.NewTicker(cookiePollInterval)
	defer cookieTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			cleanupReader(false)
			return "", false, ctx.Err()

		case <-procExitCh:
			cleanupReader(false)
			return "", false, ErrBrowserLoginCancelled

		case readErr := <-readErrCh:
			cleanupReader(false)
			// If the user closed the browser window, the WebSocket typically closes a moment
			// before cmd.Wait() delivers on procExitCh. Check briefly so we report cancellation cleanly.
			if procExitCh != nil {
				select {
				case <-procExitCh:
					return "", false, ErrBrowserLoginCancelled
				case <-time.After(250 * time.Millisecond):
				}
			}
			if ctx.Err() != nil {
				return "", false, ctx.Err()
			}
			return "", false, fmt.Errorf("auth: CDP websocket closed unexpectedly: %w", readErr)

		case <-cookieTicker.C:
			id, sendErr := sendCmd("Network.getCookies", map[string]any{
				"urls": cookieURLs,
			})
			if sendErr != nil {
				if ctx.Err() != nil {
					cleanupReader(false)
					return "", false, ctx.Err()
				}
				continue
			}
			cookieReqIDs[id] = struct{}{}

		case raw := <-msgCh:
			var msg cdpMessage
			if unmarshalErr := json.Unmarshal(raw, &msg); unmarshalErr != nil {
				continue
			}

			if msg.ID > 0 {
				if _, isCookieResp := cookieReqIDs[msg.ID]; isCookieResp {
					delete(cookieReqIDs, msg.ID)
					if tok := extractTokenFromCookiesResult(msg.Result); tok != "" {
						if logf != nil {
							logf("token detected via CDP Network.getCookies")
						}
						closedGracefully := cleanupReader(true)
						return tok, closedGracefully, nil
					}
				}
				continue
			}

			if msg.Method != "" {
				if tok := extractTokenFromCDPEvent(msg.Method, msg.Params); tok != "" {
					if logf != nil {
						logf("token detected via CDP event %s", msg.Method)
					}
					closedGracefully := cleanupReader(true)
					return tok, closedGracefully, nil
				}
			}
		}
	}
}

func extractTokenFromCookiesResult(rawResult json.RawMessage) string {
	if len(rawResult) == 0 {
		return ""
	}
	var payload struct {
		Cookies []cdpCookie `json:"cookies"`
	}
	if err := json.Unmarshal(rawResult, &payload); err != nil {
		return ""
	}

	var fallback string
	for _, ck := range payload.Cookies {
		switch strings.ToLower(strings.TrimSpace(ck.Name)) {
		case "x-token", "operationtoken", "opertoken":
			tok, err := ParseTokenInput(ck.Value)
			if err != nil || tok == "" {
				continue
			}
			if strings.Contains(tok, ":") {
				return tok
			}
			if fallback == "" {
				fallback = tok
			}
		}
	}
	return fallback
}

func extractTokenFromCDPEvent(method string, rawParams json.RawMessage) string {
	if len(rawParams) == 0 {
		return ""
	}

	switch method {
	case "Network.responseReceivedExtraInfo":
		var params struct {
			Headers map[string]any `json:"headers"`
		}
		if err := json.Unmarshal(rawParams, &params); err == nil {
			return extractTokenFromCDPHeaders(params.Headers)
		}

	case "Network.responseReceived":
		var params struct {
			Response struct {
				URL     string         `json:"url"`
				Headers map[string]any `json:"headers"`
			} `json:"response"`
		}
		if err := json.Unmarshal(rawParams, &params); err == nil {
			if tok := extractTokenFromCDPHeaders(params.Response.Headers); tok != "" {
				return tok
			}
			if tok := extractTokenFromCandidateURL(params.Response.URL); tok != "" {
				return tok
			}
		}

	case "Network.requestWillBeSent":
		var params struct {
			Request struct {
				URL     string         `json:"url"`
				Headers map[string]any `json:"headers"`
			} `json:"request"`
			RedirectResponse *struct {
				Headers map[string]any `json:"headers"`
			} `json:"redirectResponse"`
		}
		if err := json.Unmarshal(rawParams, &params); err == nil {
			if tok := extractTokenFromCandidateURL(params.Request.URL); tok != "" {
				return tok
			}
			if params.RedirectResponse != nil {
				if tok := extractTokenFromCDPHeaders(params.RedirectResponse.Headers); tok != "" {
					return tok
				}
			}
			if tok := extractTokenFromCDPHeaders(params.Request.Headers); tok != "" {
				return tok
			}
		}

	case "Page.frameNavigated":
		var params struct {
			Frame struct {
				URL string `json:"url"`
			} `json:"frame"`
		}
		if err := json.Unmarshal(rawParams, &params); err == nil {
			return extractTokenFromCandidateURL(params.Frame.URL)
		}

	case "Page.navigatedWithinDocument":
		var params struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal(rawParams, &params); err == nil {
			return extractTokenFromCandidateURL(params.URL)
		}
	}

	return ""
}

func extractTokenFromCandidateURL(rawURL string) string {
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	if !strings.HasPrefix(lower, "teleai-cowork://") && !strings.Contains(lower, "token=") {
		return ""
	}
	tok, err := ParseTokenInput(s)
	if err != nil {
		return ""
	}
	return tok
}

func extractTokenFromCDPHeaders(headers map[string]any) string {
	if len(headers) == 0 {
		return ""
	}

	var fallback string
	record := func(tok string) (done bool) {
		if tok == "" {
			return false
		}
		if strings.Contains(tok, ":") {
			fallback = tok
			return true
		}
		if fallback == "" {
			fallback = tok
		}
		return false
	}

	for name, rawVal := range headers {
		strVal, ok := rawVal.(string)
		if !ok || strings.TrimSpace(strVal) == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "location":
			for _, line := range splitHeaderLines(strVal) {
				if tok, err := ParseTokenInput("Location: " + line); err == nil && tok != "" {
					if record(tok) {
						return fallback
					}
				}
			}
		case "set-cookie":
			for _, line := range splitHeaderLines(strVal) {
				if tok := extractTokenFromSetCookieLine(line); tok != "" {
					if record(tok) {
						return fallback
					}
				}
			}
		case "x-token":
			for _, line := range splitHeaderLines(strVal) {
				if tok, err := ParseTokenInput(line); err == nil && tok != "" {
					if record(tok) {
						return fallback
					}
				}
			}
		}
	}
	return fallback
}

func splitHeaderLines(val string) []string {
	normalized := strings.ReplaceAll(val, "\r\n", "\n")
	raw := strings.Split(normalized, "\n")
	out := make([]string, 0, len(raw))
	for _, line := range raw {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func extractTokenFromSetCookieLine(line string) string {
	var fallback string
	for _, segment := range strings.Split(line, ";") {
		part := strings.TrimSpace(segment)
		if part == "" {
			continue
		}
		k, v, hasEq := strings.Cut(part, "=")
		if !hasEq {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "x-token", "x_token", "operationtoken", "opertoken", "token", "access_token", "accesstoken":
			tok, err := ParseTokenInput(v)
			if err != nil || tok == "" {
				continue
			}
			if strings.Contains(tok, ":") {
				return tok
			}
			if fallback == "" {
				fallback = tok
			}
		}
	}
	return fallback
}
