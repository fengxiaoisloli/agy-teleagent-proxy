package auth

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// startMockRFC6455Server creates a local loopback httptest server that upgrades incoming
// connections using RFC 6455 and hands the raw net.Conn + bufio.Reader to handler.
func startMockRFC6455Server(
	t *testing.T,
	badAccept bool,
	handler func(conn net.Conn, br *bufio.Reader),
) (wsURL string, closeServer func()) {
	t.Helper()

	var wg sync.WaitGroup
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
		if key == "" {
			http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}

		accept := computeWSAccept(key)
		if badAccept {
			accept = "invalid-accept-value"
		}
		resp := "HTTP/1.1 101 Switching Protocols\r\n" +
			"Upgrade: websocket\r\n" +
			"Connection: Upgrade\r\n" +
			"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
		if _, err := rw.WriteString(resp); err != nil {
			_ = conn.Close()
			return
		}
		if err := rw.Flush(); err != nil {
			_ = conn.Close()
			return
		}

		if handler == nil {
			_ = conn.Close()
			return
		}
		wg.Add(1)
		defer wg.Done()
		defer conn.Close()
		handler(conn, rw.Reader)
	}))

	u, err := url.Parse(srv.URL)
	if err != nil {
		srv.Close()
		t.Fatalf("parse httptest server url: %v", err)
	}
	u.Scheme = "ws"
	u.Path = "/devtools/page/mock"

	return u.String(), func() {
		srv.CloseClientConnections()
		srv.Close()
		wg.Wait()
	}
}

func mockServerWriteFrame(w io.Writer, fin bool, opcode byte, payload []byte) error {
	var b0 byte = opcode & 0x0F
	if fin {
		b0 |= 0x80
	}
	hdr := []byte{b0}
	plen := len(payload)
	switch {
	case plen < 126:
		hdr = append(hdr, byte(plen))
	case plen <= 65535:
		hdr = append(hdr, 126, byte(plen>>8), byte(plen))
	default:
		hdr = append(hdr, 127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(plen))
		hdr = append(hdr, ext[:]...)
	}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if plen > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func mockServerReadFrame(br *bufio.Reader) (fin bool, opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return false, 0, nil, err
	}
	fin = (hdr[0] & 0x80) != 0
	opcode = hdr[0] & 0x0F
	masked := (hdr[1] & 0x80) != 0
	if !masked {
		return false, 0, nil, errors.New("client frame must be masked per RFC 6455")
	}
	plen := uint64(hdr[1] & 0x7F)
	switch plen {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		plen = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		plen = binary.BigEndian.Uint64(ext[:])
	}
	var maskKey [4]byte
	if _, err := io.ReadFull(br, maskKey[:]); err != nil {
		return false, 0, nil, err
	}
	payload = make([]byte, int(plen))
	if plen > 0 {
		if _, err := io.ReadFull(br, payload); err != nil {
			return false, 0, nil, err
		}
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}
	return fin, opcode, payload, nil
}

func TestCDPWSHandshakeFramesPingPongAndCancel(t *testing.T) {
	t.Parallel()

	t.Run("small_medium_large_fragmented_ping_pong", func(t *testing.T) {
		t.Parallel()

		smallMsg := "hello-cdp"
		mediumMsg := strings.Repeat("M", 2048) // 16-bit extended length
		largeMsg := strings.Repeat("L", 70000) // 64-bit extended length
		fragPart1 := `{"method":"Page.frame`
		fragPart2 := `Navigated","params":{}}`
		pingPayload := []byte("ping-check-123")

		pongCh := make(chan []byte, 1)
		serverErrCh := make(chan error, 1)

		wsURL, closeSrv := startMockRFC6455Server(t, false, func(conn net.Conn, br *bufio.Reader) {
			// Echo small, medium, and large frames sent by the client.
			for _, want := range []string{smallMsg, mediumMsg, largeMsg} {
				fin, op, got, err := mockServerReadFrame(br)
				if err != nil {
					serverErrCh <- fmt.Errorf("read client frame: %w", err)
					return
				}
				if !fin || op != wsOpText || string(got) != want {
					serverErrCh <- fmt.Errorf("client frame mismatch: fin=%v op=%d len=%d wantLen=%d", fin, op, len(got), len(want))
					return
				}
				if err := mockServerWriteFrame(conn, true, wsOpText, got); err != nil {
					serverErrCh <- fmt.Errorf("write echo frame: %w", err)
					return
				}
			}

			// Send fragmented text frame with an interleaved Ping control frame.
			if err := mockServerWriteFrame(conn, false, wsOpText, []byte(fragPart1)); err != nil {
				serverErrCh <- err
				return
			}
			if err := mockServerWriteFrame(conn, true, wsOpPing, pingPayload); err != nil {
				serverErrCh <- err
				return
			}
			// Expect Pong from client before finishing the fragmented text message.
			fin, op, gotPong, err := mockServerReadFrame(br)
			if err != nil {
				serverErrCh <- fmt.Errorf("read pong: %w", err)
				return
			}
			if !fin || op != wsOpPong {
				serverErrCh <- fmt.Errorf("expected pong frame, got fin=%v op=%d", fin, op)
				return
			}
			pongCh <- gotPong

			if err := mockServerWriteFrame(conn, true, wsOpContinuation, []byte(fragPart2)); err != nil {
				serverErrCh <- err
				return
			}

			// Keep connection open until client closes.
			_, _, _, _ = mockServerReadFrame(br)
		})
		defer closeSrv()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		ws, err := dialCDPWS(ctx, wsURL)
		if err != nil {
			t.Fatalf("dialCDPWS failed: %v", err)
		}
		defer ws.Close()

		for _, msg := range []string{smallMsg, mediumMsg, largeMsg} {
			if err := ws.WriteText(ctx, []byte(msg)); err != nil {
				t.Fatalf("WriteText(len=%d) error: %v", len(msg), err)
			}
			got, err := ws.ReadText(ctx)
			if err != nil {
				t.Fatalf("ReadText(len=%d) error: %v", len(msg), err)
			}
			if string(got) != msg {
				t.Fatalf("echo mismatch for len=%d: got len=%d", len(msg), len(got))
			}
		}

		reassembled, err := ws.ReadText(ctx)
		if err != nil {
			t.Fatalf("ReadText(fragmented) error: %v", err)
		}
		if want := fragPart1 + fragPart2; string(reassembled) != want {
			t.Fatalf("reassembled = %q, want %q", string(reassembled), want)
		}

		select {
		case gotPong := <-pongCh:
			if !bytes.Equal(gotPong, pingPayload) {
				t.Fatalf("pong payload = %q, want %q", string(gotPong), string(pingPayload))
			}
		case err := <-serverErrCh:
			t.Fatalf("mock server error: %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for pong verification")
		}
	})

	t.Run("context_cancel_unblocks_read", func(t *testing.T) {
		t.Parallel()

		releaseSrv := make(chan struct{})
		wsURL, closeSrv := startMockRFC6455Server(t, false, func(conn net.Conn, br *bufio.Reader) {
			<-releaseSrv
		})
		defer func() {
			close(releaseSrv)
			closeSrv()
		}()

		ws, err := dialCDPWS(context.Background(), wsURL)
		if err != nil {
			t.Fatalf("dialCDPWS failed: %v", err)
		}
		defer ws.Close()

		readCtx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()

		start := time.Now()
		_, err = ws.ReadText(readCtx)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("ReadText error = %v, want context.DeadlineExceeded", err)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("ReadText took too long to unblock after cancel: %v", elapsed)
		}
	})

	t.Run("rejects_bad_accept_and_non_loopback", func(t *testing.T) {
		t.Parallel()

		wsURL, closeSrv := startMockRFC6455Server(t, true, nil)
		defer closeSrv()

		if _, err := dialCDPWS(context.Background(), wsURL); err == nil {
			t.Fatal("expected dialCDPWS to reject mismatched Sec-WebSocket-Accept")
		}
		if _, err := dialCDPWS(context.Background(), "ws://example.com:9222/devtools/page/1"); err == nil {
			t.Fatal("expected dialCDPWS to reject non-loopback host")
		}
	})
}

func TestCaptureTokenFromCDPResponseReceivedExtraInfoLocation(t *testing.T) {
	t.Parallel()

	mockJWT := buildMockJWT(t, map[string]any{
		"tenant":      "corpA",
		"accountName": "tester",
		"exp":         time.Now().Add(24 * time.Hour).Unix(),
	})
	wantToken := "corpA:" + mockJWT
	encodedToken := url.QueryEscape(wantToken)

	gotBrowserClose := make(chan bool, 1)
	wsURL, closeSrv := startMockRFC6455Server(t, false, func(conn net.Conn, br *bufio.Reader) {
		sawCloseCmd := false
		defer func() { gotBrowserClose <- sawCloseCmd }()

		enabled := 0
		for {
			_, op, payload, err := mockServerReadFrame(br)
			if err != nil {
				return
			}
			if op == wsOpClose {
				return
			}
			var cmd cdpCommand
			if err := json.Unmarshal(payload, &cmd); err != nil {
				continue
			}
			switch cmd.Method {
			case "Network.enable", "Page.enable":
				enabled++
				_ = mockServerWriteFrame(conn, true, wsOpText, []byte(fmt.Sprintf(`{"id":%d,"result":{}}`, cmd.ID)))
				if enabled == 2 {
					evt := map[string]any{
						"method": "Network.responseReceivedExtraInfo",
						"params": map[string]any{
							"headers": map[string]any{
								"location": "teleai-cowork://auth?token=" + encodedToken,
							},
						},
					}
					evtBytes, _ := json.Marshal(evt)
					_ = mockServerWriteFrame(conn, true, wsOpText, evtBytes)
				}
			case "Browser.close":
				sawCloseCmd = true
				return
			}
		}
	})
	defer closeSrv()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var logs bytes.Buffer
	tok, graceful, err := captureTokenOverCDP(
		ctx,
		wsURL,
		[]string{defaultCookieOrigin},
		time.Hour,
		nil,
		func(format string, args ...any) { fmt.Fprintf(&logs, format+"\n", args...) },
	)
	if err != nil {
		t.Fatalf("captureTokenOverCDP failed: %v", err)
	}
	if tok != wantToken {
		t.Fatalf("captured token mismatch:\ngot:  %q\nwant: %q", tok, wantToken)
	}
	if !graceful {
		t.Fatal("expected graceful Browser.close request to be sent")
	}
	if strings.Contains(logs.String(), mockJWT) {
		t.Fatal("plaintext JWT leaked into browser login logs")
	}

	select {
	case closed := <-gotBrowserClose:
		if !closed {
			t.Fatal("mock CDP server did not observe Browser.close command")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for mock CDP server shutdown")
	}
}

func TestCaptureTokenFromCDPCookiesURLEncoded(t *testing.T) {
	t.Parallel()

	mockJWT := buildMockJWT(t, map[string]any{
		"tenant":      "corpB",
		"accountName": "cookieUser",
		"exp":         time.Now().Add(48 * time.Hour).Unix(),
	})
	wantToken := "corpB:" + mockJWT
	urlEncodedCookie := "corpB%3A" + mockJWT

	wsURL, closeSrv := startMockRFC6455Server(t, false, func(conn net.Conn, br *bufio.Reader) {
		cookiePolls := 0
		for {
			_, op, payload, err := mockServerReadFrame(br)
			if err != nil || op == wsOpClose {
				return
			}
			var cmd cdpCommand
			if err := json.Unmarshal(payload, &cmd); err != nil {
				continue
			}
			switch cmd.Method {
			case "Network.enable", "Page.enable":
				_ = mockServerWriteFrame(conn, true, wsOpText, []byte(fmt.Sprintf(`{"id":%d,"result":{}}`, cmd.ID)))
			case "Network.getCookies":
				cookiePolls++
				var cookies []cdpCookie
				if cookiePolls >= 2 {
					cookies = []cdpCookie{
						{Name: "JSESSIONID", Value: "ignored-session", Domain: "agent.teleai.com.cn"},
						{Name: "X-Token", Value: urlEncodedCookie, Domain: "agent.teleai.com.cn"},
					}
				}
				respBytes, _ := json.Marshal(map[string]any{
					"id": cmd.ID,
					"result": map[string]any{
						"cookies": cookies,
					},
				})
				_ = mockServerWriteFrame(conn, true, wsOpText, respBytes)
			case "Browser.close":
				return
			}
		}
	})
	defer closeSrv()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	tok, graceful, err := captureTokenOverCDP(
		ctx,
		wsURL,
		[]string{defaultCookieOrigin},
		30*time.Millisecond,
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("captureTokenOverCDP via cookies failed: %v", err)
	}
	if tok != wantToken {
		t.Fatalf("captured cookie token mismatch:\ngot:  %q\nwant: %q", tok, wantToken)
	}
	if !graceful {
		t.Fatal("expected Browser.close to be sent after cookie capture")
	}
}

func TestCaptureTokenIgnoresCodeOnlyAndCapturesSetCookie(t *testing.T) {
	t.Parallel()

	mockJWT := buildMockJWT(t, map[string]any{
		"tenant":      "corpC",
		"accountName": "setCookieUser",
		"exp":         time.Now().Add(24 * time.Hour).Unix(),
	})
	wantToken := "corpC:" + mockJWT

	wsURL, closeSrv := startMockRFC6455Server(t, false, func(conn net.Conn, br *bufio.Reader) {
		enabled := 0
		for {
			_, op, payload, err := mockServerReadFrame(br)
			if err != nil || op == wsOpClose {
				return
			}
			var cmd cdpCommand
			if err := json.Unmarshal(payload, &cmd); err != nil {
				continue
			}
			switch cmd.Method {
			case "Network.enable", "Page.enable":
				enabled++
				_ = mockServerWriteFrame(conn, true, wsOpText, []byte(fmt.Sprintf(`{"id":%d,"result":{}}`, cmd.ID)))
				if enabled == 2 {
					// First emit a one-time OAuth code redirect that must be ignored.
					codeEvt, _ := json.Marshal(map[string]any{
						"method": "Page.frameNavigated",
						"params": map[string]any{
							"frame": map[string]any{
								"url": "https://agent.teleai.com.cn/callback?code=temporary-code-123",
							},
						},
					})
					_ = mockServerWriteFrame(conn, true, wsOpText, codeEvt)

					// Then emit Set-Cookie carrying operationToken.
					cookieEvt, _ := json.Marshal(map[string]any{
						"method": "Network.responseReceivedExtraInfo",
						"params": map[string]any{
							"headers": map[string]any{
								"set-cookie": "theme=light; Path=/\noperationToken=corpC%3A" + mockJWT + "; Path=/; HttpOnly",
							},
						},
					})
					_ = mockServerWriteFrame(conn, true, wsOpText, cookieEvt)
				}
			case "Browser.close":
				return
			}
		}
	})
	defer closeSrv()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	tok, _, err := captureTokenOverCDP(ctx, wsURL, []string{defaultCookieOrigin}, time.Hour, nil, nil)
	if err != nil {
		t.Fatalf("captureTokenOverCDP failed: %v", err)
	}
	if tok != wantToken {
		t.Fatalf("captured token = %q, want %q", tok, wantToken)
	}
}

func TestFindBrowserEnvOverrideAndNotFound(t *testing.T) {
	dir := t.TempDir()
	fakeEnvBrowser := filepath.Join(dir, "fake-env-browser.exe")
	fakeExplicitBrowser := filepath.Join(dir, "fake-explicit-browser.exe")
	if err := os.WriteFile(fakeEnvBrowser, []byte("stub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fakeExplicitBrowser, []byte("stub"), 0o700); err != nil {
		t.Fatal(err)
	}

	t.Setenv(EnvBrowserPath, fakeEnvBrowser)

	gotEnv, err := FindBrowser("")
	if err != nil {
		t.Fatalf("FindBrowser with env override failed: %v", err)
	}
	if gotEnv != filepath.Clean(fakeEnvBrowser) {
		t.Fatalf("FindBrowser env override = %q, want %q", gotEnv, fakeEnvBrowser)
	}

	gotExplicit, err := FindBrowser(fakeExplicitBrowser)
	if err != nil {
		t.Fatalf("FindBrowser with explicit path failed: %v", err)
	}
	if gotExplicit != filepath.Clean(fakeExplicitBrowser) {
		t.Fatalf("FindBrowser explicit = %q, want %q", gotExplicit, fakeExplicitBrowser)
	}

	// Verify platform discovery and ErrNoBrowserFound with pure mocked environment.
	noEnv := func(string) string { return "" }
	noLook := func(string) (string, error) { return "", exec.ErrNotFound }
	noFile := func(string) bool { return false }

	for _, goos := range []string{"windows", "darwin", "linux"} {
		_, err := findBrowser("", goos, noEnv, noLook, noFile)
		if !errors.Is(err, ErrNoBrowserFound) {
			t.Fatalf("findBrowser(%s) err = %v, want ErrNoBrowserFound", goos, err)
		}
	}

	// Verify Windows standard ProgramFiles(x86) discovery without hardcoded paths.
	winEdge := filepath.Join("X:\\PF86", "Microsoft", "Edge", "Application", "msedge.exe")
	gotWin, err := findBrowser(
		"",
		"windows",
		func(k string) string {
			if k == "ProgramFiles(x86)" {
				return "X:\\PF86"
			}
			return ""
		},
		noLook,
		func(p string) bool { return p == winEdge },
	)
	if err != nil || gotWin != filepath.Clean(winEdge) {
		t.Fatalf("findBrowser(windows) = (%q, %v), want (%q, nil)", gotWin, err, winEdge)
	}

	// Verify Linux PATH discovery.
	gotLinux, err := findBrowser(
		"",
		"linux",
		noEnv,
		func(name string) (string, error) {
			if name == "chromium" {
				return "/usr/bin/chromium", nil
			}
			return "", exec.ErrNotFound
		},
		func(p string) bool { return p == "/usr/bin/chromium" },
	)
	if err != nil || gotLinux != filepath.Clean("/usr/bin/chromium") {
		t.Fatalf("findBrowser(linux) = (%q, %v), want (/usr/bin/chromium, nil)", gotLinux, err)
	}
}

// TestHelperFakeBrowserProcess acts as a lightweight cross-platform stub browser process
// when invoked by BrowserLogin lifecycle tests.
func TestHelperFakeBrowserProcess(t *testing.T) {
	mode := os.Getenv("AGY_TEST_FAKE_BROWSER_MODE")
	if mode == "" {
		return
	}
	switch mode {
	case "sleep":
		time.Sleep(30 * time.Second)
	case "exit_immediately":
		os.Exit(0)
	}
}

func TestBrowserLoginTimeoutCancelAndProfileCleanup(t *testing.T) {
	// Guard: empty DataDir must be rejected rather than falling back to OS temp.
	if _, err := BrowserLogin(context.Background(), BrowserLoginOptions{}); err == nil {
		t.Fatal("expected BrowserLogin to reject empty DataDir")
	}

	dataDir := t.TempDir()
	fakeBrowserStub := filepath.Join(dataDir, "stub-browser.exe")
	if err := os.WriteFile(fakeBrowserStub, []byte("stub"), 0o700); err != nil {
		t.Fatal(err)
	}

	assertNoProfileLeft := func(t *testing.T) {
		t.Helper()
		entries, err := os.ReadDir(dataDir)
		if err != nil {
			t.Fatalf("ReadDir(%s): %v", dataDir, err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".browser-login-") {
				t.Fatalf("temporary browser profile directory was not cleaned up: %s", e.Name())
			}
		}
	}

	origFactory := newBrowserCommand
	t.Cleanup(func() { newBrowserCommand = origFactory })

	t.Run("timeout_cleans_up_profile_dir", func(t *testing.T) {
		newBrowserCommand = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHelperFakeBrowserProcess$")
			cmd.Env = append(os.Environ(), "AGY_TEST_FAKE_BROWSER_MODE=sleep")
			return cmd
		}

		_, err := BrowserLogin(context.Background(), BrowserLoginOptions{
			BrowserPath: fakeBrowserStub,
			DataDir:     dataDir,
			Timeout:     300 * time.Millisecond,
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("BrowserLogin timeout err = %v, want context.DeadlineExceeded", err)
		}
		assertNoProfileLeft(t)
	})

	t.Run("user_close_window_returns_cancelled_and_cleans_up", func(t *testing.T) {
		newBrowserCommand = func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHelperFakeBrowserProcess$")
			cmd.Env = append(os.Environ(), "AGY_TEST_FAKE_BROWSER_MODE=exit_immediately")
			return cmd
		}

		_, err := BrowserLogin(context.Background(), BrowserLoginOptions{
			BrowserPath: fakeBrowserStub,
			DataDir:     dataDir,
			Timeout:     5 * time.Second,
		})
		if !errors.Is(err, ErrBrowserLoginCancelled) {
			t.Fatalf("BrowserLogin early exit err = %v, want ErrBrowserLoginCancelled", err)
		}
		assertNoProfileLeft(t)
	})
}
