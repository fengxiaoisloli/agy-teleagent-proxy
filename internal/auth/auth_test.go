package auth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func buildMockJWT(t *testing.T, payload map[string]any) string {
	t.Helper()
	hdrBytes, err := json.Marshal(map[string]any{"alg": "HS256", "typ": "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	payBytes, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	hdr := base64.RawURLEncoding.EncodeToString(hdrBytes)
	pay := base64.RawURLEncoding.EncodeToString(payBytes)
	sig := "MockSignatureSegment1234567890abcdef"
	return hdr + "." + pay + "." + sig
}

func TestCredentialsSaveAndLoadAtomic(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	exp := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	absExp := exp.Add(83 * 24 * time.Hour)

	creds := &Credentials{
		Token:             "corpA:" + buildMockJWT(t, map[string]any{"exp": exp.Unix(), "accountName": "alice"}),
		ChannelKey:        "sk-MockChannelKey000001",
		AccountName:       "alice",
		AccountID:         "u-1001",
		Tenant:            "corpA",
		ExpiresAt:         exp,
		AbsoluteExpiresAt: absExp,
	}

	changed, err := EnsureDeviceIdentity(creds)
	if err != nil {
		t.Fatalf("EnsureDeviceIdentity error: %v", err)
	}
	if !changed {
		t.Fatal("expected EnsureDeviceIdentity to generate new identity")
	}
	origDevice := creds.DeviceID
	origInstall := creds.InstallID

	if len(origDevice) != 12 {
		t.Fatalf("DeviceID len = %d, want 12 (%q)", len(origDevice), origDevice)
	}
	if !uuidV4LikeRegexp.MatchString(origInstall) {
		t.Fatalf("InstallID invalid UUID: %q", origInstall)
	}

	// Second call must preserve existing identity.
	changed, err = EnsureDeviceIdentity(creds)
	if err != nil {
		t.Fatalf("second EnsureDeviceIdentity error: %v", err)
	}
	if changed || creds.DeviceID != origDevice || creds.InstallID != origInstall {
		t.Fatal("EnsureDeviceIdentity overwrote existing valid identity")
	}

	if err := SaveCredentials(dir, creds); err != nil {
		t.Fatalf("SaveCredentials error: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(AuthFilePath(dir))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("auth.json mode = %o, want 0600", info.Mode().Perm())
		}
	}

	loaded, err := LoadCredentials(dir)
	if err != nil {
		t.Fatalf("LoadCredentials error: %v", err)
	}
	if loaded.Token != creds.Token || loaded.DeviceID != origDevice || loaded.InstallID != origInstall {
		t.Fatalf("loaded credentials mismatch: %+v", loaded)
	}
	if !loaded.ExpiresAt.Equal(exp) || !loaded.AbsoluteExpiresAt.Equal(absExp) {
		t.Fatalf("loaded timestamps mismatch: exp=%v abs=%v", loaded.ExpiresAt, loaded.AbsoluteExpiresAt)
	}
	if loaded.UpdatedAt.IsZero() {
		t.Fatal("expected UpdatedAt to be populated")
	}

	// Overwrite atomically and verify no leftover temp files.
	creds.AccountName = "alice-updated"
	if err := SaveCredentials(dir, creds); err != nil {
		t.Fatalf("second SaveCredentials error: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "auth.json" {
		t.Fatalf("unexpected files left in dir: %v", entries)
	}
}

func TestStateSaveAndLoadSanitizesReason(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	mockJWT := "tenant1:" + buildMockJWT(t, map[string]any{"sub": "u1"})
	st := &State{
		Authenticated:      true,
		AccountName:        "alice",
		PointsBalance:      17520.5,
		PlanDisplayName:    "Enterprise",
		MaxConcurrentTasks: 2,
		Models: []ModelSummary{
			{ID: "qwen4-max", DisplayName: "Qwen4-Max", CreditMultiplier: 2.1},
		},
		CircuitOpen:   true,
		CircuitCode:   40113,
		CircuitReason: "invalid signature for Bearer sk-FakeKey123456789012 token=" + mockJWT,
		LastErrorCode: 40113,
		LastCheckedAt: time.Now().UTC().Truncate(time.Second),
	}

	if err := SaveState(dir, st); err != nil {
		t.Fatalf("SaveState error: %v", err)
	}
	raw, err := os.ReadFile(StateFilePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "MockSignatureSegment") || strings.Contains(string(raw), "sk-FakeKey123456789012") {
		t.Fatalf("state.json leaked secret material: %s", string(raw))
	}

	loaded, err := LoadState(dir)
	if err != nil {
		t.Fatalf("LoadState error: %v", err)
	}
	if !loaded.Authenticated || loaded.PointsBalance != 17520.5 || !loaded.CircuitOpen || loaded.CircuitCode != 40113 {
		t.Fatalf("loaded state mismatch: %+v", loaded)
	}
}

func TestParseTokenInput(t *testing.T) {
	t.Parallel()

	bareJWT := buildMockJWT(t, map[string]any{"exp": 1900000000})
	tenantJWT := "ctyun:" + bareJWT

	cases := []struct {
		name    string
		input   string
		want    string
		wantErr error
	}{
		{
			name:  "raw tenant JWT",
			input: tenantJWT,
			want:  tenantJWT,
		},
		{
			name:  "bare 3-segment JWT",
			input: bareJWT,
			want:  bareJWT,
		},
		{
			name:  "with X-Token prefix and quotes",
			input: `"X-Token: ` + tenantJWT + `"`,
			want:  tenantJWT,
		},
		{
			name:  "custom scheme teleai-cowork callback",
			input: "teleai-cowork://auth?token=" + tenantJWT + "&foo=bar",
			want:  tenantJWT,
		},
		{
			name:  "https callback URL with query token",
			input: "https://agent.teleai.com.cn/callback?access_token=" + bareJWT,
			want:  bareJWT,
		},
		{
			name:  "https callback URL with fragment token",
			input: "https://agent.teleai.com.cn/login#token=" + tenantJWT,
			want:  tenantJWT,
		},
		{
			name:  "Location header with teleai-cowork URL and percent-encoded colon",
			input: "Location: teleai-cowork://auth?token=ctyun%3A" + bareJWT + "&state=ok",
			want:  tenantJWT,
		},
		{
			name:  "wrapped in angle brackets and trailing newline",
			input: "<teleai-cowork://auth?token=" + tenantJWT + ">\r\n",
			want:  tenantJWT,
		},
		{
			name:  "multiline DevTools response headers block",
			input: "HTTP/1.1 302 Found\r\nContent-Type: text/html\r\nLocation: teleai-cowork://auth?token=ctyun%3A" + bareJWT + "\r\nSet-Cookie: foo=bar; Path=/\r\n",
			want:  tenantJWT,
		},
		{
			name:  "Set-Cookie X-Token line with percent-encoded colon",
			input: "Set-Cookie: X-Token=ctyun%3A" + bareJWT + "; Path=/; HttpOnly; Secure",
			want:  tenantJWT,
		},
		{
			name:  "URL-encoded bare tenant token",
			input: "ctyun%3A" + bareJWT,
			want:  tenantJWT,
		},
		{
			name:  "wrapped token across terminal lines",
			input: "teleai-cowork://auth?token=" + tenantJWT[:20] + "\n" + tenantJWT[20:],
			want:  tenantJWT,
		},
		{
			name:    "code-only callback returns ErrCodeOnlyCallback",
			input:   "https://agent.teleai.com.cn/callback?code=one_time_code_123&state=xyz",
			wantErr: ErrCodeOnlyCallback,
		},
		{
			name:    "teleai-cowork code-only returns ErrCodeOnlyCallback",
			input:   "teleai-cowork://auth?code=abc123",
			wantErr: ErrCodeOnlyCallback,
		},
		{
			name:    "empty input",
			input:   "   ",
			wantErr: ErrEmptyTokenInput,
		},
		{
			name:    "malformed token",
			input:   "not-a-valid-jwt",
			wantErr: ErrInvalidTokenFormat,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseTokenInput(tc.input)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDecodeJWTClaims(t *testing.T) {
	t.Parallel()

	iat := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	exp := iat.Add(7 * 24 * time.Hour)

	jwt := "ent01:" + buildMockJWT(t, map[string]any{
		"iat":         iat.Unix(),
		"exp":         exp.Unix(),
		"accountName": "zhangsan",
		"accountId":   "acc-9988",
	})

	claims, err := DecodeJWTClaims(jwt)
	if err != nil {
		t.Fatalf("DecodeJWTClaims error: %v", err)
	}
	if claims.Tenant != "ent01" {
		t.Errorf("Tenant = %q, want ent01", claims.Tenant)
	}
	if claims.AccountName != "zhangsan" {
		t.Errorf("AccountName = %q, want zhangsan", claims.AccountName)
	}
	if claims.AccountID != "acc-9988" {
		t.Errorf("AccountID = %q, want acc-9988", claims.AccountID)
	}
	if !claims.IssuedAt.Equal(iat) {
		t.Errorf("IssuedAt = %v, want %v", claims.IssuedAt, iat)
	}
	if !claims.ExpiresAt.Equal(exp) {
		t.Errorf("ExpiresAt = %v, want %v", claims.ExpiresAt, exp)
	}
}

func TestRedactTokenAndText(t *testing.T) {
	t.Parallel()

	if got := RedactToken("short"); got != "***" {
		t.Errorf("RedactToken(short) = %q, want ***", got)
	}

	secretJWT := "corp:" + buildMockJWT(t, map[string]any{"accountName": "alice"})
	masked := RedactToken(secretJWT)
	if strings.Contains(masked, "MockSignatureSegment") {
		t.Fatalf("RedactToken leaked secret: %q", masked)
	}

	fakeSig := strings.Repeat("a1", 32)
	msg := "request failed: Authorization: Bearer sk-TestKey1234567890123 X-Token=" + secretJWT + " sig=" + fakeSig
	scrubbed := RedactText(msg)
	for _, leaked := range []string{"sk-TestKey1234567890123", "MockSignatureSegment", fakeSig} {
		if strings.Contains(scrubbed, leaked) {
			t.Fatalf("RedactText leaked %q in %q", leaked, scrubbed)
		}
	}
}

func TestScanChannelKeyFromAsar(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	mockKey := "sk-MockAsarKey123456789" // exact 23 chars ("sk-" + 20 alnum)

	t.Run("finds key across chunk boundary near NewApi", func(t *testing.T) {
		path := filepath.Join(dir, "mock-boundary.asar")
		var buf bytes.Buffer
		// Place NewApi and mockKey right across the 1 MiB chunk boundary.
		buf.Write(bytes.Repeat([]byte{0x00}, asarScanChunkSize-100))
		buf.WriteString(`{"provider":"NewApi","options":{"apiKey":"`)
		buf.Write(bytes.Repeat([]byte{' '}, 80))
		buf.WriteString(mockKey)
		buf.WriteString(`"}}`)
		buf.Write(bytes.Repeat([]byte{0x00}, 4096))

		if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}

		got, err := ScanChannelKeyFromAsar(path)
		if err != nil {
			t.Fatalf("ScanChannelKeyFromAsar error: %v", err)
		}
		if got != mockKey {
			t.Fatalf("got %q, want %q", got, mockKey)
		}
	})

	t.Run("returns ErrChannelKeyNotFound when absent", func(t *testing.T) {
		path := filepath.Join(dir, "mock-empty.asar")
		if err := os.WriteFile(path, []byte(`{"provider":"Other","apiKey":"sk-OtherProviderKey12345"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := ScanChannelKeyFromAsar(path)
		if !errors.Is(err, ErrChannelKeyNotFound) {
			t.Fatalf("err = %v, want ErrChannelKeyNotFound", err)
		}
	})
}

func TestParseTokenInputWrappedAcrossAllSegments(t *testing.T) {
	t.Parallel()

	bareJWT := buildMockJWT(t, map[string]any{
		"tenant":      "ctyun",
		"accountName": "alice",
		"exp":         1900000000,
	})
	tenantJWT := "ctyun:" + bareJWT

	parts := strings.Split(bareJWT, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT segments, got %d", len(parts))
	}

	// Compute split positions strictly inside segment 1 (header), segment 2 (payload), and segment 3 (signature).
	seg1Break := len("ctyun:") + len(parts[0])/2
	seg2Break := len("ctyun:") + len(parts[0]) + 1 + len(parts[1])/2
	seg3Break := len("ctyun:") + len(parts[0]) + 1 + len(parts[1]) + 1 + len(parts[2])/2

	breakPoints := []struct {
		label string
		pos   int
	}{
		{"segment1_header", seg1Break},
		{"segment2_payload", seg2Break},
		{"segment3_signature", seg3Break},
	}

	for _, bp := range breakPoints {
		for _, nl := range []struct {
			name string
			sep  string
		}{{"LF", "\n"}, {"CRLF", "\r\n"}} {
			wrappedRaw := tenantJWT[:bp.pos] + nl.sep + tenantJWT[bp.pos:]
			t.Run("raw_"+bp.label+"_"+nl.name, func(t *testing.T) {
				got, err := ParseTokenInput(wrappedRaw)
				if err != nil {
					t.Fatalf("ParseTokenInput failed: %v", err)
				}
				if got != tenantJWT {
					t.Fatalf("token truncated or altered:\ngot:  %q\nwant: %q", got, tenantJWT)
				}
			})

			wrappedURL := "teleai-cowork://auth?token=" + tenantJWT[:bp.pos] + nl.sep + tenantJWT[bp.pos:] + "&state=ok"
			t.Run("url_"+bp.label+"_"+nl.name, func(t *testing.T) {
				got, err := ParseTokenInput(wrappedURL)
				if err != nil {
					t.Fatalf("ParseTokenInput(url) failed: %v", err)
				}
				if got != tenantJWT {
					t.Fatalf("URL token truncated or altered:\ngot:  %q\nwant: %q", got, tenantJWT)
				}
			})

			wrappedLoc := "Location: teleai-cowork://auth?token=ctyun%3A" + bareJWT[:bp.pos-len("ctyun:")] + nl.sep + bareJWT[bp.pos-len("ctyun:"):]
			t.Run("location_"+bp.label+"_"+nl.name, func(t *testing.T) {
				got, err := ParseTokenInput(wrappedLoc)
				if err != nil {
					t.Fatalf("ParseTokenInput(location) failed: %v", err)
				}
				if got != tenantJWT {
					t.Fatalf("Location token truncated or altered:\ngot:  %q\nwant: %q", got, tenantJWT)
				}
			})
		}
	}
}

func TestParseTokenInputMultilineHeadersNoContamination(t *testing.T) {
	t.Parallel()

	bareJWT := buildMockJWT(t, map[string]any{"accountName": "alice", "exp": 1900000000})
	tenantJWT := "ctyun:" + bareJWT
	sigBreak := len(bareJWT) - 10

	// Location wraps inside the 3rd JWT segment and is immediately followed by Set-Cookie and other headers.
	headers := strings.Join([]string{
		"HTTP/1.1 302 Found",
		"Date: Thu, 10 Dec 2026 12:00:00 GMT",
		"Location: teleai-cowork://auth?token=ctyun%3A" + bareJWT[:sigBreak],
		bareJWT[sigBreak:],
		"Set-Cookie: session_id=not_a_jwt_value; Path=/; HttpOnly",
		"X-Request-Id: req-123456",
	}, "\r\n")

	got, err := ParseTokenInput(headers)
	if err != nil {
		t.Fatalf("ParseTokenInput(headers) error: %v", err)
	}
	if got != tenantJWT {
		t.Fatalf("got %q, want exact %q (must not contaminate with Set-Cookie)", got, tenantJWT)
	}
}

func TestParseTokenInputRejectsTruncatedAndAmbiguous(t *testing.T) {
	t.Parallel()

	jwtA := "ctyun:" + buildMockJWT(t, map[string]any{"accountName": "alice", "exp": 1900000000})
	jwtB := "ctyun:" + buildMockJWT(t, map[string]any{"accountName": "bob", "exp": 1900000999})

	parts := strings.Split(strings.TrimPrefix(jwtA, "ctyun:"), ".")
	truncatedPayload := "ctyun:" + parts[0] + "." + parts[1][:len(parts[1])/2] + "." + parts[2]
	fakeNonJSON := "ctyun:" + base64.RawURLEncoding.EncodeToString([]byte("not-json")) + "." + parts[1] + "." + parts[2]

	cases := []struct {
		name  string
		input string
	}{
		{"truncated payload", truncatedPayload},
		{"non-json header", fakeNonJSON},
		{"fabricated 3 segments", "ctyun:eyJbadheader.eyJbadpayload.FakeSig12345"},
		{"trailing garbage on same line", jwtA + " extra-garbage"},
		{"two distinct tokens across lines", jwtA + "\n" + jwtB},
		{"two distinct tokens in headers", "X-Token: " + jwtA + "\r\nSet-Cookie: X-Token=" + jwtB + "; Path=/"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := ParseTokenInput(tc.input); !errors.Is(err, ErrInvalidTokenFormat) {
				t.Fatalf("expected ErrInvalidTokenFormat, got token=%q err=%v", got, err)
			}
		})
	}
}

func TestRedactSecretsForOutbound(t *testing.T) {
	t.Parallel()

	secretJWT := "corp01:" + buildMockJWT(t, map[string]any{"accountName": "alice", "exp": 1900000000})
	sha256Vec := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	commitSHA := "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"

	doc := strings.Join([]string{
		`package demo`,
		`const expectedSHA256 = "` + sha256Vec + `"`,
		`const gitCommit = "` + commitSHA + `"`,
		`func Apply(creds *Creds) string { return creds.Token }`,
		`// Accidental leaked secrets below:`,
		`Authorization: Bearer sk-FakeSecret1234567890`,
		`Authorization: Basic dXNlcjpwYXNzMTIzNDU2`,
		`X-Token: ` + secretJWT,
		`Cookie: sid=SuperSecretSession987654; Path=/; HttpOnly`,
		`password="MyProdPassword!9988"`,
		`secret=RawSecretValue123456`,
		`-----BEGIN RSA PRIVATE KEY-----`,
		`MIIEowIBAAKCAQEAtmpPrivateKeyBody`,
		`-----END RSA PRIVATE KEY-----`,
	}, "\n")

	scrubbed := RedactSecretsForOutbound(doc)

	for _, secret := range []string{
		"sk-FakeSecret1234567890",
		"dXNlcjpwYXNzMTIzNDU2",
		"MockSignatureSegment1234567890abcdef",
		"SuperSecretSession987654",
		"MyProdPassword!9988",
		"RawSecretValue123456",
		"MIIEowIBAAKCAQEAtmpPrivateKeyBody",
	} {
		if strings.Contains(scrubbed, secret) {
			t.Errorf("RedactSecretsForOutbound leaked secret %q in:\n%s", secret, scrubbed)
		}
	}

	for _, keep := range []string{
		`package demo`,
		sha256Vec,
		commitSHA,
		`func Apply(creds *Creds) string { return creds.Token }`,
		`Path=/; HttpOnly`,
		`[REDACTED PRIVATE KEY]`,
	} {
		if !strings.Contains(scrubbed, keep) {
			t.Errorf("RedactSecretsForOutbound unexpectedly corrupted %q in:\n%s", keep, scrubbed)
		}
	}
}

func TestAcquireFileLockExclusionStaleReclaimAndSafeRelease(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	lockPath := AuthLockPath(dir)

	// 1. Mutual exclusion and context cancellation while locked.
	rel1, err := AcquireFileLock(context.Background(), lockPath, 30*time.Second)
	if err != nil {
		t.Fatalf("first AcquireFileLock error: %v", err)
	}

	shortCtx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	if _, err := AcquireFileLock(shortCtx, lockPath, 30*time.Second); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second AcquireFileLock while held = %v, want context.DeadlineExceeded", err)
	}

	// 2. Concurrent contender succeeds promptly after holder releases.
	var secondAcquired atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		rel2, acqErr := AcquireFileLock(context.Background(), lockPath, 30*time.Second)
		if acqErr != nil {
			t.Errorf("contender AcquireFileLock error: %v", acqErr)
			return
		}
		secondAcquired.Store(true)
		rel2()
	}()
	time.Sleep(25 * time.Millisecond)
	rel1()
	rel1() // idempotent
	wg.Wait()
	if !secondAcquired.Load() {
		t.Fatal("contender did not acquire lock after release")
	}

	// 3. Stale lock reclamation + original holder's late release must NOT delete the new owner's lock.
	staleRel, err := AcquireFileLock(context.Background(), lockPath, 50*time.Millisecond)
	if err != nil {
		t.Fatalf("AcquireFileLock(stale) error: %v", err)
	}
	oldTime := time.Now().Add(-2 * time.Minute)
	if err := os.Chtimes(lockPath, oldTime, oldTime); err != nil {
		t.Fatalf("Chtimes error: %v", err)
	}

	newRel, err := AcquireFileLock(context.Background(), lockPath, 50*time.Millisecond)
	if err != nil {
		t.Fatalf("reclaim stale lock error: %v", err)
	}
	// Late release by the crashed/stale holder must verify nonce and leave newRel's lock intact.
	staleRel()
	if _, statErr := os.Stat(lockPath); statErr != nil {
		t.Fatalf("stale release deleted new owner's lock file: %v", statErr)
	}

	// Third contender must still be blocked because newRel owns the lock.
	shortCtx2, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	if _, err := AcquireFileLock(shortCtx2, lockPath, 30*time.Second); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected new owner lock to still block contenders, got %v", err)
	}

	newRel()
	if _, statErr := os.Stat(lockPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected lock file removed after newRel(), statErr=%v", statErr)
	}
}
