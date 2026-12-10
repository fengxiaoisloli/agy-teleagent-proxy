package signer

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestJWTThirdSegment(t *testing.T) {
	t.Parallel()

	if got := JWTThirdSegment("tenantA:hdr.pay.sigValue123"); got != "sigValue123" {
		t.Fatalf("got %q, want sigValue123", got)
	}
	if got := JWTThirdSegment("hdr.pay.sig.with.extra.dots"); got != "sig.with.extra.dots" {
		t.Fatalf("got %q, want sig.with.extra.dots", got)
	}
	if got := JWTThirdSegment("opaque-token"); got != "opaque-token" {
		t.Fatalf("got %q, want opaque-token", got)
	}
}

func TestSignExactVector5And7Fields(t *testing.T) {
	t.Parallel()

	token := "corp01:eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.MockJwtThirdSeg"
	installID := "11111111-2222-4333-8444-555555555555"
	appVersion := "3.1.1"
	method := "post"
	requestURI := "/superCowork/sapi/api/v1/chat/completions?foo=1"
	ts := "1765000000"
	nonce := "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	rawBody := []byte(`{"model":"qwen4-max","messages":[{"role":"user","content":"ping"}],"stream":true}`)

	// Independently compute expected two-round HMAC-SHA256 per docs/protocol-audit.md section 4.3.
	bodySum := sha256.Sum256(rawBody)
	expectedBodyHash := hex.EncodeToString(bodySum[:])

	mac1 := hmac.New(sha256.New, []byte("MockJwtThirdSeg"))
	mac1.Write([]byte("superagent-auth-v1/" + token + "/" + installID + "/" + ts + "/" + nonce))
	expectedDerivedKey := hex.EncodeToString(mac1.Sum(nil))

	mac2 := hmac.New(sha256.New, []byte(expectedDerivedKey))
	mac2.Write([]byte("superagent-auth-v1\nPOST\n" + requestURI + "\n" + ts + "\n" + nonce + "\n" + appVersion + "\n" + expectedBodyHash))
	expectedSig := hex.EncodeToString(mac2.Sum(nil))

	got, err := Sign(SignInput{
		Token:      token,
		InstallID:  installID,
		AppVersion: appVersion,
		Method:     method,
		RequestURI: requestURI,
		Timestamp:  ts,
		Nonce:      nonce,
		RawBody:    rawBody,
	})
	if err != nil {
		t.Fatalf("Sign error: %v", err)
	}
	if got.BodyHash != expectedBodyHash {
		t.Fatalf("BodyHash = %q, want %q", got.BodyHash, expectedBodyHash)
	}
	if got.Signature != expectedSig {
		t.Fatalf("Signature = %q, want %q", got.Signature, expectedSig)
	}
}

func TestSignRejectsMissingFields(t *testing.T) {
	t.Parallel()

	base := SignInput{
		Token:      "corp:h.p.s",
		InstallID:  "11111111-2222-4333-8444-555555555555",
		AppVersion: "3.1.1",
		Method:     http.MethodPost,
		RequestURI: "/superCowork/sapi/api/v1/chat/completions",
	}

	cases := []struct {
		name    string
		mutate  func(*SignInput)
		wantErr error
	}{
		{"missing token", func(s *SignInput) { s.Token = "" }, ErrMissingToken},
		{"missing install_id", func(s *SignInput) { s.InstallID = "   " }, ErrMissingInstallID},
		{"missing app_version", func(s *SignInput) { s.AppVersion = "" }, ErrMissingAppVersion},
		{"missing method", func(s *SignInput) { s.Method = "" }, ErrMissingMethod},
		{"missing request_uri", func(s *SignInput) { s.RequestURI = "" }, ErrMissingRequestURI},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := base
			tc.mutate(&in)
			if _, err := Sign(in); !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestGatewayHeadersHTTPTestByteForByteVerification(t *testing.T) {
	t.Parallel()

	token := "corp01:eyJhbGciOiJIUzI1NiJ9.eyJ1IjoxfQ.ServerVerifySigKey"
	channelKey := "sk-MockChannelKey000001"
	deviceID := "a1b2c3d4e5f6"
	installID := "12345678-1234-4123-8123-1234567890ab"
	appVersion := "3.1.1"
	rawBody := []byte(`{"model":"kimi-k3.1-pro-a","stream":true,"messages":[{"role":"user","content":"hello"}]}`)

	var verified bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		receivedBody, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !bytes.Equal(receivedBody, rawBody) {
			t.Errorf("received body differs from signed bytes")
		}

		// Verify all required headers.
		if r.Header.Get(HeaderAuthorization) != "Bearer "+channelKey {
			t.Errorf("Authorization = %q", r.Header.Get(HeaderAuthorization))
		}
		if r.Header.Get(HeaderRouteTarget) != RouteTargetOpsGateway {
			t.Errorf("X-Route-Target = %q", r.Header.Get(HeaderRouteTarget))
		}
		if r.Header.Get(HeaderSignVersion) != SignVersion {
			t.Errorf("X-Superagent-Sign-Version = %q", r.Header.Get(HeaderSignVersion))
		}
		if r.Header.Get(HeaderDeviceID) != deviceID {
			t.Errorf("X-Superagent-Device-Id = %q", r.Header.Get(HeaderDeviceID))
		}
		if r.Header.Get(HeaderUpstreamRequestID) == "" || r.Header.Get(HeaderRequestID) == "" {
			t.Errorf("missing tracing request IDs")
		}

		// Recompute server-side v1 signature over exact received wire bytes.
		recomputed, err := Sign(SignInput{
			Token:      r.Header.Get(HeaderToken),
			InstallID:  r.Header.Get(HeaderInstallID),
			AppVersion: r.Header.Get(HeaderAppVersion),
			Method:     r.Method,
			RequestURI: r.URL.RequestURI(),
			Timestamp:  r.Header.Get(HeaderTimestamp),
			Nonce:      r.Header.Get(HeaderNonce),
			RawBody:    receivedBody,
		})
		if err != nil {
			t.Errorf("server recompute error: %v", err)
			return
		}
		if !hmac.Equal([]byte(recomputed.Signature), []byte(r.Header.Get(HeaderSignature))) {
			t.Errorf("signature mismatch: got %q want %q", r.Header.Get(HeaderSignature), recomputed.Signature)
			return
		}
		verified = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	req, err := http.NewRequest(http.MethodPost, srv.URL+"/superCowork/sapi/api/v1/chat/completions", bytes.NewReader(rawBody))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyGatewayHeaders(req, rawBody, GatewayHeaderParams{
		Token:      token,
		ChannelKey: channelKey,
		DeviceID:   deviceID,
		InstallID:  installID,
		AppVersion: appVersion,
	}); err != nil {
		t.Fatalf("ApplyGatewayHeaders error: %v", err)
	}

	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("http Do error: %v", err)
	}
	_ = resp.Body.Close()

	if !verified {
		t.Fatal("server did not complete signature verification")
	}
}

func TestApplyBusinessHeadersOmitsGatewaySignature(t *testing.T) {
	t.Parallel()

	req, err := http.NewRequest(http.MethodGet, "https://example.invalid/superCowork/sapi/cowork/user_info", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(HeaderSignature, "stale-sig")
	req.Header.Set(HeaderSignVersion, "v1")

	err = ApplyBusinessHeaders(req, BusinessHeaderParams{
		Token:      "corp:h.p.s",
		DeviceID:   "a1b2c3d4e5f6",
		AppVersion: "3.1.1",
	})
	if err != nil {
		t.Fatalf("ApplyBusinessHeaders error: %v", err)
	}

	for _, hdr := range []string{HeaderToken, HeaderBizTimestamp, HeaderBizNonce, HeaderAppVersion, HeaderOSType, HeaderDeviceID} {
		if strings.TrimSpace(req.Header.Get(hdr)) == "" {
			t.Errorf("missing expected business header %s", hdr)
		}
	}
	if req.Header.Get(HeaderSignature) != "" || req.Header.Get(HeaderSignVersion) != "" {
		t.Fatalf("business headers must not carry gateway signature headers")
	}
}
