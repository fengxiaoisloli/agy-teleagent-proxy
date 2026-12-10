package signer

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	// SignDomain is the fixed domain separator used in both HMAC rounds.
	SignDomain = "superagent-auth-v1"
	// SignVersion is the protocol version sent in X-Superagent-Sign-Version.
	SignVersion = "v1"
	// RouteTargetOpsGateway is the fixed NewApi routing header value.
	RouteTargetOpsGateway = "ops-gateway"
)

const (
	HeaderContentType       = "Content-Type"
	HeaderAuthorization     = "Authorization"
	HeaderRouteTarget       = "X-Route-Target"
	HeaderToken             = "X-Token"
	HeaderTimestamp         = "X-Superagent-Timestamp"
	HeaderNonce             = "X-Superagent-Nonce"
	HeaderDeviceID          = "X-Superagent-Device-Id"
	HeaderInstallID         = "X-Superagent-Install-Id"
	HeaderSignVersion       = "X-Superagent-Sign-Version"
	HeaderSignature         = "X-Superagent-Signature"
	HeaderAppVersion        = "X-App-Version"
	HeaderUpstreamRequestID = "X-Teleai-Upstream-Request-Id"
	HeaderRequestID         = "X-Request-Id"

	HeaderBizTimestamp = "X-Timestamp"
	HeaderBizNonce     = "X-Nonce"
	HeaderOSType       = "X-OS-Type"
)

var (
	ErrMissingRequest    = errors.New("signer: http request is nil")
	ErrMissingToken      = errors.New("signer: token is required")
	ErrMissingInstallID  = errors.New("signer: install_id is required")
	ErrMissingAppVersion = errors.New("signer: app_version is required")
	ErrMissingChannelKey = errors.New("signer: channel_key is required")
	ErrMissingMethod     = errors.New("signer: http method is required")
	ErrMissingRequestURI = errors.New("signer: request URI is required")
)

// SignInput holds all inputs for the TeleAgent v1 two-round HMAC-SHA256 signature algorithm.
type SignInput struct {
	Token      string
	InstallID  string
	AppVersion string
	Method     string
	RequestURI string
	Timestamp  string
	Nonce      string
	RawBody    []byte
}

// SignResult contains the generated signature metadata.
type SignResult struct {
	Timestamp string
	Nonce     string
	BodyHash  string
	Signature string
}

// GatewayHeaderParams configures headers for inference gateway requests (/api/v1/chat/completions).
type GatewayHeaderParams struct {
	Token             string
	ChannelKey        string
	DeviceID          string
	InstallID         string
	AppVersion        string
	Timestamp         string
	Nonce             string
	UpstreamRequestID string
	RequestID         string
}

// BusinessHeaderParams configures standard O6() headers for TeleAgent business APIs.
type BusinessHeaderParams struct {
	Token      string
	DeviceID   string
	AppVersion string
	OSType     string
	Timestamp  string
	Nonce      string
}

// JWTThirdSegment extracts the 3rd dot-separated segment of token (the JWT signature part).
// For "<tenant>:<header>.<payload>.<sig>", since "<tenant>:" contains no '.', parts[2] is "<sig>".
// If token does not split into 3 parts, token is returned unchanged, matching the official Go kernel.
func JWTThirdSegment(token string) string {
	parts := strings.SplitN(token, ".", 3)
	if len(parts) == 3 {
		return parts[2]
	}
	return token
}

// SHA256Hex returns the lowercase 64-char hex SHA-256 digest of rawBody.
func SHA256Hex(rawBody []byte) string {
	sum := sha256.Sum256(rawBody)
	return hex.EncodeToString(sum[:])
}

// HMACHex computes HMAC-SHA256(key, msg) and returns a lowercase 64-char hex digest.
func HMACHex(key, msg string) string {
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(msg))
	return hex.EncodeToString(mac.Sum(nil))
}

// Sign computes the TeleAgent v1 two-round nested HMAC-SHA256 signature.
// It refuses to sign if Token, InstallID, AppVersion, Method, or RequestURI is empty.
func Sign(in SignInput) (SignResult, error) {
	token := strings.TrimSpace(in.Token)
	if token == "" {
		return SignResult{}, ErrMissingToken
	}
	installID := strings.TrimSpace(in.InstallID)
	if installID == "" {
		return SignResult{}, ErrMissingInstallID
	}
	appVersion := strings.TrimSpace(in.AppVersion)
	if appVersion == "" {
		return SignResult{}, ErrMissingAppVersion
	}
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		return SignResult{}, ErrMissingMethod
	}
	requestURI := strings.TrimSpace(in.RequestURI)
	if requestURI == "" {
		return SignResult{}, ErrMissingRequestURI
	}

	ts := strings.TrimSpace(in.Timestamp)
	if ts == "" {
		ts = strconv.FormatInt(time.Now().Unix(), 10)
	}
	nonce := strings.TrimSpace(in.Nonce)
	if nonce == "" {
		var err error
		nonce, err = newUUIDv4()
		if err != nil {
			return SignResult{}, fmt.Errorf("signer: generate nonce: %w", err)
		}
	}

	bodyHash := SHA256Hex(in.RawBody)
	derivedKey := deriveKey(token, installID, ts, nonce)

	round2 := strings.Join([]string{
		SignDomain,
		method,
		requestURI,
		ts,
		nonce,
		appVersion,
		bodyHash,
	}, "\n")
	sig := HMACHex(derivedKey, round2)

	return SignResult{
		Timestamp: ts,
		Nonce:     nonce,
		BodyHash:  bodyHash,
		Signature: sig,
	}, nil
}

func deriveKey(token, installID, timestamp, nonce string) string {
	k := JWTThirdSegment(token)
	round1 := strings.Join([]string{
		SignDomain,
		token,
		installID,
		timestamp,
		nonce,
	}, "/")
	return HMACHex(k, round1)
}

// ApplyGatewayHeaders computes the v1 signature over rawBody and sets all required
// inference gateway headers on req. rawBody MUST be the exact byte slice sent in req.Body.
func ApplyGatewayHeaders(req *http.Request, rawBody []byte, params GatewayHeaderParams) (SignResult, error) {
	if req == nil || req.URL == nil {
		return SignResult{}, ErrMissingRequest
	}
	channelKey := strings.TrimSpace(params.ChannelKey)
	if channelKey == "" {
		return SignResult{}, ErrMissingChannelKey
	}

	res, err := Sign(SignInput{
		Token:      params.Token,
		InstallID:  params.InstallID,
		AppVersion: params.AppVersion,
		Method:     req.Method,
		RequestURI: req.URL.RequestURI(),
		Timestamp:  params.Timestamp,
		Nonce:      params.Nonce,
		RawBody:    rawBody,
	})
	if err != nil {
		return SignResult{}, err
	}

	upstreamReqID := strings.TrimSpace(params.UpstreamRequestID)
	if upstreamReqID == "" {
		upstreamReqID, err = newUUIDv4()
		if err != nil {
			return SignResult{}, fmt.Errorf("signer: generate upstream request id: %w", err)
		}
	}
	reqID := strings.TrimSpace(params.RequestID)
	if reqID == "" {
		reqID, err = newUUIDv4()
		if err != nil {
			return SignResult{}, fmt.Errorf("signer: generate request id: %w", err)
		}
	}

	req.Header.Set(HeaderContentType, "application/json")
	req.Header.Set(HeaderAuthorization, "Bearer "+channelKey)
	req.Header.Set(HeaderRouteTarget, RouteTargetOpsGateway)
	req.Header.Set(HeaderToken, strings.TrimSpace(params.Token))
	req.Header.Set(HeaderTimestamp, res.Timestamp)
	req.Header.Set(HeaderNonce, res.Nonce)
	if devID := strings.TrimSpace(params.DeviceID); devID != "" {
		req.Header.Set(HeaderDeviceID, devID)
	}
	req.Header.Set(HeaderInstallID, strings.TrimSpace(params.InstallID))
	req.Header.Set(HeaderSignVersion, SignVersion)
	req.Header.Set(HeaderSignature, res.Signature)
	req.Header.Set(HeaderAppVersion, strings.TrimSpace(params.AppVersion))
	req.Header.Set(HeaderUpstreamRequestID, upstreamReqID)
	req.Header.Set(HeaderRequestID, reqID)

	return res, nil
}

// ApplyBusinessHeaders sets the standard O6() headers used by TeleAgent business REST endpoints.
// It explicitly avoids attaching v1 two-round gateway signature headers.
func ApplyBusinessHeaders(req *http.Request, params BusinessHeaderParams) error {
	if req == nil {
		return ErrMissingRequest
	}
	token := strings.TrimSpace(params.Token)
	if token == "" {
		return ErrMissingToken
	}
	appVersion := strings.TrimSpace(params.AppVersion)
	if appVersion == "" {
		return ErrMissingAppVersion
	}

	ts := strings.TrimSpace(params.Timestamp)
	if ts == "" {
		ts = strconv.FormatInt(time.Now().Unix(), 10)
	}
	nonce := strings.TrimSpace(params.Nonce)
	if nonce == "" {
		var err error
		nonce, err = newUUIDv4()
		if err != nil {
			return fmt.Errorf("signer: generate business nonce: %w", err)
		}
	}
	osType := strings.TrimSpace(params.OSType)
	if osType == "" {
		osType = defaultOSType()
	}

	req.Header.Set(HeaderContentType, "application/json")
	req.Header.Set(HeaderToken, token)
	req.Header.Set(HeaderBizTimestamp, ts)
	req.Header.Set(HeaderBizNonce, nonce)
	req.Header.Set(HeaderAppVersion, appVersion)
	req.Header.Set(HeaderOSType, osType)
	if devID := strings.TrimSpace(params.DeviceID); devID != "" {
		req.Header.Set(HeaderDeviceID, devID)
	}

	// Ensure two-round inference signature headers are never attached to business requests.
	req.Header.Del(HeaderSignVersion)
	req.Header.Del(HeaderSignature)
	return nil
}

func defaultOSType() string {
	switch runtime.GOOS {
	case "windows":
		return "Windows"
	case "darwin":
		return "macOS"
	case "linux":
		return "Linux"
	default:
		return runtime.GOOS
	}
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
