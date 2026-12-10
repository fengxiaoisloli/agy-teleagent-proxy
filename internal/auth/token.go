package auth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	// ErrEmptyTokenInput indicates the provided token input string was empty.
	ErrEmptyTokenInput = errors.New("auth: empty token input")
	// ErrCodeOnlyCallback indicates the user pasted a one-time OAuth/SSO callback containing only ?code=... instead of a real X-Token.
	ErrCodeOnlyCallback = errors.New("auth: callback URL contains only a one-time 'code' parameter; please copy the full X-Token (<tenant>:<JWT>) or a URL containing token=...")
	// ErrInvalidTokenFormat indicates the token is not a valid <tenant>:<JWT> or bare 3-segment JWT.
	ErrInvalidTokenFormat = errors.New("auth: invalid token format (expected <tenant>:<JWT> or 3-segment JWT)")
)

var (
	jwtSegmentRegexp   = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	tenantPrefixRegexp = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	httpHeaderNameRe   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*$`)
	httpStatusLineRe   = regexp.MustCompile(`^HTTP/\d(?:\.\d)?\s+\d{3}\b`)

	codeParamRegexp = regexp.MustCompile(`(?i)(?:^|[?&#\s])(?:code|auth_code)=([^\s&#]+)`)

	redactBearerRegexp     = regexp.MustCompile(`(?i)(Bearer\s+)([A-Za-z0-9._:/+=~-]+)`)
	redactJWTRegexp        = regexp.MustCompile(`(?:[A-Za-z0-9_-]+:)?eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	redactSkKeyRegexp      = regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{12,}\b`)
	redactHex64Regexp      = regexp.MustCompile(`\b[0-9a-fA-F]{64}\b`)
	redactTokenKVRegexp    = regexp.MustCompile(`(?i)((?:x-token|token|access_token|accessToken|signature|authorization)\s*[=:]\s*)([^\s&"',;]+)`)
	redactPEMPrivateKeyRe  = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	redactAuthSchemeRe     = regexp.MustCompile(`(?i)(\bAuthorization\s*:\s*(?:Basic|Digest|Token)\s+)([^\s"',;]+)`)
	redactCookieHeaderRe   = regexp.MustCompile(`(?im)^([ \t]*(?:Set-Cookie|Cookie)\s*:\s*)([^\r\n]+)`)
	redactOutboundQuotedRe = regexp.MustCompile(`(?i)(\b(?:x-token|x_token|access_token|accesstoken|refresh_token|password|passwd|client_secret|secret_key|secret|api_key|apikey|private_key)\b\s*[:=]\s*)(["'])([^"'\r\n]+)(["'])`)
	redactOutboundPlainRe  = regexp.MustCompile(`(?i)(\b(?:x-token|x_token|access_token|accesstoken|refresh_token|password|passwd|client_secret|secret_key|secret|api_key|apikey|private_key)\b\s*[:=]\s*)([^\s&"',;{}\[\]()]+)`)
	codeMemberExprRe       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$`)
	plainIdentifierRe      = regexp.MustCompile(`^[A-Za-z_][A-Za-z_]*$`)
)

// JWTClaims holds decoded (unverified) metadata extracted from a TeleAgent JWT payload.
type JWTClaims struct {
	Tenant      string    `json:"tenant,omitempty"`
	AccountName string    `json:"account_name,omitempty"`
	AccountID   string    `json:"account_id,omitempty"`
	IssuedAt    time.Time `json:"issued_at,omitzero"`
	ExpiresAt   time.Time `json:"expires_at,omitzero"`
	Raw         map[string]any
}

// ParseTokenInput accepts a full HTTP/HTTPS callback URL, teleai-cowork://auth?token=... URI,
// DevTools header lines (e.g. Location:, Set-Cookie:, X-Token:), line-wrapped tokens or URLs,
// URL-encoded <tenant>%3A<JWT>, raw <tenant>:<JWT>, or bare 3-segment JWT.
// Line-wrapped candidates are reassembled before boundary validation so a wrap inside any JWT
// segment (including the 3rd signature segment) is never silently truncated.
// If the input only contains a one-time code=... parameter and no valid JWT, it returns ErrCodeOnlyCallback.
func ParseTokenInput(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ErrEmptyTokenInput
	}

	s = stripMatchedOuterDelimiters(s)
	if s == "" {
		return "", ErrEmptyTokenInput
	}

	entries := parseInputEntries(s)
	var (
		foundToken  string
		sawCodeOnly bool
	)

	recordCandidate := func(tok string) error {
		if tok == "" {
			return nil
		}
		if foundToken == "" {
			foundToken = tok
			return nil
		}
		if foundToken != tok {
			return fmt.Errorf("%w: ambiguous input contains multiple distinct tokens", ErrInvalidTokenFormat)
		}
		return nil
	}

	for _, entry := range entries {
		tok, codeOnly, err := extractTokenFromEntry(entry)
		if err != nil {
			return "", err
		}
		if codeOnly {
			sawCodeOnly = true
		}
		if err := recordCandidate(tok); err != nil {
			return "", err
		}
	}

	if foundToken != "" {
		return foundToken, nil
	}
	if sawCodeOnly || codeParamRegexp.MatchString(s) {
		return "", ErrCodeOnlyCallback
	}
	return "", ErrInvalidTokenFormat
}

type parsedInputEntry struct {
	header string // lowercased HTTP header name, or "" for raw non-header input
	value  string
}

func stripMatchedOuterDelimiters(s string) string {
	for {
		prev := s
		s = strings.TrimSpace(s)
		if len(s) >= 2 {
			first, last := s[0], s[len(s)-1]
			if (first == '"' && last == '"') ||
				(first == '\'' && last == '\'') ||
				(first == '`' && last == '`') ||
				(first == '<' && last == '>') {
				s = strings.TrimSpace(s[1 : len(s)-1])
			}
		}
		if s == prev {
			break
		}
	}
	return s
}

func parseInputEntries(s string) []parsedInputEntry {
	normalized := strings.ReplaceAll(s, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	rawLines := strings.Split(normalized, "\n")

	var entries []parsedInputEntry
	for _, rawLine := range rawLines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}
		if httpStatusLineRe.MatchString(trimmed) {
			continue
		}
		if name, val, ok := splitHTTPHeaderLine(trimmed); ok {
			entries = append(entries, parsedInputEntry{
				header: name,
				value:  val,
			})
			continue
		}
		if len(entries) == 0 {
			entries = append(entries, parsedInputEntry{value: trimmed})
			continue
		}
		// Continuation line (e.g. a long URL, header value, or bare token wrapped across terminal lines):
		// concatenate directly onto the active logical entry without inserting whitespace.
		entries[len(entries)-1].value += trimmed
	}
	return entries
}

func splitHTTPHeaderLine(line string) (headerName string, value string, ok bool) {
	idx := strings.IndexByte(line, ':')
	if idx <= 0 {
		return "", "", false
	}
	// URL scheme like teleai-cowork:// or https:// is never an HTTP header.
	if strings.HasPrefix(line[idx:], "://") {
		return "", "", false
	}
	name := strings.TrimSpace(line[:idx])
	if !httpHeaderNameRe.MatchString(name) {
		return "", "", false
	}
	rest := line[idx+1:]
	lowerName := strings.ToLower(name)
	if isKnownHTTPHeader(lowerName) {
		return lowerName, strings.TrimSpace(rest), true
	}
	// Generic "Header-Name: value" requires whitespace after ':' so "<tenant>:<JWT>" is not misread as a header.
	if len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
		return lowerName, strings.TrimSpace(rest), true
	}
	return "", "", false
}

func isKnownHTTPHeader(lowerName string) bool {
	switch lowerName {
	case "location", "set-cookie", "cookie", "x-token", "authorization",
		"content-type", "content-length", "cache-control", "date", "server",
		"host", "user-agent", "accept", "accept-encoding", "accept-language",
		"connection", "vary", "expires", "pragma", "etag", "referer", "origin",
		"transfer-encoding", "keep-alive", "strict-transport-security",
		"x-request-id", "x-trace-id", "x-powered-by",
		"access-control-allow-origin", "access-control-allow-credentials",
		"access-control-allow-headers", "access-control-allow-methods":
		return true
	default:
		return false
	}
}

func extractTokenFromEntry(entry parsedInputEntry) (token string, codeOnly bool, err error) {
	val := stripMatchedOuterDelimiters(entry.value)
	if val == "" {
		return "", false, nil
	}

	switch entry.header {
	case "location":
		if looksLikeURLOrQuery(val) {
			tok, isCodeOnly, urlErr := extractTokenFromURL(val)
			if urlErr != nil {
				return "", false, nil
			}
			if tok != "" {
				tok = normalizeExtractedCandidate(tok)
				if validateTokenFormat(tok) == nil {
					return tok, false, nil
				}
			}
			return "", isCodeOnly, nil
		}
		cand := normalizeExtractedCandidate(val)
		if validateTokenFormat(cand) == nil {
			return cand, false, nil
		}
		return "", false, nil

	case "set-cookie", "cookie":
		return extractTokenFromCookieHeader(val)

	case "x-token", "authorization":
		cleaned := stripAuthPrefixes(val)
		if looksLikeURLOrQuery(cleaned) {
			tok, isCodeOnly, urlErr := extractTokenFromURL(cleaned)
			if urlErr == nil && tok != "" {
				tok = normalizeExtractedCandidate(tok)
				if validateTokenFormat(tok) == nil {
					return tok, false, nil
				}
			}
			return "", isCodeOnly, nil
		}
		cand := normalizeExtractedCandidate(cleaned)
		if validateTokenFormat(cand) == nil {
			return cand, false, nil
		}
		return "", false, nil

	case "":
		// Non-header raw input (single line or reassembled wrapped URL / token).
		cleaned := stripAuthPrefixes(val)
		if looksLikeURLOrQuery(cleaned) {
			tok, isCodeOnly, urlErr := extractTokenFromURL(cleaned)
			if urlErr == nil && tok != "" {
				tok = normalizeExtractedCandidate(tok)
				if validateTokenFormat(tok) == nil {
					return tok, false, nil
				}
				return "", false, ErrInvalidTokenFormat
			}
			if urlErr == nil && isCodeOnly {
				return "", true, nil
			}
			return "", false, ErrInvalidTokenFormat
		}
		cand := normalizeExtractedCandidate(cleaned)
		if validateTokenFormat(cand) == nil {
			return cand, false, nil
		}
		return "", false, nil

	default:
		// Unrelated HTTP header (e.g. Content-Type, Date, Server).
		return "", false, nil
	}
}

func stripAuthPrefixes(s string) string {
	for {
		prev := s
		s = stripMatchedOuterDelimiters(s)
		lower := strings.ToLower(s)
		for _, prefix := range []string{"bearer ", "x-token:", "authorization:"} {
			if strings.HasPrefix(lower, prefix) {
				s = strings.TrimSpace(s[len(prefix):])
				lower = strings.ToLower(s)
			}
		}
		if s == prev {
			break
		}
	}
	return s
}

func extractTokenFromCookieHeader(val string) (string, bool, error) {
	var found string
	for _, segment := range strings.Split(val, ";") {
		part := strings.TrimSpace(segment)
		if part == "" {
			continue
		}
		k, v, hasEq := strings.Cut(part, "=")
		if !hasEq {
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		switch lk {
		case "x-token", "x_token", "token", "access_token", "accesstoken":
			cand := normalizeExtractedCandidate(v)
			if validateTokenFormat(cand) == nil {
				if found != "" && found != cand {
					return "", false, fmt.Errorf("%w: ambiguous cookie header contains multiple distinct tokens", ErrInvalidTokenFormat)
				}
				found = cand
			}
		}
	}
	return found, false, nil
}

func normalizeExtractedCandidate(tok string) string {
	tok = strings.TrimSpace(tok)
	tok = stripMatchedOuterDelimiters(tok)
	if strings.Contains(tok, "%") {
		if unescaped, err := url.QueryUnescape(tok); err == nil {
			tok = strings.TrimSpace(unescaped)
		}
	}
	return tok
}

func looksLikeURLOrQuery(s string) bool {
	return strings.Contains(s, "://") ||
		strings.Contains(s, "?") ||
		strings.HasPrefix(s, "token=") ||
		strings.HasPrefix(s, "code=") ||
		strings.HasPrefix(s, "access_token=")
}

func extractTokenFromURL(s string) (token string, codeOnly bool, err error) {
	var queries []url.Values

	if strings.Contains(s, "://") {
		u, parseErr := url.Parse(s)
		if parseErr != nil {
			return "", false, fmt.Errorf("%w: malformed URL", ErrInvalidTokenFormat)
		}
		if u.RawQuery != "" {
			if q, qErr := url.ParseQuery(u.RawQuery); qErr == nil {
				queries = append(queries, q)
			}
		}
		if u.Fragment != "" {
			frag := u.Fragment
			if idx := strings.IndexByte(frag, '?'); idx >= 0 {
				frag = frag[idx+1:]
			}
			if q, qErr := url.ParseQuery(frag); qErr == nil {
				queries = append(queries, q)
			}
		}
	} else {
		rawQuery := s
		if idx := strings.IndexByte(rawQuery, '?'); idx >= 0 {
			rawQuery = rawQuery[idx+1:]
		}
		if q, qErr := url.ParseQuery(rawQuery); qErr == nil {
			queries = append(queries, q)
		}
	}

	hasCode := false
	for _, q := range queries {
		for k, vals := range q {
			lk := strings.ToLower(strings.TrimSpace(k))
			for _, v := range vals {
				v = strings.TrimSpace(v)
				if v == "" {
					continue
				}
				switch lk {
				case "token", "access_token", "accesstoken", "x-token", "x_token":
					return v, false, nil
				case "code", "auth_code":
					hasCode = true
				}
			}
		}
	}
	if hasCode {
		return "", true, nil
	}
	return "", false, ErrInvalidTokenFormat
}

func validateTokenFormat(tok string) error {
	if tok == "" || strings.ContainsAny(tok, " \t\r\n") {
		return ErrInvalidTokenFormat
	}
	jwtPart := tok
	if idx := strings.IndexByte(tok, ':'); idx >= 0 {
		tenant := tok[:idx]
		jwtPart = tok[idx+1:]
		if tenant == "" || !tenantPrefixRegexp.MatchString(tenant) {
			return ErrInvalidTokenFormat
		}
	}
	parts := strings.Split(jwtPart, ".")
	if len(parts) != 3 {
		return ErrInvalidTokenFormat
	}
	for _, p := range parts {
		if p == "" || !jwtSegmentRegexp.MatchString(p) {
			return ErrInvalidTokenFormat
		}
	}
	// Strictly validate that both JWT header and payload decode to valid JSON objects
	// to reject truncated payloads or fabricated three-segment strings.
	if !isValidJWTJSONObjectSegment(parts[0]) || !isValidJWTJSONObjectSegment(parts[1]) {
		return ErrInvalidTokenFormat
	}
	return nil
}

func isValidJWTJSONObjectSegment(seg string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return false
	}
	trimmed := strings.TrimSpace(string(decoded))
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return false
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || obj == nil {
		return false
	}
	return true
}

// DecodeJWTClaims base64url-decodes the JWT payload without verifying the cryptographic signature.
// It supports both <tenant>:<JWT> and bare <JWT> inputs.
func DecodeJWTClaims(token string) (*JWTClaims, error) {
	tok := strings.TrimSpace(token)
	if err := validateTokenFormat(tok); err != nil {
		return nil, err
	}

	prefixTenant := ""
	jwtPart := tok
	if idx := strings.IndexByte(tok, ':'); idx >= 0 {
		prefixTenant = tok[:idx]
		jwtPart = tok[idx+1:]
	}

	parts := strings.Split(jwtPart, ".")
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("auth: decode jwt payload: %w", err)
	}

	var raw map[string]any
	if err := json.Unmarshal(payloadBytes, &raw); err != nil {
		return nil, fmt.Errorf("auth: parse jwt payload json: %w", err)
	}

	claims := &JWTClaims{
		Tenant:      firstNonEmptyString(raw, "tenant", "tenantId", "tenant_id"),
		AccountName: firstNonEmptyString(raw, "accountName", "account_name", "userName", "user_name", "username", "name", "nickName", "nickname"),
		AccountID:   firstNonEmptyString(raw, "accountId", "account_id", "userId", "user_id", "uid", "sub"),
		Raw:         raw,
	}
	if claims.Tenant == "" {
		claims.Tenant = prefixTenant
	}
	if exp, ok := parseUnixClaim(raw["exp"]); ok {
		claims.ExpiresAt = exp
	}
	if iat, ok := parseUnixClaim(raw["iat"]); ok {
		claims.IssuedAt = iat
	}
	return claims, nil
}

func firstNonEmptyString(m map[string]any, keys ...string) string {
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
		case json.Number:
			if s := strings.TrimSpace(tv.String()); s != "" {
				return s
			}
		}
	}
	return ""
}

func parseUnixClaim(v any) (time.Time, bool) {
	var n int64
	switch tv := v.(type) {
	case float64:
		n = int64(tv)
	case int64:
		n = tv
	case json.Number:
		parsed, err := tv.Int64()
		if err != nil {
			return time.Time{}, false
		}
		n = parsed
	case string:
		s := strings.TrimSpace(tv)
		if s == "" {
			return time.Time{}, false
		}
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t.UTC(), true
		}
		parsed, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return time.Time{}, false
		}
		n = parsed
	default:
		return time.Time{}, false
	}

	if n <= 0 {
		return time.Time{}, false
	}
	// Interpret 13+ digit timestamps as milliseconds.
	if n >= 1_000_000_000_000 {
		return time.UnixMilli(n).UTC(), true
	}
	return time.Unix(n, 0).UTC(), true
}

// RedactToken masks a sensitive token, channel key, or signature so it is safe for logs and errors.
func RedactToken(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}
	// If the input looks like a multi-word log/error message rather than a single secret value,
	// apply pattern-based redaction across the message.
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return RedactText(s)
	}
	return maskSecretValue(trimmed)
}

func maskSecretValue(v string) string {
	n := len(v)
	if n <= 8 {
		return "***"
	}
	if n <= 16 {
		return v[:2] + "..." + v[n-2:]
	}
	return v[:4] + "..." + v[n-4:]
}

// RedactText scrubs JWTs, X-Token values, Bearer tokens, sk-* channel keys, and 64-hex signatures from arbitrary text.
func RedactText(s string) string {
	if s == "" {
		return ""
	}
	out := redactJWTRegexp.ReplaceAllStringFunc(s, maskSecretValue)
	out = redactBearerRegexp.ReplaceAllStringFunc(out, func(m string) string {
		sub := redactBearerRegexp.FindStringSubmatch(m)
		if len(sub) != 3 {
			return "Bearer ***"
		}
		return sub[1] + maskSecretValue(sub[2])
	})
	out = redactSkKeyRegexp.ReplaceAllStringFunc(out, maskSecretValue)
	out = redactHex64Regexp.ReplaceAllStringFunc(out, maskSecretValue)
	out = redactTokenKVRegexp.ReplaceAllStringFunc(out, func(m string) string {
		sub := redactTokenKVRegexp.FindStringSubmatch(m)
		if len(sub) != 3 {
			return "***"
		}
		return sub[1] + maskSecretValue(sub[2])
	})
	return out
}

// RedactSecretsForOutbound scrubs credentials (PEM private keys, JWTs, Bearer tokens, sk-* keys,
// HTTP auth/cookie headers, and secret key-value literals) from workspace tool outputs before
// sending them to remote LLM providers, while preserving normal source code, identifiers,
// and 64-hex SHA256/commit hashes for readability.
func RedactSecretsForOutbound(s string) string {
	if s == "" {
		return ""
	}
	out := redactPEMPrivateKeyRe.ReplaceAllString(s, "[REDACTED PRIVATE KEY]")
	out = redactJWTRegexp.ReplaceAllStringFunc(out, maskSecretValue)
	out = redactBearerRegexp.ReplaceAllStringFunc(out, func(m string) string {
		sub := redactBearerRegexp.FindStringSubmatch(m)
		if len(sub) != 3 {
			return "Bearer ***"
		}
		if !looksLikeBearerSecret(sub[2]) {
			return m
		}
		return sub[1] + maskSecretValue(sub[2])
	})
	out = redactSkKeyRegexp.ReplaceAllStringFunc(out, maskSecretValue)
	out = redactAuthSchemeRe.ReplaceAllStringFunc(out, func(m string) string {
		sub := redactAuthSchemeRe.FindStringSubmatch(m)
		if len(sub) != 3 {
			return m
		}
		if !looksLikeSecretLiteral(sub[2], false) {
			return m
		}
		return sub[1] + maskSecretValue(sub[2])
	})
	out = redactCookieHeaderRe.ReplaceAllStringFunc(out, redactCookieHeaderMatch)
	out = redactOutboundQuotedRe.ReplaceAllStringFunc(out, func(m string) string {
		sub := redactOutboundQuotedRe.FindStringSubmatch(m)
		if len(sub) != 5 {
			return m
		}
		if !looksLikeSecretLiteral(sub[3], true) {
			return m
		}
		return sub[1] + sub[2] + maskSecretValue(sub[3]) + sub[4]
	})
	out = redactOutboundPlainRe.ReplaceAllStringFunc(out, func(m string) string {
		sub := redactOutboundPlainRe.FindStringSubmatch(m)
		if len(sub) != 3 {
			return m
		}
		if !looksLikeSecretLiteral(sub[2], false) {
			return m
		}
		return sub[1] + maskSecretValue(sub[2])
	})
	return out
}

func redactCookieHeaderMatch(m string) string {
	sub := redactCookieHeaderRe.FindStringSubmatch(m)
	if len(sub) != 3 {
		return m
	}
	parts := strings.Split(sub[2], ";")
	for i, part := range parts {
		leading := ""
		trimmed := strings.TrimLeft(part, " \t")
		if len(trimmed) < len(part) {
			leading = part[:len(part)-len(trimmed)]
		}
		k, v, hasEq := strings.Cut(trimmed, "=")
		if !hasEq {
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		switch lk {
		case "path", "domain", "expires", "max-age", "samesite", "priority", "version":
			continue
		}
		val := strings.TrimSpace(v)
		if val == "" || strings.Contains(val, "...") || val == "***" || strings.HasPrefix(val, "<") {
			continue
		}
		parts[i] = leading + k + "=" + maskSecretValue(val)
	}
	return sub[1] + strings.Join(parts, ";")
}

func looksLikeBearerSecret(v string) bool {
	if v == "" || v == "***" || strings.Contains(v, "...") {
		return false
	}
	if strings.HasPrefix(v, "<") || strings.HasPrefix(v, "${") || strings.HasPrefix(v, "%") {
		return false
	}
	return len(v) >= 6
}

func looksLikeSecretLiteral(v string, quoted bool) bool {
	if v == "" || v == "***" || strings.Contains(v, "...") {
		return false
	}
	if strings.HasPrefix(v, "<") || strings.HasPrefix(v, "${") || strings.HasPrefix(v, "$") || strings.Contains(v, "%s") || strings.Contains(v, "%q") {
		return false
	}
	switch strings.ToLower(v) {
	case "true", "false", "null", "nil", "none", "string", "int", "int64", "bool", "any", "error", "omitempty", "required", "optional":
		return false
	}
	if quoted {
		return len(v) >= 6
	}
	// Preserve code member expressions (e.g. creds.Token, cfg.Secret) and plain type/variable identifiers.
	if codeMemberExprRe.MatchString(v) || plainIdentifierRe.MatchString(v) {
		return false
	}
	return len(v) >= 6
}
