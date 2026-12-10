package auth

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
)

const (
	asarScanChunkSize  = 1 << 20 // 1 MiB
	asarScanOverlap    = 8 << 10 // 8 KiB overlap so matches near chunk boundaries are never missed
	asarKeywordWindow  = 4096    // max distance (bytes) from "NewApi" marker
	channelKeyTotalLen = 23      // "sk-" + 20 alphanumeric chars
)

var (
	// ErrChannelKeyNotFound indicates no 23-character sk-* channel key was found near NewApi.
	ErrChannelKeyNotFound = errors.New("auth: channel key not found in asar")

	asarMarkerBytes = []byte("NewApi")
	asarSkKeyRegexp = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(sk-[A-Za-z0-9]{20})(?:$|[^A-Za-z0-9_])`)
)

// ScanChannelKeyFromAsar performs a strictly read-only streaming scan of an app.asar archive
// to locate a 23-character sk-* static channel key near the "NewApi" configuration marker.
// It never modifies the target file and avoids loading the full archive into memory.
func ScanChannelKeyFromAsar(asarPath string) (string, error) {
	f, err := os.Open(asarPath)
	if err != nil {
		return "", fmt.Errorf("auth: open asar for read: %w", err)
	}
	defer f.Close()

	buf := make([]byte, asarScanChunkSize+asarScanOverlap)
	carry := 0

	for {
		n, readErr := f.Read(buf[carry : carry+asarScanChunkSize])
		window := buf[:carry+n]
		if len(window) > 0 {
			if key, ok := findKeyNearMarker(window); ok {
				return key, nil
			}
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return "", fmt.Errorf("auth: read asar: %w", readErr)
		}

		if len(window) > asarScanOverlap {
			copy(buf[:asarScanOverlap], window[len(window)-asarScanOverlap:])
			carry = asarScanOverlap
		} else {
			carry = len(window)
		}
	}

	return "", ErrChannelKeyNotFound
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func findKeyNearMarker(data []byte) (string, bool) {
	offset := 0
	for {
		idx := bytes.Index(data[offset:], asarMarkerBytes)
		if idx < 0 {
			return "", false
		}
		markerPos := offset + idx
		afterPos := markerPos + len(asarMarkerBytes)

		// Require word boundaries around "NewApi" so substrings inside other identifiers do not match.
		leftOK := markerPos == 0 || !isASCIIAlnum(data[markerPos-1])
		rightOK := afterPos >= len(data) || !isASCIIAlnum(data[afterPos])
		if leftOK && rightOK {
			start := markerPos - asarKeywordWindow
			if start < 0 {
				start = 0
			}
			end := afterPos + asarKeywordWindow
			if end > len(data) {
				end = len(data)
			}

			segment := data[start:end]
			if m := asarSkKeyRegexp.FindSubmatch(segment); len(m) == 2 && len(m[1]) == channelKeyTotalLen {
				return string(m[1]), true
			}
		}

		offset = afterPos
		if offset >= len(data) {
			return "", false
		}
	}
}
