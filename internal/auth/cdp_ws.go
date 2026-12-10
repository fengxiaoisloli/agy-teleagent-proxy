package auth

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	wsMagicGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	wsOpContinuation byte = 0x0
	wsOpText         byte = 0x1
	wsOpBinary       byte = 0x2
	wsOpClose        byte = 0x8
	wsOpPing         byte = 0x9
	wsOpPong         byte = 0xA

	maxWSFrameSize   uint64 = 16 << 20 // 16 MiB safety cap per frame/message
	wsCloseWriteWait        = 200 * time.Millisecond
)

var (
	// ErrWSClosed indicates the WebSocket peer closed the connection.
	ErrWSClosed = errors.New("auth: cdp websocket closed")
)

// cdpWSConn is a minimal, zero-dependency RFC 6455 WebSocket client restricted to
// local loopback endpoints (127.0.0.1 / ::1 / localhost) for Chrome DevTools Protocol.
type cdpWSConn struct {
	conn      net.Conn
	br        *bufio.Reader
	writeMu   sync.Mutex
	closeOnce sync.Once
	closed    chan struct{}
}

// dialCDPWS establishes a loopback RFC 6455 WebSocket connection to a local CDP endpoint.
func dialCDPWS(ctx context.Context, rawURL string) (*cdpWSConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("auth: parse cdp websocket url: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "ws") {
		return nil, fmt.Errorf("auth: cdp websocket requires ws:// scheme, got %q", u.Scheme)
	}
	host := u.Hostname()
	if !isLoopbackHost(host) {
		return nil, fmt.Errorf("auth: cdp websocket refused non-loopback host %q", host)
	}
	port := u.Port()
	if port == "" {
		port = "80"
	}
	addr := net.JoinHostPort(host, port)

	dialer := &net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("auth: dial cdp websocket %s: %w", addr, err)
	}

	br := bufio.NewReaderSize(conn, 64*1024)
	if err := performWSHandshake(ctx, conn, br, u); err != nil {
		_ = conn.Close()
		return nil, err
	}

	return &cdpWSConn{
		conn:   conn,
		br:     br,
		closed: make(chan struct{}),
	}, nil
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func performWSHandshake(ctx context.Context, conn net.Conn, br *bufio.Reader, u *url.URL) error {
	var nonce [16]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return fmt.Errorf("auth: generate websocket key: %w", err)
	}
	wsKey := base64.StdEncoding.EncodeToString(nonce[:])
	expectedAccept := computeWSAccept(wsKey)

	reqURI := u.RequestURI()
	if reqURI == "" {
		reqURI = "/"
	}

	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", reqURI)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", u.Host)
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\n", wsKey)
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	reqBuf.WriteString("\r\n")

	if err := ctx.Err(); err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer func() {
		stop()
		_ = conn.SetDeadline(time.Time{})
	}()

	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("auth: write websocket upgrade request: %w", err)
	}

	tp := textproto.NewReader(br)
	statusLine, err := tp.ReadLine()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("auth: read websocket upgrade status: %w", err)
	}
	fields := strings.Fields(statusLine)
	if len(fields) < 2 || fields[1] != "101" {
		return fmt.Errorf("auth: websocket upgrade rejected: %q", statusLine)
	}

	hdr, err := tp.ReadMIMEHeader()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("auth: read websocket upgrade headers: %w", err)
	}

	if !strings.EqualFold(strings.TrimSpace(hdr.Get("Upgrade")), "websocket") {
		return fmt.Errorf("auth: websocket upgrade header mismatch: %q", hdr.Get("Upgrade"))
	}
	if !headerContainsToken(hdr.Get("Connection"), "upgrade") {
		return fmt.Errorf("auth: websocket connection header mismatch: %q", hdr.Get("Connection"))
	}
	if gotAccept := strings.TrimSpace(hdr.Get("Sec-WebSocket-Accept")); gotAccept != expectedAccept {
		return fmt.Errorf("auth: websocket Sec-WebSocket-Accept mismatch")
	}
	return nil
}

func computeWSAccept(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, key)
	_, _ = io.WriteString(h, wsMagicGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerContainsToken(headerVal, token string) bool {
	for _, part := range strings.Split(headerVal, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

// WriteJSON marshals v as JSON and sends it as a masked RFC 6455 text frame.
func (c *cdpWSConn) WriteJSON(ctx context.Context, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("auth: marshal cdp command: %w", err)
	}
	return c.WriteText(ctx, payload)
}

// WriteText sends payload as a masked RFC 6455 text frame.
func (c *cdpWSConn) WriteText(ctx context.Context, payload []byte) error {
	return c.writeFrame(ctx, wsOpText, payload)
}

func (c *cdpWSConn) writeFrame(ctx context.Context, opcode byte, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if uint64(len(payload)) > maxWSFrameSize {
		return fmt.Errorf("auth: cdp websocket payload too large (%d bytes)", len(payload))
	}

	var maskKey [4]byte
	if _, err := io.ReadFull(rand.Reader, maskKey[:]); err != nil {
		return fmt.Errorf("auth: generate websocket mask: %w", err)
	}

	header := make([]byte, 0, 14)
	header = append(header, 0x80|(opcode&0x0F)) // FIN=1

	plen := len(payload)
	switch {
	case plen < 126:
		header = append(header, 0x80|byte(plen))
	case plen <= 65535:
		header = append(header, 0x80|126, byte(plen>>8), byte(plen))
	default:
		header = append(header, 0x80|127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(plen))
		header = append(header, ext[:]...)
	}
	header = append(header, maskKey[:]...)

	frame := make([]byte, len(header)+plen)
	copy(frame, header)
	maskedBody := frame[len(header):]
	for i := 0; i < plen; i++ {
		maskedBody[i] = payload[i] ^ maskKey[i%4]
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	select {
	case <-c.closed:
		return ErrWSClosed
	default:
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	_ = c.conn.SetWriteDeadline(deadline)
	stop := context.AfterFunc(ctx, func() {
		_ = c.conn.SetWriteDeadline(time.Now())
	})
	defer func() {
		stop()
		_ = c.conn.SetWriteDeadline(time.Time{})
	}()

	if _, err := c.conn.Write(frame); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("auth: write websocket frame: %w", err)
	}
	return nil
}

// ReadText reads the next complete RFC 6455 text message, transparently reassembling
// fragmented frames (FIN=0 + Continuation), automatically replying to Ping control
// frames with Pong, and returning ErrWSClosed when a Close control frame is received.
func (c *cdpWSConn) ReadText(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	deadline, _ := ctx.Deadline()
	_ = c.conn.SetReadDeadline(deadline)
	stop := context.AfterFunc(ctx, func() {
		_ = c.conn.SetReadDeadline(time.Now())
	})
	defer func() {
		stop()
		_ = c.conn.SetReadDeadline(time.Time{})
	}()

	var (
		fragmenting bool
		fragOpcode  byte
		msgBuf      bytes.Buffer
	)

	for {
		fin, opcode, payload, err := c.readSingleFrame()
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			select {
			case <-c.closed:
				return nil, ErrWSClosed
			default:
			}
			return nil, err
		}

		// Handle control frames (RFC 6455 §5.5: may be injected between fragments).
		switch opcode {
		case wsOpPing:
			if !fin || len(payload) > 125 {
				return nil, errors.New("auth: invalid websocket ping frame")
			}
			if err := c.writeFrame(ctx, wsOpPong, payload); err != nil {
				return nil, err
			}
			continue
		case wsOpPong:
			if !fin || len(payload) > 125 {
				return nil, errors.New("auth: invalid websocket pong frame")
			}
			continue
		case wsOpClose:
			// Best-effort close handshake reply.
			closeCtx, cancel := context.WithTimeout(context.Background(), wsCloseWriteWait)
			_ = c.writeFrame(closeCtx, wsOpClose, nil)
			cancel()
			_ = c.Close()
			return nil, ErrWSClosed
		}

		// Handle data frames.
		switch opcode {
		case wsOpText, wsOpBinary:
			if fragmenting {
				return nil, errors.New("auth: unexpected new data frame during fragmented message")
			}
			if fin {
				if opcode == wsOpText {
					return payload, nil
				}
				// Ignore unexpected binary frames on CDP channel.
				continue
			}
			fragmenting = true
			fragOpcode = opcode
			msgBuf.Reset()
			msgBuf.Write(payload)

		case wsOpContinuation:
			if !fragmenting {
				return nil, errors.New("auth: unexpected continuation frame")
			}
			if uint64(msgBuf.Len())+uint64(len(payload)) > maxWSFrameSize {
				return nil, fmt.Errorf("auth: fragmented websocket message exceeds limit (%d bytes)", maxWSFrameSize)
			}
			msgBuf.Write(payload)
			if fin {
				fragmenting = false
				if fragOpcode == wsOpText {
					out := make([]byte, msgBuf.Len())
					copy(out, msgBuf.Bytes())
					msgBuf.Reset()
					return out, nil
				}
				msgBuf.Reset()
			}

		default:
			return nil, fmt.Errorf("auth: unsupported websocket opcode 0x%x", opcode)
		}
	}
}

func (c *cdpWSConn) readSingleFrame() (fin bool, opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return false, 0, nil, err
	}

	fin = (hdr[0] & 0x80) != 0
	opcode = hdr[0] & 0x0F
	masked := (hdr[1] & 0x80) != 0
	plen := uint64(hdr[1] & 0x7F)

	switch plen {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		plen = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		plen = binary.BigEndian.Uint64(ext[:])
		if (plen & (1 << 63)) != 0 {
			return false, 0, nil, errors.New("auth: invalid 64-bit websocket payload length")
		}
	}

	if plen > maxWSFrameSize {
		return false, 0, nil, fmt.Errorf("auth: websocket frame exceeds max size (%d bytes)", plen)
	}

	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(c.br, maskKey[:]); err != nil {
			return false, 0, nil, err
		}
	}

	payload = make([]byte, int(plen))
	if plen > 0 {
		if _, err := io.ReadFull(c.br, payload); err != nil {
			return false, 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}
	}
	return fin, opcode, payload, nil
}

// Close sends a best-effort Close control frame and closes the underlying TCP connection.
func (c *cdpWSConn) Close() error {
	var closeErr error
	c.closeOnce.Do(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), wsCloseWriteWait)
		_ = c.writeFrame(closeCtx, wsOpClose, nil)
		cancel()

		c.writeMu.Lock()
		close(c.closed)
		closeErr = c.conn.Close()
		c.writeMu.Unlock()
	})
	return closeErr
}
