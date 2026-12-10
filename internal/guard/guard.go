package guard

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/auth"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/config"
)

const (
	circuitFileName = "circuit.json"
	pacingFileName  = "pacing.json"
	circuitFilePerm = os.FileMode(0o600)

	// Gateway risk/auth codes that must immediately trip the persistent circuit breaker.
	CodeSignVersionInvalid = 40104
	CodeReplayOrAttack     = 40105
	CodeAccountRestricted  = 40109
	CodeSignatureInvalid   = 40113
)

// ErrCircuitOpen is returned by Acquire when the persistent risk circuit breaker is open.
var ErrCircuitOpen = errors.New("guard: circuit breaker is open; manual reset or re-login required")

// IsCircuitTripCode reports whether a TeleAgent business error code must immediately trip the circuit breaker.
func IsCircuitTripCode(code int) bool {
	switch code {
	case CodeSignVersionInvalid, CodeReplayOrAttack, CodeAccountRestricted, CodeSignatureInvalid:
		return true
	default:
		return false
	}
}

// CircuitStatus is the persisted state of the risk circuit breaker.
type CircuitStatus struct {
	Open      bool      `json:"open"`
	Code      int       `json:"code,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	TrippedAt time.Time `json:"tripped_at,omitzero"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
}

// Clock abstracts time reading and context-aware sleeping for deterministic unit tests.
type Clock interface {
	Now() time.Time
	Wait(ctx context.Context, d time.Duration) error
}

type realClock struct{}

func (realClock) Now() time.Time {
	return time.Now().UTC()
}

func (realClock) Wait(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// Options configures a Guard instance.
type Options struct {
	DataDir        string
	MaxConcurrency int
	MinInterval    time.Duration
	JitterMax      time.Duration
	Clock          Clock
	JitterFunc     func(max time.Duration) time.Duration
}

// Guard enforces concurrency ceilings, minimum inter-request pacing with jitter,
// and a persistent risk circuit breaker backed by <DataDir>/circuit.json.
// Multiple Guard instances sharing the same DataDir coordinate circuit state and
// aggregate pacing via circuit.json, pacing.json, and pacing.lock.
type Guard struct {
	circuitPath    string
	pacingPath     string
	pacingLockPath string
	minInterval    time.Duration
	jitterMax      time.Duration
	clock          Clock
	jitterFn       func(max time.Duration) time.Duration

	sem chan struct{}

	throttleMu    sync.Mutex
	hasScheduled  bool
	lastScheduled time.Time

	circuitMu      sync.Mutex
	circuit        CircuitStatus
	circuitModTime time.Time
	circuitSize    int64
	circuitHasStat bool
	persistFailed  bool
}

type pacingState struct {
	LastScheduledUnixNano int64 `json:"last_scheduled_unix_nano"`
}

// CircuitFilePath returns the path to circuit.json inside dataDir.
func CircuitFilePath(dataDir string) string {
	return filepath.Join(dataDir, circuitFileName)
}

// PacingFilePath returns the path to pacing.json inside dataDir.
func PacingFilePath(dataDir string) string {
	return filepath.Join(dataDir, pacingFileName)
}

// New creates a Guard and restores any persisted circuit breaker state from <DataDir>/circuit.json.
func New(opts Options) (*Guard, error) {
	dataDir := strings.TrimSpace(opts.DataDir)
	if dataDir == "" {
		return nil, fmt.Errorf("guard: data directory is required")
	}

	maxConc := opts.MaxConcurrency
	if maxConc < 1 {
		maxConc = config.DefaultMaxConcurrency
	} else if maxConc > config.MaxConcurrencyCeiling {
		maxConc = config.MaxConcurrencyCeiling
	}

	minInterval := opts.MinInterval
	if minInterval <= 0 {
		minInterval = config.DefaultMinInterval
	} else if minInterval < config.MinIntervalFloor {
		minInterval = config.MinIntervalFloor
	}

	jitterMax := opts.JitterMax
	if jitterMax < 0 {
		jitterMax = 0
	}

	clk := opts.Clock
	if clk == nil {
		clk = realClock{}
	}
	jitterFn := opts.JitterFunc
	if jitterFn == nil {
		jitterFn = cryptoRandJitter
	}

	g := &Guard{
		circuitPath:    CircuitFilePath(dataDir),
		pacingPath:     PacingFilePath(dataDir),
		pacingLockPath: auth.PacingLockPath(dataDir),
		minInterval:    minInterval,
		jitterMax:      jitterMax,
		clock:          clk,
		jitterFn:       jitterFn,
		sem:            make(chan struct{}, maxConc),
	}

	if err := g.loadPersistedCircuit(); err != nil {
		return nil, err
	}
	return g, nil
}

func (g *Guard) loadPersistedCircuit() error {
	info, statErr := os.Stat(g.circuitPath)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("guard: stat circuit state: %w", statErr)
	}
	raw, err := os.ReadFile(g.circuitPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("guard: read circuit state: %w", err)
	}

	var st CircuitStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("guard: parse circuit state: %w", err)
	}
	g.circuitMu.Lock()
	g.circuit = st
	g.circuitModTime = info.ModTime()
	g.circuitSize = info.Size()
	g.circuitHasStat = true
	g.persistFailed = false
	g.circuitMu.Unlock()
	return nil
}

func (g *Guard) syncCircuitFromDiskLocked() {
	// Never clear an in-memory open circuit whose disk persistence failed until explicit Reset().
	if g.persistFailed && g.circuit.Open {
		return
	}

	info, err := os.Stat(g.circuitPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			g.circuit = CircuitStatus{}
			g.circuitModTime = time.Time{}
			g.circuitSize = 0
			g.circuitHasStat = false
		}
		return
	}
	if info.IsDir() {
		return
	}
	if g.circuitHasStat && info.ModTime().Equal(g.circuitModTime) && info.Size() == g.circuitSize {
		return
	}

	raw, readErr := os.ReadFile(g.circuitPath)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			g.circuit = CircuitStatus{}
			g.circuitModTime = time.Time{}
			g.circuitSize = 0
			g.circuitHasStat = false
		}
		return
	}

	var st CircuitStatus
	if unmarshalErr := json.Unmarshal(raw, &st); unmarshalErr != nil {
		return
	}
	g.circuit = st
	g.circuitModTime = info.ModTime()
	g.circuitSize = info.Size()
	g.circuitHasStat = true
}

// Status returns a snapshot of the current circuit breaker state, syncing from disk
// so external trips or CLI resets in the same DataDir take effect immediately.
func (g *Guard) Status() CircuitStatus {
	g.circuitMu.Lock()
	defer g.circuitMu.Unlock()
	g.syncCircuitFromDiskLocked()
	return g.circuit
}

// Trip immediately opens the circuit breaker in memory and persists it to disk.
// If disk persistence fails, the error is returned to the caller while the in-memory
// circuit breaker remains open and cannot be cleared by stale disk state until Reset().
func (g *Guard) Trip(code int, reason string) error {
	now := g.clock.Now().UTC()
	safeReason := auth.RedactText(strings.TrimSpace(reason))

	g.circuitMu.Lock()
	st := CircuitStatus{
		Open:      true,
		Code:      code,
		Reason:    safeReason,
		TrippedAt: now,
		UpdatedAt: now,
	}
	g.circuit = st
	err := g.persistCircuitLocked(st)
	if err != nil {
		g.persistFailed = true
	} else {
		g.persistFailed = false
		if info, statErr := os.Stat(g.circuitPath); statErr == nil && !info.IsDir() {
			g.circuitModTime = info.ModTime()
			g.circuitSize = info.Size()
			g.circuitHasStat = true
		}
	}
	g.circuitMu.Unlock()
	return err
}

// Reset explicitly closes the circuit breaker and persists the cleared state to disk.
func (g *Guard) Reset() error {
	now := g.clock.Now().UTC()

	g.circuitMu.Lock()
	st := CircuitStatus{
		Open:      false,
		UpdatedAt: now,
	}
	g.circuit = st
	g.persistFailed = false
	err := g.persistCircuitLocked(st)
	if err == nil {
		if info, statErr := os.Stat(g.circuitPath); statErr == nil && !info.IsDir() {
			g.circuitModTime = info.ModTime()
			g.circuitSize = info.Size()
			g.circuitHasStat = true
		}
	}
	g.circuitMu.Unlock()
	return err
}

func (g *Guard) persistCircuitLocked(st CircuitStatus) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("guard: marshal circuit state: %w", err)
	}
	data = append(data, '\n')
	if err := auth.WriteFileAtomic(g.circuitPath, data, circuitFilePerm); err != nil {
		return fmt.Errorf("guard: persist circuit state: %w", err)
	}
	return nil
}

// Acquire checks the circuit breaker, claims a concurrency slot, and enforces minimum spacing + jitter.
// Callers MUST invoke the returned release function once the outbound call completes.
func (g *Guard) Acquire(ctx context.Context) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := g.checkOpen(); err != nil {
		return nil, err
	}

	// Acquire concurrency slot while respecting cancellation.
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case g.sem <- struct{}{}:
	}

	var once sync.Once
	release := func() {
		once.Do(func() {
			<-g.sem
		})
	}

	// Re-check circuit breaker after waiting for a concurrency slot.
	if err := g.checkOpen(); err != nil {
		release()
		return nil, err
	}

	waitDur, err := g.reservePacingSlot(ctx)
	if err != nil {
		release()
		return nil, err
	}
	if waitDur > 0 {
		if err := g.clock.Wait(ctx, waitDur); err != nil {
			release()
			return nil, err
		}
	}

	// Re-check circuit breaker after pacing sleep in case another flight tripped it.
	if err := g.checkOpen(); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

func (g *Guard) checkOpen() error {
	st := g.Status()
	if st.Open {
		return fmt.Errorf("%w (code=%d reason=%s)", ErrCircuitOpen, st.Code, st.Reason)
	}
	return nil
}

func (g *Guard) reservePacingSlot(ctx context.Context) (time.Duration, error) {
	g.throttleMu.Lock()
	defer g.throttleMu.Unlock()

	releaseLock, lockErr := auth.AcquireFileLock(ctx, g.pacingLockPath, auth.DefaultLockStaleAfter)
	if lockErr != nil {
		if errors.Is(lockErr, context.Canceled) || errors.Is(lockErr, context.DeadlineExceeded) {
			return 0, lockErr
		}
		releaseLock = nil
	}
	if releaseLock != nil {
		defer releaseLock()
	}

	now := g.clock.Now().UTC()
	var (
		hasPrev       bool
		lastScheduled time.Time
	)
	if g.hasScheduled {
		hasPrev = true
		lastScheduled = g.lastScheduled
	}
	if diskLast, ok := g.readDiskPacingLocked(); ok {
		if !hasPrev || diskLast.After(lastScheduled) {
			hasPrev = true
			lastScheduled = diskLast
		}
	}

	var (
		scheduled time.Time
		waitDur   time.Duration
	)
	if !hasPrev {
		scheduled = now
		waitDur = 0
	} else {
		jitter := time.Duration(0)
		if g.jitterMax > 0 {
			jitter = g.jitterFn(g.jitterMax)
			if jitter < 0 {
				jitter = 0
			} else if jitter > g.jitterMax {
				jitter = g.jitterMax
			}
		}

		earliest := lastScheduled.Add(g.minInterval + jitter)
		if now.Before(earliest) {
			scheduled = earliest
			waitDur = earliest.Sub(now)
		} else {
			scheduled = now
			waitDur = 0
		}
	}

	g.hasScheduled = true
	g.lastScheduled = scheduled
	_ = g.writeDiskPacingLocked(scheduled)
	return waitDur, nil
}

func (g *Guard) readDiskPacingLocked() (time.Time, bool) {
	raw, err := os.ReadFile(g.pacingPath)
	if err != nil {
		return time.Time{}, false
	}
	var ps pacingState
	if err := json.Unmarshal(raw, &ps); err != nil || ps.LastScheduledUnixNano <= 0 {
		return time.Time{}, false
	}
	return time.Unix(0, ps.LastScheduledUnixNano).UTC(), true
}

func (g *Guard) writeDiskPacingLocked(scheduled time.Time) error {
	data, err := json.Marshal(pacingState{LastScheduledUnixNano: scheduled.UTC().UnixNano()})
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return auth.WriteFileAtomic(g.pacingPath, data, circuitFilePerm)
}

func cryptoRandJitter(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return max / 2
	}
	n := binary.LittleEndian.Uint64(b[:])
	return time.Duration(n % (uint64(max) + 1))
}
