package guard

import (
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClock struct {
	mu    sync.Mutex
	now   time.Time
	waits []time.Duration
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Wait(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	c.waits = append(c.waits, d)
	c.now = c.now.Add(d)
	c.mu.Unlock()
	return nil
}

func (c *fakeClock) recordedWaits() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]time.Duration, len(c.waits))
	copy(out, c.waits)
	return out
}

func TestIsCircuitTripCode(t *testing.T) {
	t.Parallel()

	for _, code := range []int{40104, 40105, 40109, 40113} {
		if !IsCircuitTripCode(code) {
			t.Errorf("expected code %d to trip circuit", code)
		}
	}
	for _, code := range []int{200, 40103, 40114, 40115, 42901, 50005} {
		if IsCircuitTripCode(code) {
			t.Errorf("did not expect code %d to trip circuit", code)
		}
	}
}

func TestCircuitTripPersistsAcrossRestartAndResets(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	clk := newFakeClock(time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC))

	for _, code := range []int{40104, 40105, 40109, 40113} {
		g, err := New(Options{DataDir: dir, Clock: clk})
		if err != nil {
			t.Fatalf("New error: %v", err)
		}

		if err := g.Trip(code, "gateway rejected request"); err != nil {
			t.Fatalf("Trip(%d) error: %v", code, err)
		}
		if _, err := g.Acquire(context.Background()); !errors.Is(err, ErrCircuitOpen) {
			t.Fatalf("Acquire after Trip(%d): err = %v, want ErrCircuitOpen", code, err)
		}

		// Simulate process restart by loading a fresh Guard from the same DataDir.
		reloaded, err := New(Options{DataDir: dir, Clock: clk})
		if err != nil {
			t.Fatalf("reloaded New error: %v", err)
		}
		st := reloaded.Status()
		if !st.Open || st.Code != code {
			t.Fatalf("reloaded status = %+v, want Open=true Code=%d", st, code)
		}
		if _, err := reloaded.Acquire(context.Background()); !errors.Is(err, ErrCircuitOpen) {
			t.Fatalf("reloaded Acquire: err = %v, want ErrCircuitOpen", err)
		}

		if err := reloaded.Reset(); err != nil {
			t.Fatalf("Reset error: %v", err)
		}
		if st := reloaded.Status(); st.Open {
			t.Fatalf("status after Reset still open: %+v", st)
		}
		rel, err := reloaded.Acquire(context.Background())
		if err != nil {
			t.Fatalf("Acquire after Reset error: %v", err)
		}
		rel()
	}
}

func TestMinIntervalAndJitterThrottling(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	clk := newFakeClock(time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC))
	g, err := New(Options{
		DataDir:        dir,
		MaxConcurrency: 1,
		MinInterval:    1200 * time.Millisecond,
		JitterMax:      300 * time.Millisecond,
		Clock:          clk,
		JitterFunc:     func(max time.Duration) time.Duration { return 150 * time.Millisecond },
	})
	if err != nil {
		t.Fatal(err)
	}

	// First request passes immediately.
	rel1, err := g.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rel1()

	// Second request must wait 1200ms + 150ms = 1350ms.
	rel2, err := g.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rel2()

	// Third request must also wait 1350ms.
	rel3, err := g.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rel3()

	waits := clk.recordedWaits()
	if len(waits) != 2 {
		t.Fatalf("waits count = %d, want 2 (%v)", len(waits), waits)
	}
	wantWait := 1350 * time.Millisecond
	for i, w := range waits {
		if w != wantWait {
			t.Errorf("wait[%d] = %v, want %v", i, w, wantWait)
		}
	}
}

func TestConcurrencyLimitAndContextCancellation(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	clk := newFakeClock(time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC))
	g, err := New(Options{
		DataDir:        dir,
		MaxConcurrency: 5, // must be clamped to ceiling (2)
		MinInterval:    100 * time.Millisecond, // clamped to 500ms floor
		JitterMax:      0,
		Clock:          clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	if cap(g.sem) != 2 {
		t.Fatalf("semaphore cap = %d, want clamped ceiling 2", cap(g.sem))
	}
	if g.minInterval != 500*time.Millisecond {
		t.Fatalf("minInterval = %v, want clamped floor 500ms", g.minInterval)
	}

	rel1, err := g.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rel2, err := g.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	// Third concurrent acquire must block until context cancels.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := g.Acquire(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded when slots full, got %v", err)
	}

	// Release one slot (calling release twice must remain idempotent).
	rel1()
	rel1()

	var acquired atomic.Bool
	done := make(chan error, 1)
	go func() {
		rel3, err := g.Acquire(context.Background())
		if err != nil {
			done <- err
			return
		}
		acquired.Store(true)
		rel3()
		done <- nil
	}()

	if err := <-done; err != nil {
		t.Fatalf("third acquire after release failed: %v", err)
	}
	if !acquired.Load() {
		t.Fatal("expected third acquire to succeed")
	}
	rel2()
}

func TestCrossInstanceCircuitTripAndResetSync(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	clk := newFakeClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))

	guardA, err := New(Options{DataDir: dir, Clock: clk, MinInterval: 500 * time.Millisecond, JitterMax: 0})
	if err != nil {
		t.Fatal(err)
	}
	guardB, err := New(Options{DataDir: dir, Clock: clk, MinInterval: 500 * time.Millisecond, JitterMax: 0})
	if err != nil {
		t.Fatal(err)
	}

	// Both start closed.
	if guardA.Status().Open || guardB.Status().Open {
		t.Fatal("expected both guards to start closed")
	}

	// Process A trips circuit -> Process B must immediately observe ErrCircuitOpen on Acquire.
	if err := guardA.Trip(CodeSignatureInvalid, "40113 signature mismatch"); err != nil {
		t.Fatalf("guardA.Trip error: %v", err)
	}
	if stB := guardB.Status(); !stB.Open || stB.Code != CodeSignatureInvalid {
		t.Fatalf("guardB.Status() = %+v, want Open=true Code=40113", stB)
	}
	if _, err := guardB.Acquire(context.Background()); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("guardB.Acquire after guardA.Trip = %v, want ErrCircuitOpen", err)
	}

	// CLI / Process B resets circuit -> both A and B immediately recover and allow Acquire.
	if err := guardB.Reset(); err != nil {
		t.Fatalf("guardB.Reset error: %v", err)
	}
	if guardA.Status().Open || guardB.Status().Open {
		t.Fatalf("expected both guards closed after Reset: A=%+v B=%+v", guardA.Status(), guardB.Status())
	}
	relA, err := guardA.Acquire(context.Background())
	if err != nil {
		t.Fatalf("guardA.Acquire after guardB.Reset error: %v", err)
	}
	relA()
	relB, err := guardB.Acquire(context.Background())
	if err != nil {
		t.Fatalf("guardB.Acquire after Reset error: %v", err)
	}
	relB()

	// Removing circuit.json externally also clears an open persisted circuit.
	if err := guardA.Trip(CodeAccountRestricted, "40109 test"); err != nil {
		t.Fatal(err)
	}
	if !guardB.Status().Open {
		t.Fatal("expected guardB open before file removal")
	}
	if err := os.Remove(CircuitFilePath(dir)); err != nil {
		t.Fatal(err)
	}
	if guardA.Status().Open || guardB.Status().Open {
		t.Fatal("expected both guards closed after external circuit.json removal")
	}
}

func TestCrossInstanceAggregatePacing(t *testing.T) {
	t.Parallel()

	t.Run("deterministic shared clock enforces aggregate spacing across instances", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		clk := newFakeClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))

		guardA, err := New(Options{
			DataDir:        dir,
			MaxConcurrency: 1,
			MinInterval:    500 * time.Millisecond,
			JitterMax:      0,
			Clock:          clk,
		})
		if err != nil {
			t.Fatal(err)
		}
		guardB, err := New(Options{
			DataDir:        dir,
			MaxConcurrency: 1,
			MinInterval:    500 * time.Millisecond,
			JitterMax:      0,
			Clock:          clk,
		})
		if err != nil {
			t.Fatal(err)
		}

		// A1: immediate, writes pacing.json
		relA1, err := guardA.Acquire(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		relA1()

		// B1: must read pacing.json written by A and wait 500ms
		relB1, err := guardB.Acquire(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		relB1()

		// A2: must read pacing.json updated by B and wait another 500ms
		relA2, err := guardA.Acquire(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		relA2()

		waits := clk.recordedWaits()
		if len(waits) != 2 {
			t.Fatalf("waits = %v, want 2 waits of 500ms", waits)
		}
		for i, w := range waits {
			if w != 500*time.Millisecond {
				t.Errorf("wait[%d] = %v, want 500ms", i, w)
			}
		}
	})

	t.Run("concurrent real-clock dual guards enforce aggregate minInterval", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()

		guardA, err := New(Options{
			DataDir:        dir,
			MaxConcurrency: 1,
			MinInterval:    500 * time.Millisecond,
			JitterMax:      0,
		})
		if err != nil {
			t.Fatal(err)
		}
		guardB, err := New(Options{
			DataDir:        dir,
			MaxConcurrency: 1,
			MinInterval:    500 * time.Millisecond,
			JitterMax:      0,
		})
		if err != nil {
			t.Fatal(err)
		}

		times := make([]time.Time, 2)
		var wg sync.WaitGroup
		wg.Add(2)
		start := make(chan struct{})
		for i, g := range []*Guard{guardA, guardB} {
			idx, inst := i, g
			go func() {
				defer wg.Done()
				<-start
				rel, acqErr := inst.Acquire(context.Background())
				if acqErr != nil {
					t.Errorf("guard[%d].Acquire error: %v", idx, acqErr)
					return
				}
				times[idx] = time.Now()
				rel()
			}()
		}
		close(start)
		wg.Wait()

		diff := times[1].Sub(times[0])
		if diff < 0 {
			diff = -diff
		}
		// Allow small OS timer wake jitter while proving cross-instance pacing took effect.
		if diff < 450*time.Millisecond {
			t.Fatalf("dual-guard concurrent acquire spacing = %v, want >= 450ms (minInterval=500ms)", diff)
		}
	})
}

func TestCircuitPersistFailureKeepsInMemoryBlockUntilReset(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	clk := newFakeClock(time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC))

	g, err := New(Options{DataDir: dir, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}

	// Place a directory at circuit.json so atomic replacement fails deterministically.
	circuitPath := CircuitFilePath(dir)
	if err := os.Mkdir(circuitPath, 0o700); err != nil {
		t.Fatal(err)
	}

	tripErr := g.Trip(CodeSignatureInvalid, "bad sig")
	if tripErr == nil {
		t.Fatal("expected Trip to return error when circuit.json path is a directory")
	}

	// In-memory circuit MUST remain open and block Acquire.
	if st := g.Status(); !st.Open || st.Code != CodeSignatureInvalid {
		t.Fatalf("status after failed persist = %+v, want Open=true Code=40113", st)
	}
	if _, err := g.Acquire(context.Background()); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("Acquire after failed persist = %v, want ErrCircuitOpen", err)
	}

	// Even if the blocking directory is removed (so circuit.json does not exist on disk),
	// persistFailed=true must keep the in-memory circuit open until explicit Reset().
	if err := os.Remove(circuitPath); err != nil {
		t.Fatal(err)
	}
	if st := g.Status(); !st.Open {
		t.Fatalf("in-memory circuit with persistFailed was erroneously cleared by missing disk file: %+v", st)
	}
	if _, err := g.Acquire(context.Background()); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("Acquire still must be blocked until explicit Reset(), got %v", err)
	}

	// Explicit Reset() clears the circuit and succeeds now that circuitPath is writable again.
	if err := g.Reset(); err != nil {
		t.Fatalf("Reset error: %v", err)
	}
	if g.Status().Open {
		t.Fatal("expected circuit closed after explicit Reset()")
	}
	rel, err := g.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire after Reset error: %v", err)
	}
	rel()
}
