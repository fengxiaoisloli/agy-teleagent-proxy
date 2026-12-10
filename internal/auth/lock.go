package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	authLockFileName    = "auth.lock"
	refreshLockFileName = "refresh.lock"
	pacingLockFileName  = "pacing.lock"

	// DefaultLockStaleAfter is the default age after which an orphaned lock file
	// is considered stale (e.g. due to a crashed process) and eligible for reclamation.
	DefaultLockStaleAfter = 30 * time.Second

	lockFilePerm        os.FileMode = 0o600
	lockPollMinInterval             = 15 * time.Millisecond
	lockPollMaxInterval             = 30 * time.Millisecond
	winPermMaxRetries               = 10
)

// AuthLockPath returns the path to the short data-directory lock protecting auth.json CAS updates.
func AuthLockPath(dataDir string) string {
	return filepath.Join(dataDir, authLockFileName)
}

// RefreshLockPath returns the path to the cross-process lock serializing token-refresh calls.
func RefreshLockPath(dataDir string) string {
	return filepath.Join(dataDir, refreshLockFileName)
}

// PacingLockPath returns the path to the short data-directory lock protecting pacing.json updates.
func PacingLockPath(dataDir string) string {
	return filepath.Join(dataDir, pacingLockFileName)
}

// AcquireFileLock acquires a lightweight, cross-platform exclusive file lock at lockPath
// using atomic O_CREATE|O_EXCL creation (pure Go stdlib, zero cgo).
//
// If an existing lock file is older than staleAfter, it is treated as an abandoned lock
// from a crashed process and reclaimed. The returned release function is idempotent and
// verifies ownership via the unique random nonce before deleting lockPath so it never
// removes a lock later acquired by another process.
func AcquireFileLock(ctx context.Context, lockPath string, staleAfter time.Duration) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	lockPath = strings.TrimSpace(lockPath)
	if lockPath == "" {
		return nil, fmt.Errorf("auth: lock path is empty")
	}
	if staleAfter <= 0 {
		staleAfter = DefaultLockStaleAfter
	}

	dir := filepath.Dir(lockPath)
	if err := os.MkdirAll(dir, dataDirPerm); err != nil {
		return nil, fmt.Errorf("auth: create lock dir: %w", err)
	}

	nonce, err := randomLockNonce()
	if err != nil {
		return nil, fmt.Errorf("auth: generate lock nonce: %w", err)
	}
	payload := []byte(fmt.Sprintf("pid=%d\ntime=%s\nnonce=%s\n", os.Getpid(), time.Now().UTC().Format(time.RFC3339Nano), nonce))

	winPermRetries := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, lockFilePerm)
		if err == nil {
			_, writeErr := f.Write(payload)
			closeErr := f.Close()
			if writeErr != nil || closeErr != nil {
				_ = os.Remove(lockPath)
				if writeErr != nil {
					return nil, fmt.Errorf("auth: write lock file %s: %w", filepath.Base(lockPath), writeErr)
				}
				return nil, fmt.Errorf("auth: close lock file %s: %w", filepath.Base(lockPath), closeErr)
			}

			var once sync.Once
			release := func() {
				once.Do(func() {
					releaseOwnedLock(lockPath, payload)
				})
			}
			return release, nil
		}

		if errors.Is(err, os.ErrExist) {
			winPermRetries = 0
			info, statErr := os.Stat(lockPath)
			if statErr == nil {
				if info.IsDir() {
					return nil, fmt.Errorf("auth: lock path %s is a directory", filepath.Base(lockPath))
				}
				if time.Since(info.ModTime()) > staleAfter {
					_ = os.Remove(lockPath)
					continue
				}
			}
			if waitErr := sleepWithContext(ctx, jitteredLockPoll()); waitErr != nil {
				return nil, waitErr
			}
			continue
		}

		// On Windows, opening a path that another holder is concurrently unlinking can
		// momentarily fail with ERROR_ACCESS_DENIED (STATUS_DELETE_PENDING).
		if runtime.GOOS == "windows" && errors.Is(err, os.ErrPermission) {
			if info, statErr := os.Stat(lockPath); statErr == nil && info.IsDir() {
				return nil, fmt.Errorf("auth: lock path %s is a directory", filepath.Base(lockPath))
			}
			winPermRetries++
			if winPermRetries <= winPermMaxRetries {
				if waitErr := sleepWithContext(ctx, jitteredLockPoll()); waitErr != nil {
					return nil, waitErr
				}
				continue
			}
		}

		return nil, fmt.Errorf("auth: acquire file lock %s: %w", filepath.Base(lockPath), err)
	}
}

func releaseOwnedLock(lockPath string, expectedPayload []byte) {
	cur, err := os.ReadFile(lockPath)
	if err != nil {
		return
	}
	if !bytes.Equal(cur, expectedPayload) {
		// Lock was reclaimed by another owner; never delete someone else's lock.
		return
	}
	if err := os.Remove(lockPath); err != nil && runtime.GOOS == "windows" && !errors.Is(err, os.ErrNotExist) {
		for i := 0; i < 3; i++ {
			time.Sleep(5 * time.Millisecond)
			cur, readErr := os.ReadFile(lockPath)
			if readErr != nil || !bytes.Equal(cur, expectedPayload) {
				return
			}
			if rmErr := os.Remove(lockPath); rmErr == nil || errors.Is(rmErr, os.ErrNotExist) {
				return
			}
		}
	}
}

func randomLockNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func jitteredLockPoll() time.Duration {
	span := lockPollMaxInterval - lockPollMinInterval
	if span <= 0 {
		return lockPollMinInterval
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return lockPollMinInterval + span/2
	}
	n := binary.LittleEndian.Uint64(b[:])
	return lockPollMinInterval + time.Duration(n%uint64(span+1))
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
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
