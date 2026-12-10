package auth

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const (
	authFileName  = "auth.json"
	stateFileName = "state.json"

	authFilePerm  os.FileMode = 0o600
	stateFilePerm os.FileMode = 0o644
	dataDirPerm   os.FileMode = 0o700
)

var (
	// ErrCredentialsNotFound indicates that auth.json does not exist yet.
	ErrCredentialsNotFound = errors.New("auth: credentials file not found")
	// ErrStateNotFound indicates that state.json does not exist yet.
	ErrStateNotFound = errors.New("auth: state file not found")
)

var (
	deviceIDPattern  = regexp.MustCompile(`^[0-9a-f]{12}$`)
	uuidV4LikeRegexp = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// Credentials represents the sensitive per-user authentication data persisted in auth.json (0600).
type Credentials struct {
	Token             string    `json:"token"`
	DeviceID          string    `json:"device_id"`
	InstallID         string    `json:"install_id"`
	ChannelKey        string    `json:"channel_key,omitempty"`
	AccountName       string    `json:"account_name,omitempty"`
	AccountID         string    `json:"account_id,omitempty"`
	Tenant            string    `json:"tenant,omitempty"`
	Version           int64     `json:"version,omitempty"`
	SessionID         string    `json:"session_id,omitempty"`
	ExpiresAt         time.Time `json:"expires_at,omitzero"`
	AbsoluteExpiresAt time.Time `json:"absolute_expires_at,omitzero"`
	LastRefreshedAt   time.Time `json:"last_refreshed_at,omitzero"`
	UpdatedAt         time.Time `json:"updated_at,omitzero"`
}

// ModelSummary is a non-sensitive model descriptor stored inside state.json for UI consumers.
type ModelSummary struct {
	ID               string  `json:"id"`
	DisplayName      string  `json:"display_name,omitempty"`
	Category         string  `json:"category,omitempty"`
	ContextWindow    int     `json:"context_window,omitempty"`
	MaxOutput        int     `json:"max_output,omitempty"`
	CreditMultiplier float64 `json:"credit_multiplier,omitempty"`
	LimitedTimeFree  bool    `json:"limited_time_free,omitempty"`
	IsDefault        bool    `json:"is_default,omitempty"`
}

// State is the non-sensitive status snapshot written to state.json for agy-webui and diagnostics.
// It MUST NEVER contain tokens, channel keys, or signatures.
type State struct {
	Authenticated      bool           `json:"authenticated"`
	Tenant             string         `json:"tenant,omitempty"`
	AccountID          string         `json:"account_id,omitempty"`
	AccountName        string         `json:"account_name,omitempty"`
	ExpiresAt          time.Time      `json:"expires_at,omitzero"`
	AbsoluteExpiresAt  time.Time      `json:"absolute_expires_at,omitzero"`
	PointsBalance      float64        `json:"points_balance"`
	PointsUpdatedAt    time.Time      `json:"points_updated_at,omitzero"`
	PlanDisplayName    string         `json:"plan_display_name,omitempty"`
	MaxConcurrentTasks int            `json:"max_concurrent_tasks,omitempty"`
	Models             []ModelSummary `json:"models,omitempty"`
	ModelsUpdatedAt    time.Time      `json:"models_updated_at,omitzero"`
	CircuitOpen        bool           `json:"circuit_open"`
	CircuitCode        int            `json:"circuit_code,omitempty"`
	CircuitReason      string         `json:"circuit_reason,omitempty"`
	LastErrorCode      int            `json:"last_error_code,omitempty"`
	LastRefreshError   string         `json:"last_refresh_error,omitempty"`
	LastCheckedAt      time.Time      `json:"last_checked_at,omitzero"`
}

// AuthFilePath returns the path to auth.json inside dataDir.
func AuthFilePath(dataDir string) string {
	return filepath.Join(dataDir, authFileName)
}

// StateFilePath returns the path to state.json inside dataDir.
func StateFilePath(dataDir string) string {
	return filepath.Join(dataDir, stateFileName)
}

// LoadCredentials reads and parses <dataDir>/auth.json.
func LoadCredentials(dataDir string) (*Credentials, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, fmt.Errorf("auth: data directory is empty")
	}
	raw, err := os.ReadFile(AuthFilePath(dataDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrCredentialsNotFound
		}
		return nil, fmt.Errorf("auth: read credentials: %w", err)
	}

	var creds Credentials
	if err := json.Unmarshal(raw, &creds); err != nil {
		return nil, fmt.Errorf("auth: parse credentials json: %w", err)
	}
	return &creds, nil
}

// SaveCredentials atomically writes <dataDir>/auth.json with mode 0600.
func SaveCredentials(dataDir string, creds *Credentials) error {
	if strings.TrimSpace(dataDir) == "" {
		return fmt.Errorf("auth: data directory is empty")
	}
	if creds == nil {
		return fmt.Errorf("auth: credentials is nil")
	}

	toWrite := *creds
	toWrite.UpdatedAt = time.Now().UTC()

	data, err := json.MarshalIndent(toWrite, "", "  ")
	if err != nil {
		return fmt.Errorf("auth: marshal credentials: %w", err)
	}
	data = append(data, '\n')

	if err := WriteFileAtomic(AuthFilePath(dataDir), data, authFilePerm); err != nil {
		return fmt.Errorf("auth: save credentials: %w", err)
	}
	creds.UpdatedAt = toWrite.UpdatedAt
	return nil
}

// LoadState reads and parses <dataDir>/state.json.
func LoadState(dataDir string) (*State, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, fmt.Errorf("auth: data directory is empty")
	}
	raw, err := os.ReadFile(StateFilePath(dataDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrStateNotFound
		}
		return nil, fmt.Errorf("auth: read state: %w", err)
	}

	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("auth: parse state json: %w", err)
	}
	return &st, nil
}

// SaveState atomically writes <dataDir>/state.json.
func SaveState(dataDir string, state *State) error {
	if strings.TrimSpace(dataDir) == "" {
		return fmt.Errorf("auth: data directory is empty")
	}
	if state == nil {
		return fmt.Errorf("auth: state is nil")
	}

	sanitized := *state
	sanitized.CircuitReason = RedactText(sanitized.CircuitReason)
	sanitized.LastRefreshError = RedactText(sanitized.LastRefreshError)

	data, err := json.MarshalIndent(sanitized, "", "  ")
	if err != nil {
		return fmt.Errorf("auth: marshal state: %w", err)
	}
	data = append(data, '\n')

	if err := WriteFileAtomic(StateFilePath(dataDir), data, stateFilePerm); err != nil {
		return fmt.Errorf("auth: save state: %w", err)
	}
	return nil
}

// EnsureDeviceIdentity populates DeviceID (12 lowercase hex chars) and InstallID (UUID v4)
// if either is missing, while preserving existing valid identities across restarts.
func EnsureDeviceIdentity(creds *Credentials) (bool, error) {
	if creds == nil {
		return false, fmt.Errorf("auth: credentials is nil")
	}

	changed := false
	creds.DeviceID = strings.TrimSpace(creds.DeviceID)
	if !deviceIDPattern.MatchString(creds.DeviceID) {
		id, err := newDeviceID()
		if err != nil {
			return false, fmt.Errorf("auth: generate device_id: %w", err)
		}
		creds.DeviceID = id
		changed = true
	}

	creds.InstallID = strings.TrimSpace(creds.InstallID)
	if !uuidV4LikeRegexp.MatchString(creds.InstallID) {
		id, err := NewUUIDv4()
		if err != nil {
			return false, fmt.Errorf("auth: generate install_id: %w", err)
		}
		creds.InstallID = id
		changed = true
	}
	return changed, nil
}

func newDeviceID() (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// NewUUIDv4 generates a random RFC 4122 version 4 UUID string in lowercase.
func NewUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// WriteFileAtomic writes data to a temporary file in the same directory and atomically replaces path.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dataDirPerm); err != nil {
		return fmt.Errorf("create dir %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		if runtime.GOOS == "windows" {
			if info, statErr := os.Stat(path); statErr != nil || !info.IsDir() {
				var retryErr error
				for i := 0; i < 5; i++ {
					time.Sleep(10 * time.Millisecond)
					retryErr = os.Rename(tmpPath, path)
					if retryErr == nil {
						cleanup = false
						return nil
					}
				}
				err = retryErr
			}
		}
		return fmt.Errorf("replace file %s: %w", filepath.Base(path), err)
	}
	cleanup = false
	return nil
}
