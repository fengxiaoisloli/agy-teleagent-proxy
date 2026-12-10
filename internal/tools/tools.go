package tools

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/auth"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/config"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/teleagent"
)

// Mode controls which workspace tools are exposed and permitted for execution.
type Mode string

const (
	// ModeReadonly exposes and permits only read-only workspace inspection tools.
	ModeReadonly Mode = "readonly"
	// ModeCoder exposes and permits read-only tools plus sandboxed file write/edit tools.
	ModeCoder Mode = "coder"
	// ModeExec exposes and permits read-only tools, write/edit tools, and allowlisted run_command execution.
	ModeExec Mode = "exec"
)

const (
	ToolReadFile   = "read_file"
	ToolListDir    = "list_dir"
	ToolGlob       = "glob"
	ToolGrep       = "grep"
	ToolWriteFile  = "write_file"
	ToolEditFile   = "edit_file"
	ToolRunCommand = "run_command"

	DefaultMaxReadBytes    = 256 * 1024 // 256 KiB
	DefaultMaxReadLines    = 400
	DefaultMaxDirEntries   = 200
	MaxDirEntriesCeiling   = 1000
	DefaultMaxGlobResults  = 200
	MaxGlobResultsCeiling  = 1000
	DefaultMaxGrepMatches  = 100
	MaxGrepMatchesCeiling  = 500
	MaxGrepFileBytes       = 2 * 1024 * 1024 // 2 MiB
	MaxGrepLineChars       = 500
	DefaultMaxExecCommands = 10
	MaxExecOutputBytes     = 32 * 1024 // 32 KiB
	binaryProbeBytes       = 8192
)

var (
	// ErrToolNotAllowed is returned when a tool is invoked outside its allowed Mode.
	ErrToolNotAllowed = errors.New("tools: tool is not permitted in current mode")
	// ErrEditConflict is returned when a file was modified concurrently after being read in this session.
	ErrEditConflict = errors.New("tools: file modified concurrently during edit")
)

type workspaceLockManager struct {
	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

var workspaceWriteLocks = &workspaceLockManager{
	locks: make(map[string]*sync.Mutex),
}

func (m *workspaceLockManager) lock(realRoot string) func() {
	key := filepath.Clean(realRoot)
	if runtime.GOOS == "windows" {
		key = strings.ToLower(key)
	}
	m.mu.Lock()
	wsMu, ok := m.locks[key]
	if !ok {
		wsMu = &sync.Mutex{}
		m.locks[key] = wsMu
	}
	m.mu.Unlock()

	wsMu.Lock()
	return wsMu.Unlock
}

// ToolTraceEntry captures a sanitized audit record of a single tool invocation.
type ToolTraceEntry struct {
	Name        string `json:"name"`
	ArgsSummary string `json:"args_summary,omitempty"`
	DurationMs  int64  `json:"duration_ms"`
	IsError     bool   `json:"is_error,omitempty"`
	Error       string `json:"error,omitempty"`
}

// ExecPolicy configures sandboxed command execution when ModeExec is active.
type ExecPolicy struct {
	Allowlist      []string
	CommandTimeout time.Duration
	MaxCommands    int
}

// RegistryOptions configures optional Registry behavior such as ModeExec policy.
type RegistryOptions struct {
	Exec ExecPolicy
}

// Registry binds a workspace Sandbox and Mode, dispatches tool calls, and tracks modified files and traces.
type Registry struct {
	sandbox        *Sandbox
	mode           Mode
	execAllowlist  map[string]struct{}
	execTimeout    time.Duration
	maxCommands    int
	environ        func() []string

	mu            sync.Mutex
	execCount     int
	modifiedFiles map[string]struct{}
	fileDigests   map[string][32]byte
	trace         []ToolTraceEntry
}

// NewRegistry creates a tool Registry for workspaceRoot under the requested Mode.
// Callers must call Close when finished to release the underlying sandbox os.Root handle.
func NewRegistry(workspaceRoot string, mode Mode) (*Registry, error) {
	return NewRegistryWithOptions(workspaceRoot, mode, RegistryOptions{})
}

// NewRegistryWithOptions creates a tool Registry for workspaceRoot with custom options (e.g. ExecPolicy).
// Callers must call Close when finished to release the underlying sandbox os.Root handle.
func NewRegistryWithOptions(workspaceRoot string, mode Mode, opts RegistryOptions) (*Registry, error) {
	if mode != ModeReadonly && mode != ModeCoder && mode != ModeExec {
		return nil, fmt.Errorf("tools: invalid mode %q", mode)
	}
	sb, err := NewSandbox(workspaceRoot)
	if err != nil {
		return nil, err
	}

	rawAllow := opts.Exec.Allowlist
	if len(rawAllow) == 0 {
		rawAllow = config.DefaultExecAllowlist()
	}
	execTimeout := opts.Exec.CommandTimeout
	if execTimeout <= 0 {
		execTimeout = config.DefaultExecTimeout
	} else if execTimeout > config.MaxExecTimeout {
		execTimeout = config.MaxExecTimeout
	}
	maxCommands := opts.Exec.MaxCommands
	if maxCommands <= 0 {
		maxCommands = DefaultMaxExecCommands
	}

	return &Registry{
		sandbox:       sb,
		mode:          mode,
		execAllowlist: buildExecAllowlistSet(rawAllow),
		execTimeout:   execTimeout,
		maxCommands:   maxCommands,
		environ:       os.Environ,
		modifiedFiles: make(map[string]struct{}),
		fileDigests:   make(map[string][32]byte),
	}, nil
}

// Close releases underlying sandbox resources (such as the os.Root directory handle).
func (r *Registry) Close() error {
	if r == nil || r.sandbox == nil {
		return nil
	}
	return r.sandbox.Close()
}

// Sandbox returns the underlying workspace sandbox.
func (r *Registry) Sandbox() *Sandbox {
	return r.sandbox
}

// Mode returns the configured execution mode.
func (r *Registry) Mode() Mode {
	return r.mode
}

// ModifiedFiles returns a sorted, deduplicated slice of workspace-relative paths modified during this session.
func (r *Registry) ModifiedFiles() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.modifiedFiles) == 0 {
		return nil
	}
	out := make([]string, 0, len(r.modifiedFiles))
	for p := range r.modifiedFiles {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// Trace returns a copy of all recorded tool invocation entries.
func (r *Registry) Trace() []ToolTraceEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.trace) == 0 {
		return nil
	}
	out := make([]ToolTraceEntry, len(r.trace))
	copy(out, r.trace)
	return out
}

func (r *Registry) recordModified(relPath string) {
	r.mu.Lock()
	r.modifiedFiles[filepath.ToSlash(relPath)] = struct{}{}
	r.mu.Unlock()
}

func (r *Registry) recordFileDigest(relPath string, digest [32]byte) {
	r.mu.Lock()
	r.fileDigests[filepath.ToSlash(relPath)] = digest
	r.mu.Unlock()
}

func (r *Registry) getFileDigest(relPath string) ([32]byte, bool) {
	r.mu.Lock()
	d, ok := r.fileDigests[filepath.ToSlash(relPath)]
	r.mu.Unlock()
	return d, ok
}

func (r *Registry) recordTrace(entry ToolTraceEntry) {
	r.mu.Lock()
	r.trace = append(r.trace, entry)
	r.mu.Unlock()
}

// Definitions returns the OpenAI tool definitions exposed for the Registry's Mode.
func (r *Registry) Definitions() []teleagent.ToolDefinition {
	defs := []teleagent.ToolDefinition{
		{
			Type: "function",
			Function: teleagent.ToolFunctionDef{
				Name:        ToolReadFile,
				Description: "Read a UTF-8 text file inside the workspace with optional 1-based line range. Truncated at 400 lines or 256 KiB per call.",
				Parameters: json.RawMessage(`{
					"type": "object",
					"properties": {
						"path": {"type": "string", "description": "Workspace-relative path to the file."},
						"start_line": {"type": "integer", "minimum": 1, "description": "Optional 1-based start line (inclusive)."},
						"end_line": {"type": "integer", "minimum": 1, "description": "Optional 1-based end line (inclusive)."}
					},
					"required": ["path"]
				}`),
			},
		},
		{
			Type: "function",
			Function: teleagent.ToolFunctionDef{
				Name:        ToolListDir,
				Description: "List files and subdirectories inside a workspace directory, marking directories and file sizes in bytes.",
				Parameters: json.RawMessage(`{
					"type": "object",
					"properties": {
						"path": {"type": "string", "description": "Workspace-relative directory path (default '.')."},
						"max_entries": {"type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum entries to return (default 200)."}
					}
				}`),
			},
		},
		{
			Type: "function",
			Function: teleagent.ToolFunctionDef{
				Name:        ToolGlob,
				Description: "Find workspace files matching a glob pattern (supports ** recursive globs and standard wildcards). Automatically skips .git, node_modules, and .tmp.",
				Parameters: json.RawMessage(`{
					"type": "object",
					"properties": {
						"pattern": {"type": "string", "description": "Glob pattern relative to workspace root (e.g. '**/*.go', 'internal/*/*.go')."},
						"max_results": {"type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum matches to return (default 200)."}
					},
					"required": ["pattern"]
				}`),
			},
		},
		{
			Type: "function",
			Function: teleagent.ToolFunctionDef{
				Name:        ToolGrep,
				Description: "Search text files in the workspace by regular expression or fixed literal string. Automatically skips .git, node_modules, .tmp, and binary/oversized files.",
				Parameters: json.RawMessage(`{
					"type": "object",
					"properties": {
						"pattern": {"type": "string", "description": "Regex pattern (or literal text when fixed_string is true)."},
						"fixed_string": {"type": "boolean", "description": "When true, treat pattern as a literal substring instead of a regular expression."},
						"path": {"type": "string", "description": "Optional workspace-relative subdirectory or file to search (default '.')."},
						"include": {"type": "string", "description": "Optional filename glob filter (e.g. '*.go', '*.md')."},
						"max_matches": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum matching lines to return (default 100)."}
					},
					"required": ["pattern"]
				}`),
			},
		},
	}

	if r.mode == ModeCoder || r.mode == ModeExec {
		defs = append(defs,
			teleagent.ToolDefinition{
				Type: "function",
				Function: teleagent.ToolFunctionDef{
					Name:        ToolWriteFile,
					Description: "Create or overwrite a file inside the workspace atomically. Automatically creates parent directories within the workspace.",
					Parameters: json.RawMessage(`{
						"type": "object",
						"properties": {
							"path": {"type": "string", "description": "Workspace-relative file path to write."},
							"content": {"type": "string", "description": "Full text content to write."},
							"overwrite": {"type": "boolean", "description": "Whether to overwrite if the file already exists (default true)."}
						},
						"required": ["path", "content"]
					}`),
				},
			},
			teleagent.ToolDefinition{
				Type: "function",
				Function: teleagent.ToolFunctionDef{
					Name:        ToolEditFile,
					Description: "Replace exact text inside an existing workspace file atomically. When replace_all is false (default), target must match exactly once.",
					Parameters: json.RawMessage(`{
						"type": "object",
						"properties": {
							"path": {"type": "string", "description": "Workspace-relative file path to edit."},
							"target": {"type": "string", "description": "Exact existing text to replace (must be non-empty)."},
							"replacement": {"type": "string", "description": "Replacement text (may be empty to delete target)."},
							"replace_all": {"type": "boolean", "description": "Replace all occurrences instead of requiring a single unique match (default false)."}
						},
						"required": ["path", "target", "replacement"]
					}`),
				},
			},
		)
	}

	if r.mode == ModeExec {
		defs = append(defs, teleagent.ToolDefinition{
			Type: "function",
			Function: teleagent.ToolFunctionDef{
				Name:        ToolRunCommand,
				Description: "Execute an allowlisted build/test/inspection command directly without a shell inside the workspace sandbox. Returns JSON with exit_code, timed_out, duration_ms, and redacted output (max 32 KiB).",
				Parameters: json.RawMessage(`{
					"type": "object",
					"properties": {
						"program": {"type": "string", "description": "Allowlisted command name resolved from PATH (no path separators or shells, e.g. 'go', 'git', 'pytest', 'npm')."},
						"args": {"type": "array", "items": {"type": "string"}, "description": "Optional command arguments passed directly (no shell expansion)."},
						"workdir": {"type": "string", "description": "Optional workspace-relative subdirectory (default '.')."},
						"timeout_sec": {"type": "integer", "minimum": 5, "maximum": 120, "description": "Optional per-command timeout in seconds."}
					},
					"required": ["program"]
				}`),
			},
		})
	}

	return defs
}

// Execute runs a named workspace tool with JSON arguments while enforcing Mode and Sandbox boundaries.
func (r *Registry) Execute(ctx context.Context, name string, rawArgs string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	start := time.Now()
	toolName := strings.TrimSpace(name)
	var (
		out         string
		summary     string
		execErr     error
	)

	switch toolName {
	case ToolReadFile:
		out, summary, execErr = r.execReadFile(ctx, rawArgs)
	case ToolListDir:
		out, summary, execErr = r.execListDir(ctx, rawArgs)
	case ToolGlob:
		out, summary, execErr = r.execGlob(ctx, rawArgs)
	case ToolGrep:
		out, summary, execErr = r.execGrep(ctx, rawArgs)
	case ToolWriteFile:
		if r.mode != ModeCoder && r.mode != ModeExec {
			execErr = fmt.Errorf("%w: %s is disabled in %s mode", ErrToolNotAllowed, ToolWriteFile, r.mode)
		} else {
			out, summary, execErr = r.execWriteFile(ctx, rawArgs)
		}
	case ToolEditFile:
		if r.mode != ModeCoder && r.mode != ModeExec {
			execErr = fmt.Errorf("%w: %s is disabled in %s mode", ErrToolNotAllowed, ToolEditFile, r.mode)
		} else {
			out, summary, execErr = r.execEditFile(ctx, rawArgs)
		}
	case ToolRunCommand:
		if r.mode != ModeExec {
			execErr = fmt.Errorf("%w: %s is disabled in %s mode", ErrToolNotAllowed, ToolRunCommand, r.mode)
		} else {
			out, summary, execErr = r.execRunCommand(ctx, rawArgs)
		}
	default:
		execErr = fmt.Errorf("tools: unknown tool %q", toolName)
	}

	entry := ToolTraceEntry{
		Name:        toolName,
		ArgsSummary: auth.RedactText(summary),
		DurationMs:  time.Since(start).Milliseconds(),
	}
	if execErr != nil {
		entry.IsError = true
		entry.Error = auth.RedactText(execErr.Error())
	}
	r.recordTrace(entry)
	return out, execErr
}

func decodeArgs(rawArgs string, dst any) error {
	trimmed := strings.TrimSpace(rawArgs)
	if trimmed == "" {
		trimmed = "{}"
	}
	if err := json.Unmarshal([]byte(trimmed), dst); err != nil {
		return fmt.Errorf("invalid JSON arguments: %w", err)
	}
	return nil
}

type readFileArgs struct {
	Path      string `json:"path"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
}

func (r *Registry) execReadFile(ctx context.Context, rawArgs string) (string, string, error) {
	var args readFileArgs
	if err := decodeArgs(rawArgs, &args); err != nil {
		return "", "", err
	}
	if strings.TrimSpace(args.Path) == "" {
		return "", "", fmt.Errorf("read_file: path is required")
	}

	summary := args.Path
	if args.StartLine > 0 || args.EndLine > 0 {
		summary = fmt.Sprintf("%s (L%d-L%d)", args.Path, args.StartLine, args.EndLine)
	}

	_, rel, err := r.sandbox.Resolve(args.Path, false)
	if err != nil {
		return "", summary, err
	}

	startLine := args.StartLine
	if startLine <= 0 {
		startLine = 1
	}
	endLine := args.EndLine
	if endLine > 0 && endLine < startLine {
		return "", summary, fmt.Errorf("read_file %s: end_line (%d) < start_line (%d)", rel, endLine, startLine)
	}

	f, err := r.sandbox.OpenRead(rel)
	if err != nil {
		return "", summary, fmt.Errorf("read_file %s: %w", rel, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return "", summary, fmt.Errorf("read_file %s: %w", rel, err)
	}
	if info.IsDir() {
		return "", summary, fmt.Errorf("read_file %s: target is a directory; use list_dir instead", rel)
	}

	// Probe first bytes to reject binary files before reading lines.
	probe := make([]byte, binaryProbeBytes)
	pn, probeErr := f.Read(probe)
	if probeErr != nil && !errors.Is(probeErr, io.EOF) {
		return "", summary, fmt.Errorf("read_file %s: %w", rel, probeErr)
	}
	if isBinaryData(probe[:pn]) {
		return "", summary, fmt.Errorf("read_file %s: binary file detected (%d bytes); text reading refused", rel, info.Size())
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", summary, fmt.Errorf("read_file %s: seek: %w", rel, err)
	}

	hasher := sha256.New()
	reader := bufio.NewReaderSize(io.TeeReader(f, hasher), 32*1024)
	var (
		out           strings.Builder
		lineNum       int
		returnedLines int
		returnedBytes int
		truncated     bool
		truncReason   string
		lastLineShown int
		hitEOF        bool
	)

	for {
		if err := ctx.Err(); err != nil {
			return "", summary, err
		}
		line, readErr := reader.ReadString('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return "", summary, fmt.Errorf("read_file %s: %w", rel, readErr)
		}
		if line == "" && errors.Is(readErr, io.EOF) {
			hitEOF = true
			break
		}

		lineNum++
		if lineNum < startLine {
			if errors.Is(readErr, io.EOF) {
				hitEOF = true
				break
			}
			continue
		}
		if endLine > 0 && lineNum > endLine {
			break
		}

		if returnedLines >= DefaultMaxReadLines {
			truncated = true
			truncReason = fmt.Sprintf("reached %d-line limit", DefaultMaxReadLines)
			break
		}

		cleanLine := strings.TrimRight(line, "\r\n")
		formatted := fmt.Sprintf("%d: %s\n", lineNum, cleanLine)
		if returnedBytes+len(formatted) > DefaultMaxReadBytes {
			if returnedLines == 0 {
				// Single extremely long line: take a UTF-8 safe prefix so the caller still sees content.
				limit := DefaultMaxReadBytes - 32
				if limit < 64 {
					limit = 64
				}
				prefix := truncateUTF8(cleanLine, limit)
				out.WriteString(fmt.Sprintf("%d: %s\n", lineNum, prefix))
				returnedLines++
				lastLineShown = lineNum
			}
			truncated = true
			truncReason = fmt.Sprintf("reached %d KiB limit", DefaultMaxReadBytes/1024)
			break
		}

		out.WriteString(formatted)
		returnedBytes += len(formatted)
		returnedLines++
		lastLineShown = lineNum

		if errors.Is(readErr, io.EOF) {
			hitEOF = true
			break
		}
	}

	// Finish hashing the full file so edit_file can detect concurrent disk edits
	// even when read_file returned a line slice or truncated output.
	if !hitEOF {
		if _, drainErr := io.Copy(io.Discard, reader); drainErr == nil {
			hitEOF = true
		}
	}
	if hitEOF {
		var sum [32]byte
		copy(sum[:], hasher.Sum(nil))
		r.recordFileDigest(rel, sum)
	}

	var header strings.Builder
	if returnedLines == 0 {
		if lineNum == 0 {
			header.WriteString(fmt.Sprintf("# %s (empty file, 0 bytes)\n", rel))
		} else {
			header.WriteString(fmt.Sprintf("# %s (total lines: %d; requested start_line %d is past EOF)\n", rel, lineNum, startLine))
		}
		return header.String(), summary, nil
	}

	header.WriteString(fmt.Sprintf("# %s (lines %d-%d, file size %d bytes)\n", rel, startLine, lastLineShown, info.Size()))
	header.WriteString(out.String())
	if truncated {
		header.WriteString(fmt.Sprintf("\n[truncated: %s; continue with start_line=%d]\n", truncReason, lastLineShown+1))
	}
	return header.String(), summary, nil
}

type listDirArgs struct {
	Path       string `json:"path"`
	MaxEntries int    `json:"max_entries"`
}

func (r *Registry) execListDir(ctx context.Context, rawArgs string) (string, string, error) {
	var args listDirArgs
	if err := decodeArgs(rawArgs, &args); err != nil {
		return "", "", err
	}
	target := strings.TrimSpace(args.Path)
	if target == "" {
		target = "."
	}
	maxEntries := args.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultMaxDirEntries
	}
	if maxEntries > MaxDirEntriesCeiling {
		maxEntries = MaxDirEntriesCeiling
	}

	_, rel, err := r.sandbox.Resolve(target, false)
	if err != nil {
		return "", target, err
	}
	entries, err := r.sandbox.ReadDir(rel)
	if err != nil {
		return "", rel, fmt.Errorf("list_dir %s: %w", rel, err)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	var (
		b       strings.Builder
		shown   int
		skipped bool
	)
	b.WriteString(fmt.Sprintf("# directory: %s\n", rel))

	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return "", rel, err
		}
		name := entry.Name()
		if isSensitiveSegment(name) {
			continue
		}
		if shown >= maxEntries {
			skipped = true
			break
		}

		// Resolve entry safely so symlinks escaping workspace are not listed as normal entries.
		childRel := name
		if rel != "." {
			childRel = rel + "/" + name
		}
		if _, _, resolveErr := r.sandbox.Resolve(childRel, false); resolveErr != nil {
			continue
		}

		if entry.IsDir() {
			b.WriteString(fmt.Sprintf("[dir]  %s/\n", name))
		} else {
			var size int64
			if fi, fiErr := entry.Info(); fiErr == nil {
				size = fi.Size()
			}
			b.WriteString(fmt.Sprintf("[file] %s (%d bytes)\n", name, size))
		}
		shown++
	}

	if shown == 0 {
		b.WriteString("(empty)\n")
	}
	if skipped {
		b.WriteString(fmt.Sprintf("[truncated: showing first %d entries]\n", maxEntries))
	}
	return b.String(), rel, nil
}

type writeFileArgs struct {
	Path      string `json:"path"`
	Content   string `json:"content"`
	Overwrite *bool  `json:"overwrite"`
}

func (r *Registry) execWriteFile(ctx context.Context, rawArgs string) (string, string, error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	var args writeFileArgs
	if err := decodeArgs(rawArgs, &args); err != nil {
		return "", "", err
	}
	if strings.TrimSpace(args.Path) == "" {
		return "", "", fmt.Errorf("write_file: path is required")
	}
	overwrite := true
	if args.Overwrite != nil {
		overwrite = *args.Overwrite
	}

	_, rel, err := r.sandbox.Resolve(args.Path, true)
	if err != nil {
		return "", args.Path, err
	}
	if rel == "." {
		return "", rel, fmt.Errorf("write_file: cannot overwrite workspace root directory")
	}

	unlock := workspaceWriteLocks.lock(r.sandbox.Root())
	defer unlock()

	data := []byte(args.Content)
	if err := r.sandbox.WriteFile(rel, data, 0o644, overwrite); err != nil {
		return "", rel, fmt.Errorf("write_file %s: %w", rel, err)
	}

	r.recordFileDigest(rel, sha256.Sum256(data))
	r.recordModified(rel)
	return fmt.Sprintf("wrote %d bytes to %s", len(data), rel), rel, nil
}

type editFileArgs struct {
	Path        string `json:"path"`
	Target      string `json:"target"`
	Replacement string `json:"replacement"`
	ReplaceAll  bool   `json:"replace_all"`
}

func (r *Registry) execEditFile(ctx context.Context, rawArgs string) (string, string, error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	var args editFileArgs
	if err := decodeArgs(rawArgs, &args); err != nil {
		return "", "", err
	}
	if strings.TrimSpace(args.Path) == "" {
		return "", "", fmt.Errorf("edit_file: path is required")
	}
	if args.Target == "" {
		return "", args.Path, fmt.Errorf("edit_file: target must not be empty")
	}

	_, rel, err := r.sandbox.Resolve(args.Path, true)
	if err != nil {
		return "", args.Path, err
	}

	unlock := workspaceWriteLocks.lock(r.sandbox.Root())
	defer unlock()

	raw, info, err := r.sandbox.ReadAll(rel)
	if err != nil {
		return "", rel, fmt.Errorf("edit_file %s: %w", rel, err)
	}

	diskDigest := sha256.Sum256(raw)
	if expectedDigest, hasDigest := r.getFileDigest(rel); hasDigest && diskDigest != expectedDigest {
		return "", rel, fmt.Errorf("%w: %s changed on disk since last read; re-read with read_file before editing", ErrEditConflict, rel)
	}

	if isBinaryData(raw) {
		return "", rel, fmt.Errorf("edit_file %s: binary file editing refused", rel)
	}

	content := string(raw)
	count := strings.Count(content, args.Target)
	if count == 0 {
		return "", rel, fmt.Errorf("edit_file %s: target text not found", rel)
	}
	if !args.ReplaceAll && count > 1 {
		return "", rel, fmt.Errorf("edit_file %s: target text matched %d times; add surrounding context for a unique match or set replace_all=true", rel, count)
	}

	var updated string
	replaced := count
	if args.ReplaceAll {
		updated = strings.ReplaceAll(content, args.Target, args.Replacement)
	} else {
		updated = strings.Replace(content, args.Target, args.Replacement, 1)
		replaced = 1
	}

	perm := info.Mode().Perm()
	if perm == 0 {
		perm = 0o644
	}
	updatedBytes := []byte(updated)
	if err := r.sandbox.WriteFile(rel, updatedBytes, perm, true); err != nil {
		return "", rel, fmt.Errorf("edit_file %s: %w", rel, err)
	}

	r.recordFileDigest(rel, sha256.Sum256(updatedBytes))
	r.recordModified(rel)
	return fmt.Sprintf("edited %s (%d replacement(s), %d bytes)", rel, replaced, len(updated)), rel, nil
}

func isBinaryData(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	sample := data
	if len(sample) > binaryProbeBytes {
		sample = sample[:binaryProbeBytes]
	}
	if bytes.IndexByte(sample, 0) >= 0 {
		return true
	}
	if !utf8.Valid(sample) {
		// Guard against cutting a multi-byte UTF-8 rune at the probe boundary.
		validTail := sample
		for trim := 1; trim <= 3 && len(validTail) > trim; trim++ {
			if utf8.Valid(validTail[:len(validTail)-trim]) {
				return false
			}
		}
		return true
	}
	return false
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes || maxBytes <= 0 {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
