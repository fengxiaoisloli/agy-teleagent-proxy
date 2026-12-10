package tools

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

var (
	// ErrInvalidPath indicates an empty or malformed path input (e.g. containing NUL bytes).
	ErrInvalidPath = errors.New("tools: invalid path")
	// ErrPathOutsideWorkspace indicates the target path escapes the configured workspace root.
	ErrPathOutsideWorkspace = errors.New("tools: path escapes workspace root")
	// ErrSensitivePath indicates the target path touches a forbidden sensitive directory or credential file.
	ErrSensitivePath = errors.New("tools: access to sensitive path is denied")
	// ErrWorkspaceNotAllowed indicates the requested workspace root is outside the host-configured allowlist.
	ErrWorkspaceNotAllowed = errors.New("tools: workspace root is not within allowed workspaces")
)

// Sandbox enforces strict workspace root containment and sensitive file blocking,
// backed by a Go 1.24 os.Root handle to eliminate check-then-open TOCTOU races.
type Sandbox struct {
	absRoot  string
	realRoot string

	rootMu sync.Mutex
	root   *os.Root
}

// ValidateWorkspaceAllowed checks whether workspaceRoot equals or resides strictly inside
// at least one directory in allowed (after symlink/junction expansion).
// When allowed is empty, any valid workspace directory is permitted for backward compatibility.
func ValidateWorkspaceAllowed(workspaceRoot string, allowed []string) error {
	if len(allowed) == 0 {
		return nil
	}

	_, targetReal, err := canonicalizeExistingDir(workspaceRoot)
	if err != nil {
		return err
	}

	for _, rawEntry := range allowed {
		entry := strings.TrimSpace(rawEntry)
		if entry == "" || strings.ContainsRune(entry, '\x00') {
			continue
		}
		allowedReal, ok := canonicalizeAllowlistEntry(entry)
		if !ok {
			continue
		}
		if _, within := relWithinRoot(allowedReal, targetReal); within {
			return nil
		}
	}

	return fmt.Errorf("%w: %s", ErrWorkspaceNotAllowed, filepath.Base(targetReal))
}

func canonicalizeExistingDir(dirPath string) (absDir string, realDir string, err error) {
	trimmed := strings.TrimSpace(dirPath)
	if trimmed == "" || strings.ContainsRune(trimmed, '\x00') {
		return "", "", fmt.Errorf("%w: workspace_root is required", ErrInvalidPath)
	}

	absRoot, err := filepath.Abs(trimmed)
	if err != nil {
		return "", "", fmt.Errorf("tools: resolve absolute workspace root: %w", err)
	}
	expandedRoot, err := expandLinksComponentByComponent(absRoot)
	if err != nil {
		return "", "", fmt.Errorf("tools: expand workspace root links: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(expandedRoot)
	if err != nil {
		return "", "", fmt.Errorf("tools: evaluate workspace root symlinks: %w", err)
	}
	info, err := os.Stat(realRoot)
	if err != nil {
		return "", "", fmt.Errorf("tools: stat workspace root: %w", err)
	}
	if !info.IsDir() {
		return "", "", fmt.Errorf("%w: workspace_root is not a directory", ErrInvalidPath)
	}
	return filepath.Clean(absRoot), filepath.Clean(realRoot), nil
}

func canonicalizeAllowlistEntry(entry string) (string, bool) {
	absEntry, err := filepath.Abs(entry)
	if err != nil {
		return "", false
	}
	expanded, err := expandLinksComponentByComponent(absEntry)
	if err != nil {
		return "", false
	}
	if realEntry, evalErr := filepath.EvalSymlinks(expanded); evalErr == nil {
		return filepath.Clean(realEntry), true
	}
	return filepath.Clean(expanded), true
}

// NewSandbox initializes a workspace sandbox anchored at workspaceRoot and opens an os.Root handle.
// Callers must call Close when done to release the underlying directory handle.
func NewSandbox(workspaceRoot string) (*Sandbox, error) {
	absRoot, realRoot, err := canonicalizeExistingDir(workspaceRoot)
	if err != nil {
		return nil, err
	}

	osRoot, err := os.OpenRoot(realRoot)
	if err != nil {
		return nil, fmt.Errorf("tools: open workspace os.Root: %w", err)
	}

	return &Sandbox{
		absRoot:  absRoot,
		realRoot: realRoot,
		root:     osRoot,
	}, nil
}

// Close releases the underlying os.Root directory handle. It is safe to call multiple times.
func (s *Sandbox) Close() error {
	if s == nil {
		return nil
	}
	s.rootMu.Lock()
	root := s.root
	s.root = nil
	s.rootMu.Unlock()
	if root == nil {
		return nil
	}
	return root.Close()
}

func (s *Sandbox) getRoot() (*os.Root, error) {
	if s == nil {
		return nil, fmt.Errorf("tools: sandbox is nil")
	}
	s.rootMu.Lock()
	root := s.root
	s.rootMu.Unlock()
	if root == nil {
		return nil, fmt.Errorf("tools: sandbox is closed")
	}
	return root, nil
}

// Root returns the canonical physical workspace root path.
func (s *Sandbox) Root() string {
	return s.realRoot
}

// WorkspaceName returns only the base directory name of the workspace root.
func (s *Sandbox) WorkspaceName() string {
	return filepath.Base(s.realRoot)
}

func normalizeRootRel(relPath string) (slashRel string, localRel string, err error) {
	cleaned := strings.TrimSpace(relPath)
	if cleaned == "" || strings.ContainsRune(cleaned, '\x00') {
		return "", "", fmt.Errorf("%w: empty or malformed relative path", ErrInvalidPath)
	}
	cleaned = strings.ReplaceAll(cleaned, `\`, "/")
	if strings.HasPrefix(cleaned, "/") || filepath.IsAbs(relPath) {
		return "", "", fmt.Errorf("%w: path must be relative to workspace root", ErrPathOutsideWorkspace)
	}
	slashRel = path.Clean(cleaned)
	if slashRel == ".." || strings.HasPrefix(slashRel, "../") {
		return "", "", fmt.Errorf("%w: %s", ErrPathOutsideWorkspace, relPath)
	}
	if isSensitiveRelPath(slashRel) {
		return "", "", fmt.Errorf("%w: %s", ErrSensitivePath, slashRel)
	}
	if slashRel == "." {
		return ".", ".", nil
	}
	return slashRel, filepath.FromSlash(slashRel), nil
}

func wrapRootErr(err error, relPath string) error {
	if err == nil {
		return nil
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "escapes from parent") || strings.Contains(msg, "path escapes") {
		return fmt.Errorf("%w: %s (%v)", ErrPathOutsideWorkspace, relPath, err)
	}
	return err
}

// Stat inspects a workspace-relative path through the sandbox's os.Root handle.
func (s *Sandbox) Stat(relPath string) (os.FileInfo, error) {
	root, err := s.getRoot()
	if err != nil {
		return nil, err
	}
	slashRel, localRel, err := normalizeRootRel(relPath)
	if err != nil {
		return nil, err
	}
	info, err := root.Stat(localRel)
	if err != nil {
		return nil, wrapRootErr(err, slashRel)
	}
	return info, nil
}

// Lstat inspects a workspace-relative path without following the final symlink via os.Root.
func (s *Sandbox) Lstat(relPath string) (os.FileInfo, error) {
	root, err := s.getRoot()
	if err != nil {
		return nil, err
	}
	slashRel, localRel, err := normalizeRootRel(relPath)
	if err != nil {
		return nil, err
	}
	info, err := root.Lstat(localRel)
	if err != nil {
		return nil, wrapRootErr(err, slashRel)
	}
	return info, nil
}

// OpenRead opens an existing file or directory inside the workspace through os.Root.
func (s *Sandbox) OpenRead(relPath string) (*os.File, error) {
	root, err := s.getRoot()
	if err != nil {
		return nil, err
	}
	slashRel, localRel, err := normalizeRootRel(relPath)
	if err != nil {
		return nil, err
	}
	f, err := root.Open(localRel)
	if err != nil {
		return nil, wrapRootErr(err, slashRel)
	}
	return f, nil
}

// ReadDir lists directory entries inside the workspace strictly through os.Root.
func (s *Sandbox) ReadDir(relPath string) ([]os.DirEntry, error) {
	f, err := s.OpenRead(relPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.ReadDir(-1)
}

// ReadAll reads the full contents and FileInfo of a workspace file through a single os.Root handle.
func (s *Sandbox) ReadAll(relPath string) ([]byte, os.FileInfo, error) {
	f, err := s.OpenRead(relPath)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if info.IsDir() {
		return nil, info, fmt.Errorf("target is a directory")
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, info, err
	}
	return data, info, nil
}

// MkdirAll creates relDir and any missing parent directories strictly inside os.Root
// using only Go 1.24 os.Root methods (Lstat and Mkdir), refusing any symlink/junction components.
func (s *Sandbox) MkdirAll(relDir string, perm os.FileMode) error {
	root, err := s.getRoot()
	if err != nil {
		return err
	}
	slashDir, _, err := normalizeRootRel(relDir)
	if err != nil {
		return err
	}
	if slashDir == "." {
		return nil
	}
	if perm == 0 {
		perm = 0o755
	}

	segs := strings.Split(slashDir, "/")
	curSlash := ""
	for _, seg := range segs {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return fmt.Errorf("%w: %s", ErrPathOutsideWorkspace, relDir)
		}
		if isSensitiveSegment(seg) {
			return fmt.Errorf("%w: %s", ErrSensitivePath, seg)
		}
		if curSlash == "" {
			curSlash = seg
		} else {
			curSlash += "/" + seg
		}
		localCur := filepath.FromSlash(curSlash)

		info, lerr := root.Lstat(localCur)
		if lerr == nil {
			if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
				return fmt.Errorf("%w: refusing to traverse link directory %s", ErrPathOutsideWorkspace, curSlash)
			}
			if !info.IsDir() {
				return fmt.Errorf("path component %s exists and is not a directory", curSlash)
			}
			continue
		}
		if !errors.Is(lerr, os.ErrNotExist) {
			return wrapRootErr(lerr, curSlash)
		}
		if mkErr := root.Mkdir(localCur, perm); mkErr != nil {
			if errors.Is(mkErr, os.ErrExist) {
				info2, lerr2 := root.Lstat(localCur)
				if lerr2 != nil {
					return wrapRootErr(lerr2, curSlash)
				}
				if info2.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
					return fmt.Errorf("%w: refusing to traverse link directory %s", ErrPathOutsideWorkspace, curSlash)
				}
				if !info2.IsDir() {
					return fmt.Errorf("path component %s exists and is not a directory", curSlash)
				}
				continue
			}
			return wrapRootErr(mkErr, curSlash)
		}
	}
	return nil
}

// WriteFile writes data to relPath strictly inside os.Root after validating parent directories
// and rejecting symlinks/junctions. When overwrite is false, O_EXCL enforces atomic non-overwrite.
func (s *Sandbox) WriteFile(relPath string, data []byte, perm os.FileMode, overwrite bool) error {
	root, err := s.getRoot()
	if err != nil {
		return err
	}
	slashRel, localRel, err := normalizeRootRel(relPath)
	if err != nil {
		return err
	}
	if slashRel == "." {
		return fmt.Errorf("cannot overwrite workspace root directory")
	}

	parentSlash := path.Dir(slashRel)
	if parentSlash != "." {
		if err := s.MkdirAll(parentSlash, 0o755); err != nil {
			return err
		}
	}

	if perm == 0 {
		perm = 0o644
	}
	if info, lerr := root.Lstat(localRel); lerr == nil {
		if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return fmt.Errorf("%w: refusing to write through symlink/junction %s", ErrPathOutsideWorkspace, slashRel)
		}
		if info.IsDir() {
			return fmt.Errorf("target is an existing directory")
		}
		if !overwrite {
			return fmt.Errorf("file already exists and overwrite=false")
		}
		if p := info.Mode().Perm(); p != 0 {
			perm = p
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return wrapRootErr(lerr, slashRel)
	}

	flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	if !overwrite {
		flags = os.O_WRONLY | os.O_CREATE | os.O_EXCL
	}

	f, err := root.OpenFile(localRel, flags, perm)
	if err != nil {
		if !overwrite && errors.Is(err, os.ErrExist) {
			return fmt.Errorf("file already exists and overwrite=false")
		}
		return wrapRootErr(err, slashRel)
	}

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// Resolve validates relOrAbsPath against the workspace boundary and sensitive path rules.
// It returns the canonical physical path on disk and a normalized slash-separated path
// relative to the workspace root ("." for the root itself).
func (s *Sandbox) Resolve(relOrAbsPath string, forWrite bool) (physPath string, relPath string, err error) {
	if s == nil {
		return "", "", fmt.Errorf("tools: sandbox is nil")
	}
	raw := strings.TrimSpace(relOrAbsPath)
	if raw == "" || strings.ContainsRune(raw, '\x00') {
		return "", "", fmt.Errorf("%w: empty or malformed path", ErrInvalidPath)
	}

	var candidate string
	if filepath.IsAbs(raw) {
		candidate = filepath.Clean(raw)
	} else {
		candidate = filepath.Join(s.realRoot, raw)
	}

	// Fast logical check before touching the filesystem to catch obvious sensitive names early.
	if logicalRel, ok := s.logicalRelative(candidate); ok {
		if isSensitiveRelPath(logicalRel) {
			return "", "", fmt.Errorf("%w: %s", ErrSensitivePath, filepath.ToSlash(logicalRel))
		}
	}

	resolvedPhys, err := s.resolvePhysical(candidate, forWrite)
	if err != nil {
		return "", "", err
	}

	rel, ok := relWithinRoot(s.realRoot, resolvedPhys)
	if !ok {
		return "", "", fmt.Errorf("%w: %s", ErrPathOutsideWorkspace, relOrAbsPath)
	}

	slashRel := filepath.ToSlash(rel)
	if isSensitiveRelPath(slashRel) {
		return "", "", fmt.Errorf("%w: %s", ErrSensitivePath, slashRel)
	}

	return resolvedPhys, slashRel, nil
}

// IsSensitiveRelPath reports whether a workspace-relative path touches forbidden directories or files.
func IsSensitiveRelPath(rel string) bool {
	return isSensitiveRelPath(filepath.ToSlash(filepath.Clean(rel)))
}

func (s *Sandbox) logicalRelative(candidate string) (string, bool) {
	if rel, ok := relWithinRoot(s.realRoot, candidate); ok {
		return filepath.ToSlash(rel), true
	}
	if rel, ok := relWithinRoot(s.absRoot, candidate); ok {
		return filepath.ToSlash(rel), true
	}
	return "", false
}

func (s *Sandbox) resolvePhysical(candidate string, forWrite bool) (string, error) {
	// Step 1: Manually expand symlinks AND Windows NTFS junctions (reparse points that Go 1.23+
	// marks as ModeIrregular rather than ModeSymlink, which filepath.EvalSymlinks may leave unexpanded).
	expanded, err := expandLinksComponentByComponent(filepath.Clean(candidate))
	if err != nil {
		return "", err
	}

	// Step 2: Check whether the expanded path exists on disk.
	linfo, lerr := os.Lstat(expanded)
	if lerr == nil {
		resolved, evalErr := filepath.EvalSymlinks(expanded)
		if evalErr == nil {
			return filepath.Clean(resolved), nil
		}
		if linfo.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return "", fmt.Errorf("%w: unresolved link %s", ErrPathOutsideWorkspace, filepath.Base(expanded))
		}
		return "", fmt.Errorf("tools: evaluate path: %w", evalErr)
	}
	if !errors.Is(lerr, os.ErrNotExist) && !forWrite {
		return "", fmt.Errorf("tools: stat path: %w", lerr)
	}

	// Step 3: Target does not exist yet: walk upward to nearest existing ancestor,
	// evaluate symlinks on it, verify containment, and re-attach remaining segments.
	var tail []string
	cur := filepath.Clean(expanded)
	for {
		parent := filepath.Dir(cur)
		base := filepath.Base(cur)

		info, err := os.Lstat(cur)
		if err == nil {
			if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
				if target, rlErr := os.Readlink(cur); rlErr == nil && target != "" {
					if !filepath.IsAbs(target) {
						target = filepath.Join(filepath.Dir(cur), target)
					}
					cur = filepath.Clean(target)
				}
			}
			resolved, evalErr := filepath.EvalSymlinks(cur)
			if evalErr != nil {
				if errors.Is(evalErr, os.ErrNotExist) {
					return "", fmt.Errorf("%w: dangling link ancestor", ErrPathOutsideWorkspace)
				}
				return "", fmt.Errorf("tools: evaluate ancestor symlinks: %w", evalErr)
			}
			cur = resolved
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("tools: stat ancestor: %w", err)
		}
		if parent == cur {
			return "", fmt.Errorf("%w: no existing ancestor", ErrPathOutsideWorkspace)
		}
		tail = append(tail, base)
		cur = parent
	}

	if _, ok := relWithinRoot(s.realRoot, cur); !ok {
		return "", fmt.Errorf("%w: ancestor escapes workspace", ErrPathOutsideWorkspace)
	}

	parts := make([]string, 0, len(tail)+1)
	parts = append(parts, cur)
	for i := len(tail) - 1; i >= 0; i-- {
		seg := tail[i]
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: invalid path segment %q", ErrInvalidPath, seg)
		}
		parts = append(parts, seg)
	}
	return filepath.Clean(filepath.Join(parts...)), nil
}

const maxLinkExpansionHops = 40

// expandLinksComponentByComponent walks path components from the volume/filesystem root,
// resolving both POSIX/Windows symlinks and Windows NTFS junctions via os.Readlink.
func expandLinksComponentByComponent(cleanPath string) (string, error) {
	curPath := filepath.Clean(cleanPath)
	hops := 0

	for {
		vol := filepath.VolumeName(curPath)
		rest := strings.TrimPrefix(curPath, vol)
		hasLeadingSep := strings.HasPrefix(rest, string(filepath.Separator))
		rest = strings.TrimLeft(rest, string(filepath.Separator))

		prefix := vol
		if hasLeadingSep {
			prefix += string(filepath.Separator)
		}
		if rest == "" {
			return curPath, nil
		}

		segs := strings.Split(rest, string(filepath.Separator))
		restarted := false
		built := prefix

		for i, seg := range segs {
			if seg == "" || seg == "." {
				continue
			}
			next := filepath.Join(built, seg)
			info, err := os.Lstat(next)
			if err != nil {
				// Non-existent tail reached; stop expanding further.
				return curPath, nil
			}
			if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
				target, rlErr := os.Readlink(next)
				if rlErr == nil && target != "" {
					hops++
					if hops > maxLinkExpansionHops {
						return "", fmt.Errorf("%w: too many symlink/junction levels", ErrPathOutsideWorkspace)
					}
					if !filepath.IsAbs(target) {
						target = filepath.Join(filepath.Dir(next), target)
					}
					remaining := segs[i+1:]
					parts := make([]string, 0, len(remaining)+1)
					parts = append(parts, target)
					parts = append(parts, remaining...)
					curPath = filepath.Clean(filepath.Join(parts...))
					restarted = true
					break
				}
			}
			built = next
		}

		if !restarted {
			return curPath, nil
		}
	}
}

// relWithinRoot computes the path of target relative to root if and only if target equals root
// or resides strictly inside root's subtree. It protects against prefix bugs like /repo vs /repo2.
func relWithinRoot(root, target string) (string, bool) {
	cleanRoot := filepath.Clean(root)
	cleanTarget := filepath.Clean(target)

	if runtime.GOOS == "windows" {
		rv := filepath.VolumeName(cleanRoot)
		tv := filepath.VolumeName(cleanTarget)
		if !strings.EqualFold(rv, tv) {
			return "", false
		}
		// Normalize drive letter casing so filepath.Rel succeeds reliably on Windows.
		if rv != "" && len(cleanTarget) >= len(tv) {
			cleanTarget = rv + cleanTarget[len(tv):]
		}
	}

	rel, err := filepath.Rel(cleanRoot, cleanTarget)
	if err != nil {
		return "", false
	}
	if rel == "." {
		return ".", true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return rel, true
}

func isSensitiveRelPath(slashRel string) bool {
	if slashRel == "" || slashRel == "." {
		return false
	}
	parts := strings.Split(slashRel, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if isSensitiveSegment(seg) {
			return true
		}
	}
	return false
}

func isSensitiveSegment(seg string) bool {
	low := strings.ToLower(strings.TrimSpace(seg))
	if low == "" {
		return false
	}
	if low == ".git" {
		return true
	}
	if low == ".env" || strings.HasPrefix(low, ".env.") {
		return true
	}
	switch low {
	case "auth.json", "circuit.json", "token.json":
		return true
	}
	if strings.HasSuffix(low, ".pem") || strings.HasSuffix(low, ".key") {
		return true
	}
	if strings.HasPrefix(low, "id_rsa") {
		return true
	}
	return false
}
