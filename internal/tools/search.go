package tools

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type globArgs struct {
	Pattern    string `json:"pattern"`
	MaxResults int    `json:"max_results"`
}

func (r *Registry) execGlob(ctx context.Context, rawArgs string) (string, string, error) {
	var args globArgs
	if err := decodeArgs(rawArgs, &args); err != nil {
		return "", "", err
	}
	pattern := strings.TrimSpace(args.Pattern)
	if pattern == "" {
		return "", "", fmt.Errorf("glob: pattern is required")
	}

	normPat := normalizeGlobPattern(pattern)
	if strings.HasPrefix(normPat, "/") || normPat == ".." || strings.HasPrefix(normPat, "../") || strings.Contains(normPat, "/../") {
		return "", pattern, fmt.Errorf("%w: glob pattern must stay inside workspace", ErrPathOutsideWorkspace)
	}
	// Validate each non-doublestar segment syntax early.
	for _, seg := range strings.Split(normPat, "/") {
		if seg == "**" || seg == "" {
			continue
		}
		if _, err := path.Match(seg, "probe"); err != nil {
			return "", pattern, fmt.Errorf("glob: invalid pattern %q: %w", pattern, err)
		}
	}

	maxResults := args.MaxResults
	if maxResults <= 0 {
		maxResults = DefaultMaxGlobResults
	}
	if maxResults > MaxGlobResultsCeiling {
		maxResults = MaxGlobResultsCeiling
	}

	var (
		matches   []string
		truncated bool
		errStop   = errors.New("stop walk")
	)

	walkErr := filepath.WalkDir(r.sandbox.Root(), func(p string, d fs.DirEntry, err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err != nil {
			return nil
		}
		if p == r.sandbox.Root() {
			return nil
		}

		name := d.Name()
		if d.IsDir() && shouldSkipWalkDir(name) {
			return filepath.SkipDir
		}
		if isSensitiveSegment(name) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		// Never follow symlinks or Windows NTFS junctions escaping workspace.
		if d.Type()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			if _, _, resolveErr := r.sandbox.Resolve(p, false); resolveErr != nil {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}

		rel, ok := relWithinRoot(r.sandbox.Root(), p)
		if !ok {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		slashRel := filepath.ToSlash(rel)
		if isSensitiveRelPath(slashRel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		if !d.IsDir() && matchGlobPattern(normPat, slashRel) {
			if len(matches) >= maxResults {
				truncated = true
				return errStop
			}
			matches = append(matches, slashRel)
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, errStop) {
		return "", pattern, fmt.Errorf("glob %q: %w", pattern, walkErr)
	}

	sort.Strings(matches)
	var b strings.Builder
	b.WriteString(fmt.Sprintf("# glob: %s (%d match(es))\n", pattern, len(matches)))
	if len(matches) == 0 {
		b.WriteString("(no matches)\n")
		return b.String(), pattern, nil
	}
	for _, m := range matches {
		b.WriteString(m)
		b.WriteByte('\n')
	}
	if truncated {
		b.WriteString(fmt.Sprintf("[truncated: reached %d-result limit]\n", maxResults))
	}
	return b.String(), pattern, nil
}

type grepArgs struct {
	Pattern     string `json:"pattern"`
	FixedString bool   `json:"fixed_string"`
	Path        string `json:"path"`
	Include     string `json:"include"`
	MaxMatches  int    `json:"max_matches"`
}

func (r *Registry) execGrep(ctx context.Context, rawArgs string) (string, string, error) {
	var args grepArgs
	if err := decodeArgs(rawArgs, &args); err != nil {
		return "", "", err
	}
	if args.Pattern == "" {
		return "", "", fmt.Errorf("grep: pattern is required")
	}

	var re *regexp.Regexp
	if !args.FixedString {
		var err error
		re, err = regexp.Compile(args.Pattern)
		if err != nil {
			return "", args.Pattern, fmt.Errorf("grep: invalid regex %q: %w", args.Pattern, err)
		}
	}

	includePat := strings.TrimSpace(args.Include)
	if includePat != "" {
		includePat = filepath.ToSlash(includePat)
		if _, err := path.Match(path.Base(includePat), "probe"); err != nil {
			return "", args.Pattern, fmt.Errorf("grep: invalid include glob %q: %w", args.Include, err)
		}
	}

	searchPath := strings.TrimSpace(args.Path)
	if searchPath == "" {
		searchPath = "."
	}
	summary := args.Pattern
	if searchPath != "." {
		summary = fmt.Sprintf("%s in %s", args.Pattern, searchPath)
	}

	phys, rel, err := r.sandbox.Resolve(searchPath, false)
	if err != nil {
		return "", summary, err
	}
	info, err := r.sandbox.Stat(rel)
	if err != nil {
		return "", summary, fmt.Errorf("grep %s: %w", rel, err)
	}

	maxMatches := args.MaxMatches
	if maxMatches <= 0 {
		maxMatches = DefaultMaxGrepMatches
	}
	if maxMatches > MaxGrepMatchesCeiling {
		maxMatches = MaxGrepMatchesCeiling
	}

	matchLine := func(line string) bool {
		if args.FixedString {
			return strings.Contains(line, args.Pattern)
		}
		return re.MatchString(line)
	}

	var (
		results   []string
		truncated bool
		errStop   = errors.New("stop grep")
	)

	scanFile := func(fileRel string) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if includePat != "" && !matchIncludeFilter(includePat, fileRel) {
			return nil
		}

		f, openErr := r.sandbox.OpenRead(fileRel)
		if openErr != nil {
			return nil
		}
		defer f.Close()

		fi, statErr := f.Stat()
		if statErr != nil || fi.IsDir() || fi.Size() > MaxGrepFileBytes {
			return nil
		}

		probe := make([]byte, binaryProbeBytes)
		pn, probeErr := f.Read(probe)
		if probeErr != nil && !errors.Is(probeErr, io.EOF) {
			return nil
		}
		if isBinaryData(probe[:pn]) {
			return nil
		}
		if _, seekErr := f.Seek(0, io.SeekStart); seekErr != nil {
			return nil
		}

		reader := bufio.NewReaderSize(f, 32*1024)
		lineNo := 0
		for {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			line, readErr := reader.ReadString('\n')
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return nil
			}
			if line == "" && errors.Is(readErr, io.EOF) {
				break
			}
			lineNo++
			trimmed := strings.TrimRight(line, "\r\n")
			if matchLine(trimmed) {
				if len(results) >= maxMatches {
					truncated = true
					return errStop
				}
				shown := trimmed
				if len(shown) > MaxGrepLineChars {
					shown = truncateUTF8(shown, MaxGrepLineChars) + "..."
				}
				results = append(results, fmt.Sprintf("%s:%d: %s", fileRel, lineNo, shown))
			}
			if errors.Is(readErr, io.EOF) {
				break
			}
		}
		return nil
	}

	if !info.IsDir() {
		if err := scanFile(rel); err != nil && !errors.Is(err, errStop) {
			return "", summary, err
		}
	} else {
		walkErr := filepath.WalkDir(phys, func(p string, d fs.DirEntry, err error) error {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			if err != nil {
				return nil
			}
			if p != phys {
				name := d.Name()
				if d.IsDir() && shouldSkipWalkDir(name) {
					return filepath.SkipDir
				}
				if isSensitiveSegment(name) {
					if d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
			}
			if d.Type()&(os.ModeSymlink|os.ModeIrregular) != 0 {
				if _, _, resolveErr := r.sandbox.Resolve(p, false); resolveErr != nil {
					if d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
			}
			if d.IsDir() {
				return nil
			}
			fileRel, ok := relWithinRoot(r.sandbox.Root(), p)
			if !ok {
				return nil
			}
			slashRel := filepath.ToSlash(fileRel)
			if isSensitiveRelPath(slashRel) {
				return nil
			}
			return scanFile(slashRel)
		})
		if walkErr != nil && !errors.Is(walkErr, errStop) {
			return "", summary, fmt.Errorf("grep %s: %w", rel, walkErr)
		}
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("# grep: %q in %s (%d match(es))\n", args.Pattern, rel, len(results)))
	if len(results) == 0 {
		b.WriteString("(no matches)\n")
		return b.String(), summary, nil
	}
	for _, line := range results {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	if truncated {
		b.WriteString(fmt.Sprintf("[truncated: reached %d-match limit]\n", maxMatches))
	}
	return b.String(), summary, nil
}

func shouldSkipWalkDir(name string) bool {
	low := strings.ToLower(name)
	switch low {
	case ".git", "node_modules", ".tmp":
		return true
	default:
		return false
	}
}

func normalizeGlobPattern(p string) string {
	s := strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	for strings.HasPrefix(s, "./") {
		s = strings.TrimPrefix(s, "./")
	}
	return s
}

func matchIncludeFilter(includePat, slashRel string) bool {
	if strings.Contains(includePat, "/") {
		return matchGlobPattern(normalizeGlobPattern(includePat), slashRel)
	}
	ok, _ := path.Match(includePat, path.Base(slashRel))
	return ok
}

// matchGlobPattern matches a slash-separated relative path against a glob pattern supporting '**'.
func matchGlobPattern(pattern, target string) bool {
	if !strings.Contains(pattern, "**") {
		if !strings.Contains(pattern, "/") {
			// Match either directly at root or as a standard path.Match on full path.
			ok, _ := path.Match(pattern, target)
			return ok
		}
		ok, _ := path.Match(pattern, target)
		return ok
	}
	patSegs := splitNonEmpty(pattern)
	tarSegs := splitNonEmpty(target)
	return matchSegments(patSegs, tarSegs)
}

func splitNonEmpty(s string) []string {
	raw := strings.Split(s, "/")
	out := make([]string, 0, len(raw))
	for _, part := range raw {
		if part != "" && part != "." {
			out = append(out, part)
		}
	}
	return out
}

func matchSegments(pat, tar []string) bool {
	// Iterative DP matching for '**' wildcard segments to avoid exponential backtracking.
	m, n := len(pat), len(tar)
	dp := make([][]bool, m+1)
	for i := range dp {
		dp[i] = make([]bool, n+1)
	}
	dp[0][0] = true
	for i := 1; i <= m; i++ {
		if pat[i-1] == "**" {
			dp[i][0] = dp[i-1][0]
		}
	}
	for i := 1; i <= m; i++ {
		for j := 1; j <= n; j++ {
			if pat[i-1] == "**" {
				dp[i][j] = dp[i-1][j] || dp[i][j-1]
			} else {
				ok, _ := path.Match(pat[i-1], tar[j-1])
				if ok {
					dp[i][j] = dp[i-1][j-1]
				}
			}
		}
	}
	return dp[m][n]
}
