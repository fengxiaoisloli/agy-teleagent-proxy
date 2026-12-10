package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/auth"
	"github.com/fengxiaoisloli/agy-teleagent-proxy/internal/config"
)

var (
	// ErrCommandDenied indicates a command, subcommand, or argument was rejected by the exec security policy.
	ErrCommandDenied = errors.New("tools: command denied by security policy")
	// ErrCommandLimitExceeded indicates the session reached its maximum allowed run_command invocations.
	ErrCommandLimitExceeded = errors.New("tools: run_command invocation limit exceeded")
)

const execWaitDelay = 3 * time.Second

// hardDeniedPrograms lists shells, destructive utilities, privilege escalators, and network/LOLBin tools
// that are ALWAYS blocked even if misconfigured into ExecAllowlist.
var hardDeniedPrograms = map[string]struct{}{
	"sh":          {},
	"bash":        {},
	"zsh":         {},
	"fish":        {},
	"dash":        {},
	"ash":         {},
	"ksh":         {},
	"csh":         {},
	"tcsh":        {},
	"cmd":         {},
	"cmd.exe":     {},
	"powershell":  {},
	"pwsh":        {},
	"rm":          {},
	"del":         {},
	"rmdir":       {},
	"rd":          {},
	"erase":       {},
	"format":      {},
	"diskpart":    {},
	"mkfs":        {},
	"dd":          {},
	"sudo":        {},
	"su":          {},
	"doas":        {},
	"runas":       {},
	"chmod":       {},
	"chown":       {},
	"icacls":      {},
	"takeown":     {},
	"reg":         {},
	"net":         {},
	"sc":          {},
	"curl":        {},
	"wget":        {},
	"ssh":         {},
	"scp":         {},
	"sftp":        {},
	"nc":          {},
	"ncat":        {},
	"netcat":      {},
	"telnet":      {},
	"ftp":         {},
	"rundll32":    {},
	"mshta":       {},
	"wscript":     {},
	"cscript":     {},
	"certutil":    {},
	"bitsadmin":   {},
	"msiexec":     {},
	"regsvr32":    {},
}

var blockedProgramSuffixes = []string{
	".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
	".wsf", ".wsh", ".msc", ".com", ".scr", ".hta", ".sh",
}

var allowedEnvKeys = map[string]struct{}{
	"PATH":                   {},
	"SYSTEMROOT":             {},
	"SYSTEMDRIVE":            {},
	"WINDIR":                 {},
	"PATHEXT":                {},
	"COMSPEC":                {},
	"OS":                     {},
	"NUMBER_OF_PROCESSORS":   {},
	"PROCESSOR_ARCHITECTURE": {},
	"PROGRAMFILES":           {},
	"PROGRAMFILES(X86)":      {},
	"COMMONPROGRAMFILES":     {},
	"PROGRAMDATA":            {},
	"LOCALAPPDATA":           {},
	"APPDATA":                {},
	"HOME":                   {},
	"USERPROFILE":            {},
	"HOMEDRIVE":              {},
	"HOMEPATH":               {},
	"GOPATH":                 {},
	"GOROOT":                 {},
	"GOMODCACHE":             {},
	"GOPROXY":                {},
	"GOSUMDB":                {},
	"GO111MODULE":            {},
	"CGO_ENABLED":            {},
	"CARGO_HOME":             {},
	"RUSTUP_HOME":            {},
	"JAVA_HOME":              {},
	"DOTNET_ROOT":            {},
	"TERM":                   {},
	"LANG":                   {},
	"LC_ALL":                 {},
	"LC_CTYPE":               {},
	"TZ":                     {},
	"NO_COLOR":               {},
}

var blockedEnvSubstrings = []string{
	"TOKEN",
	"SECRET",
	"KEY",
	"PASSWORD",
	"PASSWD",
	"COOKIE",
	"AUTH",
	"CREDENTIAL",
	"PRIVATE",
}

type runCommandArgs struct {
	Program    string   `json:"program"`
	Args       []string `json:"args"`
	Workdir    string   `json:"workdir"`
	TimeoutSec int      `json:"timeout_sec"`
}

type runCommandResult struct {
	Program    string   `json:"program"`
	Args       []string `json:"args,omitempty"`
	Workdir    string   `json:"workdir"`
	ExitCode   int      `json:"exit_code"`
	TimedOut   bool     `json:"timed_out"`
	Truncated  bool     `json:"truncated,omitempty"`
	DurationMs int64    `json:"duration_ms"`
	Output     string   `json:"output"`
}

func buildExecAllowlistSet(raw []string) map[string]struct{} {
	set := make(map[string]struct{}, len(raw))
	for _, entry := range raw {
		norm, err := normalizeProgramName(entry)
		if err != nil {
			continue
		}
		if isHardDeniedProgram(entry) || isHardDeniedProgram(norm) {
			continue
		}
		set[norm] = struct{}{}
	}
	return set
}

func isHardDeniedProgram(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return true
	}
	if _, denied := hardDeniedPrograms[low]; denied {
		return true
	}
	stripped := strings.TrimSuffix(low, ".exe")
	_, denied := hardDeniedPrograms[stripped]
	return denied
}

func normalizeProgramName(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: program is required", ErrCommandDenied)
	}
	if strings.ContainsAny(trimmed, "\x00\r\n") {
		return "", fmt.Errorf("%w: program contains illegal control characters", ErrCommandDenied)
	}
	if strings.ContainsAny(trimmed, `/\:`) || trimmed == "." || trimmed == ".." {
		return "", fmt.Errorf("%w: program must be a bare command name without path separators", ErrCommandDenied)
	}
	low := strings.ToLower(trimmed)
	for _, suf := range blockedProgramSuffixes {
		if strings.HasSuffix(low, suf) {
			return "", fmt.Errorf("%w: script/shell executable suffix %q is not allowed", ErrCommandDenied, suf)
		}
	}
	base := filepath.Base(low)
	if base != low || base == "." || base == ".." {
		return "", fmt.Errorf("%w: invalid program name %q", ErrCommandDenied, trimmed)
	}
	norm := strings.TrimSuffix(base, ".exe")
	if norm == "" {
		return "", fmt.Errorf("%w: invalid program name %q", ErrCommandDenied, trimmed)
	}
	return norm, nil
}

func (r *Registry) resolveCommandTimeout(requestedSec int) time.Duration {
	policyTimeout := r.execTimeout
	if policyTimeout <= 0 {
		policyTimeout = config.DefaultExecTimeout
	}
	if requestedSec <= 0 {
		return policyTimeout
	}
	req := config.ClampExecTimeout(time.Duration(requestedSec) * time.Second)
	if req > policyTimeout {
		return policyTimeout
	}
	return req
}

func (r *Registry) reserveExecSlot() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.execCount >= r.maxCommands {
		return fmt.Errorf("%w: maximum %d commands per session reached", ErrCommandLimitExceeded, r.maxCommands)
	}
	r.execCount++
	return nil
}

func formatCommandSummary(program string, args []string, relWorkdir string) string {
	var b strings.Builder
	b.WriteString(program)
	for i, a := range args {
		if i >= 6 {
			b.WriteString(" ...")
			break
		}
		b.WriteByte(' ')
		if len(a) > 48 {
			b.WriteString(a[:45])
			b.WriteString("...")
		} else {
			b.WriteString(a)
		}
	}
	if relWorkdir != "" && relWorkdir != "." {
		b.WriteString(" (workdir=")
		b.WriteString(relWorkdir)
		b.WriteByte(')')
	}
	return b.String()
}

func (r *Registry) execRunCommand(ctx context.Context, rawArgs string) (string, string, error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	var args runCommandArgs
	if err := decodeArgs(rawArgs, &args); err != nil {
		return "", "", err
	}

	rawProg := strings.TrimSpace(args.Program)
	summary := formatCommandSummary(rawProg, args.Args, args.Workdir)

	normProg, err := normalizeProgramName(rawProg)
	if err != nil {
		return "", summary, err
	}
	if isHardDeniedProgram(rawProg) || isHardDeniedProgram(normProg) {
		return "", summary, fmt.Errorf("%w: %q is permanently blocked", ErrCommandDenied, normProg)
	}
	if _, allowed := r.execAllowlist[normProg]; !allowed {
		return "", summary, fmt.Errorf("%w: %q is not in exec allowlist", ErrCommandDenied, normProg)
	}

	if err := validateSubcommand(normProg, args.Args); err != nil {
		return "", summary, err
	}

	resolvedBin, lookErr := exec.LookPath(rawProg)
	if lookErr != nil {
		if errors.Is(lookErr, exec.ErrDot) {
			return "", summary, fmt.Errorf("%w: refusing to execute %q from current directory", ErrCommandDenied, rawProg)
		}
		return "", summary, fmt.Errorf("run_command: program %q not found in PATH: %w", rawProg, lookErr)
	}
	if absBin, absErr := filepath.Abs(resolvedBin); absErr == nil {
		if realBin, evalErr := filepath.EvalSymlinks(absBin); evalErr == nil {
			absBin = realBin
		}
		if _, insideWS := relWithinRoot(r.sandbox.Root(), absBin); insideWS {
			return "", summary, fmt.Errorf("%w: refusing to execute binary located inside workspace", ErrCommandDenied)
		}
		resolvedBin = absBin
	}

	isBatch := runtime.GOOS == "windows" && (strings.HasSuffix(strings.ToLower(resolvedBin), ".cmd") || strings.HasSuffix(strings.ToLower(resolvedBin), ".bat"))
	if err := validateCommandArgs(r.sandbox, args.Args, isBatch); err != nil {
		return "", summary, err
	}

	// Resolve and verify working directory strictly inside workspace sandbox.
	physWorkdir := r.sandbox.Root()
	relWorkdir := "."
	if wd := strings.TrimSpace(args.Workdir); wd != "" && wd != "." {
		p, rel, resolveErr := r.sandbox.Resolve(wd, false)
		if resolveErr != nil {
			return "", summary, fmt.Errorf("run_command: invalid workdir %q: %w", wd, resolveErr)
		}
		info, statErr := r.sandbox.Stat(rel)
		if statErr != nil {
			return "", summary, fmt.Errorf("run_command: workdir %q: %w", rel, statErr)
		}
		if !info.IsDir() {
			return "", summary, fmt.Errorf("run_command: workdir %q is not a directory", rel)
		}
		physWorkdir = p
		relWorkdir = rel
	}
	summary = formatCommandSummary(normProg, args.Args, relWorkdir)

	// Prepare workspace-local temporary directories strictly via os.Root so child processes never write to C:\Temp.
	for _, tmpRel := range []string{".tmp/exec", ".tmp/go", ".tmp/gocache"} {
		if err := r.sandbox.MkdirAll(tmpRel, 0o755); err != nil {
			return "", summary, fmt.Errorf("run_command: prepare workspace temp dir %s: %w", tmpRel, err)
		}
	}

	if err := r.reserveExecSlot(); err != nil {
		return "", summary, err
	}

	unlock := workspaceWriteLocks.lock(r.sandbox.Root())
	defer unlock()

	if err := ctx.Err(); err != nil {
		return "", summary, err
	}

	cmdTimeout := r.resolveCommandTimeout(args.TimeoutSec)
	cmdCtx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, resolvedBin, args.Args...)
	cmd.Dir = physWorkdir
	cmd.WaitDelay = execWaitDelay
	cmd.Stdin = nil
	envFn := r.environ
	if envFn == nil {
		envFn = func() []string { return nil }
	}
	cmd.Env = buildSanitizedEnv(envFn(), r.sandbox.Root())

	outBuf := newLimitedBuffer(MaxExecOutputBytes)
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf

	start := time.Now()
	runErr := runCommandWithProcessTreeCleanup(cmdCtx, cmd)
	elapsedMs := time.Since(start).Milliseconds()

	// If the parent context itself was cancelled or timed out, propagate ctx.Err() so agentloop stops cleanly.
	if ctx.Err() != nil {
		return "", summary, ctx.Err()
	}

	timedOut := errors.Is(cmdCtx.Err(), context.DeadlineExceeded)
	exitCode := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}

	rawOutput, truncated, totalBytes := outBuf.Result()
	redactedOutput := auth.RedactSecretsForOutbound(rawOutput)
	if truncated {
		redactedOutput += fmt.Sprintf("\n...[output truncated at %d bytes; total %d bytes]", MaxExecOutputBytes, totalBytes)
	}
	if timedOut {
		if redactedOutput != "" && !strings.HasSuffix(redactedOutput, "\n") {
			redactedOutput += "\n"
		}
		redactedOutput += fmt.Sprintf("[command timed out after %s]", cmdTimeout)
	}

	res := runCommandResult{
		Program:    normProg,
		Args:       args.Args,
		Workdir:    relWorkdir,
		ExitCode:   exitCode,
		TimedOut:   timedOut,
		Truncated:  truncated,
		DurationMs: elapsedMs,
		Output:     redactedOutput,
	}
	payload, marshalErr := json.Marshal(res)
	if marshalErr != nil {
		return "", summary, fmt.Errorf("run_command: marshal result: %w", marshalErr)
	}
	return string(payload), summary, nil
}

func validateSubcommand(normProg string, args []string) error {
	switch normProg {
	case "git":
		return validateGitSubcommand(args)
	case "go":
		return validateGoSubcommand(args)
	case "npm", "pnpm", "yarn":
		return validateNodePkgSubcommand(normProg, args)
	case "npx":
		return validateNpxSubcommand(args)
	case "python", "python3":
		return validatePythonSubcommand(normProg, args)
	case "node":
		return validateNodeSubcommand(args)
	case "cargo":
		return validateCargoSubcommand(args)
	case "dotnet":
		return validateDotnetSubcommand(args)
	case "mvn":
		return validateMvnSubcommand(args)
	case "gradle":
		return validateGradleSubcommand(args)
	default:
		return nil
	}
}

func validateGitSubcommand(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: git requires a read-only subcommand (status, diff, log, show, rev-parse, branch)", ErrCommandDenied)
	}
	idx := 0
	for idx < len(args) && args[idx] == "--no-pager" {
		idx++
	}
	if idx >= len(args) {
		return fmt.Errorf("%w: git requires a read-only subcommand", ErrCommandDenied)
	}
	// Reject global git flags like -c, -C, --git-dir, --work-tree, --exec-path before the subcommand.
	if strings.HasPrefix(args[idx], "-") {
		return fmt.Errorf("%w: global git flag %q is not allowed", ErrCommandDenied, args[idx])
	}

	sub := strings.ToLower(args[idx])
	rest := args[idx+1:]
	switch sub {
	case "status", "rev-parse":
		return nil
	case "diff", "log", "show":
		for _, a := range rest {
			low := strings.ToLower(a)
			if low == "--ext-diff" || low == "--textconv" || low == "--output" || strings.HasPrefix(low, "--output=") {
				return fmt.Errorf("%w: git %s flag %q is not allowed", ErrCommandDenied, sub, a)
			}
		}
		return nil
	case "branch":
		return validateGitBranchArgs(rest)
	default:
		return fmt.Errorf("%w: git subcommand %q is not allowed (only read-only status/diff/log/show/rev-parse/branch are permitted)", ErrCommandDenied, sub)
	}
}

func validateGitBranchArgs(rest []string) error {
	hasList := false
	skipNextValue := false
	for _, a := range rest {
		if skipNextValue {
			skipNextValue = false
			continue
		}
		if a == "--" {
			return fmt.Errorf("%w: git branch positional arguments are not allowed", ErrCommandDenied)
		}
		low := strings.ToLower(a)
		if low == "--list" || a == "-l" {
			hasList = true
			continue
		}
		if strings.HasPrefix(a, "--") {
			flagName, _, _ := strings.Cut(low, "=")
			switch flagName {
			case "--delete", "--move", "--copy", "--force", "--edit-description",
				"--set-upstream-to", "--unset-upstream", "--track", "--no-track",
				"--create-reflog", "--recurse-submodules":
				return fmt.Errorf("%w: git branch mutating flag %q is not allowed", ErrCommandDenied, a)
			case "--contains", "--no-contains", "--merged", "--no-merged", "--points-at", "--sort", "--format":
				if !strings.Contains(a, "=") {
					skipNextValue = true
				}
			}
			continue
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			// Inspect short flag cluster (e.g. -D, -d, -m, -M, -fD, -c, -C, -u, -t).
			for _, ch := range a[1:] {
				switch ch {
				case 'd', 'D', 'm', 'M', 'c', 'C', 'f', 'u', 't':
					return fmt.Errorf("%w: git branch mutating flag %q is not allowed", ErrCommandDenied, a)
				}
			}
			continue
		}
		// Non-flag positional argument creates a new branch unless --list is given.
		if !hasList {
			return fmt.Errorf("%w: git branch creation/positional arg %q is not allowed", ErrCommandDenied, a)
		}
	}
	return nil
}

func validateGoSubcommand(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: go requires an allowed subcommand", ErrCommandDenied)
	}
	sub := strings.ToLower(args[0])
	switch sub {
	case "test", "vet", "build", "list", "fmt", "doc", "version", "env":
		// allowed
	case "mod":
		if len(args) < 2 || strings.ToLower(args[1]) != "verify" {
			return fmt.Errorf("%w: only 'go mod verify' is allowed under 'go mod'", ErrCommandDenied)
		}
	default:
		return fmt.Errorf("%w: go subcommand %q is not allowed", ErrCommandDenied, sub)
	}

	for _, a := range args[1:] {
		low := strings.ToLower(a)
		flagName, _, _ := strings.Cut(low, "=")
		switch flagName {
		case "-exec", "--exec", "-toolexec", "--toolexec", "-overlay", "--overlay":
			return fmt.Errorf("%w: go flag %q is not allowed", ErrCommandDenied, a)
		}
		if sub == "env" && (flagName == "-w" || flagName == "--w" || flagName == "-u" || flagName == "--u") {
			return fmt.Errorf("%w: go env mutating flag %q is not allowed", ErrCommandDenied, a)
		}
	}
	return nil
}

func validateNodePkgSubcommand(prog string, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: %s requires an allowed subcommand (test, run, --version, -v)", ErrCommandDenied, prog)
	}
	sub := strings.ToLower(args[0])
	switch sub {
	case "test", "--version", "-v":
		// allowed
	case "run":
		if len(args) < 2 || strings.HasPrefix(args[1], "-") {
			return fmt.Errorf("%w: %s run requires an explicit script name", ErrCommandDenied, prog)
		}
	default:
		return fmt.Errorf("%w: %s subcommand %q is not allowed", ErrCommandDenied, prog, sub)
	}

	for _, a := range args[1:] {
		low := strings.ToLower(a)
		flagName, _, _ := strings.Cut(low, "=")
		switch flagName {
		case "--script-shell", "--prefix", "--cwd", "--dir", "--userconfig", "--globalconfig", "-c":
			if a == "-C" || flagName != "-c" {
				return fmt.Errorf("%w: %s flag %q is not allowed", ErrCommandDenied, prog, a)
			}
		}
	}
	return nil
}

func validateNpxSubcommand(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: npx requires arguments", ErrCommandDenied)
	}
	if len(args) == 1 && (args[0] == "--version" || args[0] == "-v") {
		return nil
	}
	var target string
	for _, a := range args {
		low := strings.ToLower(a)
		flagName, _, _ := strings.Cut(low, "=")
		switch flagName {
		case "-c", "--call", "--shell":
			return fmt.Errorf("%w: npx flag %q is not allowed", ErrCommandDenied, a)
		}
		if !strings.HasPrefix(a, "-") && target == "" {
			target = a
		}
	}
	if target != "" {
		if strings.ContainsAny(target, `/\:`) {
			return fmt.Errorf("%w: npx target %q must not contain path separators", ErrCommandDenied, target)
		}
		if isHardDeniedProgram(target) {
			return fmt.Errorf("%w: npx target %q is permanently blocked", ErrCommandDenied, target)
		}
	}
	return nil
}

func validatePythonSubcommand(prog string, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: %s requires -m pytest, -m unittest, or --version", ErrCommandDenied, prog)
	}
	if len(args) == 1 && (args[0] == "--version" || args[0] == "-V") {
		return nil
	}
	if len(args) >= 2 && args[0] == "-m" {
		mod := strings.ToLower(args[1])
		if mod == "pytest" || mod == "unittest" {
			return nil
		}
		return fmt.Errorf("%w: %s -m %q is not allowed (only pytest and unittest are permitted)", ErrCommandDenied, prog, args[1])
	}
	return fmt.Errorf("%w: %s only allows '-m pytest', '-m unittest', or '--version'/-V", ErrCommandDenied, prog)
}

func validateNodeSubcommand(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: node requires --test, --check, or --version/-v", ErrCommandDenied)
	}
	first := args[0]
	if len(args) == 1 && (first == "--version" || first == "-v") {
		return nil
	}
	if first != "--test" && first != "--check" {
		return fmt.Errorf("%w: node only allows --test, --check, or --version/-v", ErrCommandDenied)
	}
	for _, a := range args[1:] {
		low := strings.ToLower(a)
		flagName, _, _ := strings.Cut(low, "=")
		switch flagName {
		case "-e", "--eval", "-p", "--print", "-r", "--require", "--import",
			"--loader", "--experimental-loader", "-i", "--interactive":
			return fmt.Errorf("%w: node flag %q is not allowed", ErrCommandDenied, a)
		}
	}
	return nil
}

func validateCargoSubcommand(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: cargo requires an allowed subcommand", ErrCommandDenied)
	}
	sub := strings.ToLower(args[0])
	switch sub {
	case "test", "check", "clippy", "fmt", "build", "doc", "--version", "-v":
		return nil
	default:
		return fmt.Errorf("%w: cargo subcommand %q is not allowed", ErrCommandDenied, sub)
	}
}

func validateDotnetSubcommand(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: dotnet requires an allowed subcommand", ErrCommandDenied)
	}
	sub := strings.ToLower(args[0])
	switch sub {
	case "test", "build", "format", "vstest", "--version", "--info":
		return nil
	default:
		return fmt.Errorf("%w: dotnet subcommand %q is not allowed", ErrCommandDenied, sub)
	}
}

func validateMvnSubcommand(args []string) error {
	for _, a := range args {
		low := strings.ToLower(a)
		if low == "deploy" || strings.HasPrefix(low, "release:") {
			return fmt.Errorf("%w: mvn goal %q is not allowed", ErrCommandDenied, a)
		}
	}
	return nil
}

func validateGradleSubcommand(args []string) error {
	for _, a := range args {
		low := strings.ToLower(a)
		if low == "publish" || strings.HasPrefix(low, "publish") || low == "uploadarchives" {
			return fmt.Errorf("%w: gradle task %q is not allowed", ErrCommandDenied, a)
		}
	}
	return nil
}

func validateCommandArgs(sb *Sandbox, args []string, isBatch bool) error {
	for _, arg := range args {
		if strings.ContainsRune(arg, '\x00') {
			return fmt.Errorf("%w: argument contains NUL byte", ErrCommandDenied)
		}
		if isBatch && strings.ContainsAny(arg, "&|<>^%!\r\n") {
			return fmt.Errorf("%w: argument contains unsafe batch shell metacharacter", ErrCommandDenied)
		}

		candidates := []string{arg}
		if _, val, hasEq := strings.Cut(arg, "="); hasEq && val != "" {
			candidates = append(candidates, val)
		}
		if !hasWindowsDrivePrefix(arg) {
			if _, afterColon, hasColon := strings.Cut(arg, ":"); hasColon && afterColon != "" {
				candidates = append(candidates, afterColon)
			}
		}

		for _, cand := range candidates {
			if err := validateArgPathCandidate(sb, cand); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateArgPathCandidate(sb *Sandbox, cand string) error {
	if cand == "" {
		return nil
	}
	slash := strings.ReplaceAll(cand, `\`, "/")

	// Reject UNC paths (\\server\share or //server/share).
	if strings.HasPrefix(slash, "//") {
		return fmt.Errorf("%w: UNC path %q is not allowed", ErrCommandDenied, cand)
	}

	// Inspect every path segment for traversal ("..") and sensitive names.
	// Note: "..." (e.g. Go's "./...") has 3 dots and is intentionally allowed.
	for _, seg := range strings.Split(slash, "/") {
		if seg == ".." {
			return fmt.Errorf("%w: path traversal segment '..' in argument %q is not allowed", ErrCommandDenied, cand)
		}
		if isSensitiveSegment(seg) {
			return fmt.Errorf("%w: argument %q touches sensitive file/dir (%w)", ErrCommandDenied, cand, ErrSensitivePath)
		}
	}

	// Reject absolute paths or Windows drive paths pointing outside the workspace.
	if hasWindowsDrivePrefix(cand) || filepath.IsAbs(cand) || strings.HasPrefix(slash, "/") {
		if sb != nil && filepath.IsAbs(cand) {
			if _, _, err := sb.Resolve(cand, false); err == nil {
				return nil
			}
		}
		return fmt.Errorf("%w: absolute path outside workspace %q is not allowed", ErrCommandDenied, cand)
	}
	return nil
}

func hasWindowsDrivePrefix(s string) bool {
	if len(s) < 2 || s[1] != ':' {
		return false
	}
	c := s[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func buildSanitizedEnv(baseEnv []string, workspaceRoot string) []string {
	execTmp := filepath.Join(workspaceRoot, ".tmp", "exec")
	goTmp := filepath.Join(workspaceRoot, ".tmp", "go")
	goCache := filepath.Join(workspaceRoot, ".tmp", "gocache")

	forcedKeys := map[string]struct{}{
		"TEMP":                {},
		"TMP":                 {},
		"TMPDIR":              {},
		"GOTMPDIR":            {},
		"GOCACHE":             {},
		"GIT_TERMINAL_PROMPT": {},
	}

	env := make([]string, 0, len(allowedEnvKeys)+len(forcedKeys))
	seen := make(map[string]struct{}, len(allowedEnvKeys))

	for _, kv := range baseEnv {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			continue
		}
		upper := strings.ToUpper(k)
		if _, forced := forcedKeys[upper]; forced {
			continue
		}
		if isBlockedEnvKey(upper) {
			continue
		}
		if _, allowed := allowedEnvKeys[upper]; !allowed {
			continue
		}
		if _, dup := seen[upper]; dup {
			continue
		}
		seen[upper] = struct{}{}
		env = append(env, k+"="+v)
	}

	env = append(env,
		"TEMP="+execTmp,
		"TMP="+execTmp,
		"TMPDIR="+execTmp,
		"GOTMPDIR="+goTmp,
		"GOCACHE="+goCache,
		"GIT_TERMINAL_PROMPT=0",
	)
	return env
}

func isBlockedEnvKey(upperKey string) bool {
	if strings.HasPrefix(upperKey, "AGY_TELEAGENT_") {
		return true
	}
	for _, sub := range blockedEnvSubstrings {
		if strings.Contains(upperKey, sub) {
			return true
		}
	}
	return false
}

// limitedBuffer is a goroutine-safe bounded output buffer that keeps up to limit bytes
// while silently draining excess writes so child processes never block on full stdout/stderr pipes.
type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	total     int
	truncated bool
}

func newLimitedBuffer(limit int) *limitedBuffer {
	return &limitedBuffer{limit: limit}
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	b.total += n
	if b.limit <= 0 {
		b.truncated = true
		return n, nil
	}
	remaining := b.limit - b.buf.Len()
	if remaining <= 0 {
		b.truncated = true
		return n, nil
	}
	if n > remaining {
		_, _ = b.buf.Write(p[:remaining])
		b.truncated = true
		return n, nil
	}
	_, _ = b.buf.Write(p)
	return n, nil
}

func (b *limitedBuffer) Result() (text string, truncated bool, totalBytes int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	raw := b.buf.String()
	if b.truncated {
		raw = truncateUTF8(raw, b.limit)
	}
	return raw, b.truncated, b.total
}
