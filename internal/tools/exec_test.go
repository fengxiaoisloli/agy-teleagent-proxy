package tools

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestModeIsolationForRunCommand(t *testing.T) {
	t.Parallel()

	root := t.TempDir()

	for _, tc := range []struct {
		mode     Mode
		wantDefs int
		allowCmd bool
	}{
		{ModeReadonly, 4, false},
		{ModeCoder, 6, false},
		{ModeExec, 7, true},
	} {
		reg, err := NewRegistry(root, tc.mode)
		if err != nil {
			t.Fatalf("NewRegistry(%s) error: %v", tc.mode, err)
		}
		defs := reg.Definitions()
		if len(defs) != tc.wantDefs {
			t.Errorf("mode %s definitions len = %d, want %d", tc.mode, len(defs), tc.wantDefs)
		}
		hasRunCmd := false
		for _, d := range defs {
			if d.Function.Name == ToolRunCommand {
				hasRunCmd = true
			}
		}
		if hasRunCmd != tc.allowCmd {
			t.Errorf("mode %s exposes run_command = %v, want %v", tc.mode, hasRunCmd, tc.allowCmd)
		}

		if !tc.allowCmd {
			_, execErr := reg.Execute(context.Background(), ToolRunCommand, `{"program":"go","args":["version"]}`)
			if !errors.Is(execErr, ErrToolNotAllowed) {
				t.Errorf("mode %s run_command err = %v, want ErrToolNotAllowed", tc.mode, execErr)
			}
		}
		_ = reg.Close()
	}
}

func TestRunCommandHardDeniedEvenWhenInAllowlist(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	denied := []string{
		"sh", "bash", "zsh", "fish",
		"cmd", "cmd.exe", "CMD.EXE",
		"powershell", "powershell.exe", "pwsh", "pwsh.exe",
		"rm", "del", "rmdir", "erase", "format", "diskpart", "mkfs", "dd",
		"sudo", "su", "chmod", "chown",
		"reg", "reg.exe", "net", "net.exe", "sc",
		"curl", "wget", "ssh", "scp", "sftp", "nc", "ncat", "telnet", "ftp",
		"rundll32", "mshta", "wscript", "cscript", "certutil",
	}

	// Deliberately force every denied program into Allowlist to prove the hard blacklist cannot be bypassed.
	reg, err := NewRegistryWithOptions(root, ModeExec, RegistryOptions{
		Exec: ExecPolicy{
			Allowlist: append(append([]string(nil), denied...), "go"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	for _, prog := range denied {
		rawArgs, _ := json.Marshal(map[string]any{
			"program": prog,
			"args":    []string{"--version"},
		})
		_, err := reg.Execute(context.Background(), ToolRunCommand, string(rawArgs))
		if !errors.Is(err, ErrCommandDenied) {
			t.Errorf("program %q err = %v, want ErrCommandDenied", prog, err)
		}
	}
}

func TestRunCommandRejectsDisallowedAndPathPrograms(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	reg, err := NewRegistryWithOptions(root, ModeExec, RegistryOptions{
		Exec: ExecPolicy{
			Allowlist: []string{"go"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	cases := []string{
		"",
		"   ",
		"git", // excluded by custom allowlist
		"echo",
		"whoami",
		"/usr/bin/go",
		`C:\Go\bin\go.exe`,
		"./go",
		"../go",
		"sub/go",
		"go.bat",
		"go.cmd",
		"go.ps1",
		"go\x00exe",
		"go\nversion",
	}

	for _, prog := range cases {
		rawArgs, _ := json.Marshal(map[string]any{
			"program": prog,
			"args":    []string{"version"},
		})
		_, err := reg.Execute(context.Background(), ToolRunCommand, string(rawArgs))
		if !errors.Is(err, ErrCommandDenied) {
			t.Errorf("program %q err = %v, want ErrCommandDenied", prog, err)
		}
	}
}

func TestRunCommandSubcommandConstraints(t *testing.T) {
	t.Parallel()

	deniedCases := []struct {
		name string
		prog string
		args []string
	}{
		// git mutating / global-flag bypasses
		{"git_no_args", "git", nil},
		{"git_commit", "git", []string{"commit", "-m", "x"}},
		{"git_push", "git", []string{"push", "origin", "main"}},
		{"git_pull", "git", []string{"pull"}},
		{"git_fetch", "git", []string{"fetch"}},
		{"git_reset", "git", []string{"reset", "--hard"}},
		{"git_clean", "git", []string{"clean", "-fd"}},
		{"git_checkout", "git", []string{"checkout", "main"}},
		{"git_switch", "git", []string{"switch", "main"}},
		{"git_rebase", "git", []string{"rebase", "main"}},
		{"git_merge", "git", []string{"merge", "main"}},
		{"git_remote", "git", []string{"remote", "-v"}},
		{"git_config", "git", []string{"config", "user.name", "evil"}},
		{"git_tag", "git", []string{"tag", "v1.0"}},
		{"git_stash", "git", []string{"stash"}},
		{"git_global_c", "git", []string{"-c", "core.sshCommand=evil", "status"}},
		{"git_global_C", "git", []string{"-C", "..", "status"}},
		{"git_branch_D", "git", []string{"branch", "-D", "feat"}},
		{"git_branch_d", "git", []string{"branch", "-d", "feat"}},
		{"git_branch_m", "git", []string{"branch", "-m", "a", "b"}},
		{"git_branch_M", "git", []string{"branch", "-M", "a", "b"}},
		{"git_branch_create", "git", []string{"branch", "new-branch"}},
		{"git_diff_ext", "git", []string{"diff", "--ext-diff"}},
		{"git_log_output", "git", []string{"log", "--output=out.txt"}},

		// go disallowed subcommands & flags
		{"go_no_args", "go", nil},
		{"go_run", "go", []string{"run", "main.go"}},
		{"go_install", "go", []string{"install", "./..."}},
		{"go_get", "go", []string{"get", "example.com/foo"}},
		{"go_generate", "go", []string{"generate", "./..."}},
		{"go_mod_tidy", "go", []string{"mod", "tidy"}},
		{"go_mod_download", "go", []string{"mod", "download"}},
		{"go_env_write", "go", []string{"env", "-w", "GOPROXY=https://evil.invalid"}},
		{"go_test_exec", "go", []string{"test", "-exec=evil", "./..."}},
		{"go_build_toolexec", "go", []string{"build", "-toolexec=evil", "./..."}},
		{"go_test_overlay", "go", []string{"test", "-overlay=x.json", "./..."}},

		// npm/pnpm/yarn disallowed subcommands & flags
		{"npm_publish", "npm", []string{"publish"}},
		{"npm_login", "npm", []string{"login"}},
		{"npm_adduser", "npm", []string{"adduser"}},
		{"npm_config", "npm", []string{"config", "list"}},
		{"npm_exec", "npm", []string{"exec", "sh"}},
		{"pnpm_dlx", "pnpm", []string{"dlx", "evil"}},
		{"yarn_install", "yarn", []string{"install"}},
		{"npm_script_shell", "npm", []string{"run", "test", "--script-shell=sh"}},

		// python/python3 arbitrary execution blocked
		{"python_c", "python", []string{"-c", "print(1)"}},
		{"python3_c", "python3", []string{"-c", "import os"}},
		{"python_http_server", "python", []string{"-m", "http.server"}},
		{"python_pip", "python3", []string{"-m", "pip", "install", "foo"}},
		{"python_script", "python", []string{"evil.py"}},

		// node arbitrary eval blocked
		{"node_e", "node", []string{"-e", "console.log(1)"}},
		{"node_eval", "node", []string{"--eval", "console.log(1)"}},
		{"node_p", "node", []string{"-p", "1+1"}},
		{"node_test_with_e", "node", []string{"--test", "-e", "1"}},
		{"node_test_require", "node", []string{"--test", "--require", "./x.js"}},
		{"node_script", "node", []string{"index.js"}},
	}

	for _, tc := range deniedCases {
		t.Run("deny_"+tc.name, func(t *testing.T) {
			if err := validateSubcommand(tc.prog, tc.args); !errors.Is(err, ErrCommandDenied) {
				t.Errorf("validateSubcommand(%q, %v) = %v, want ErrCommandDenied", tc.prog, tc.args, err)
			}
		})
	}

	allowedCases := []struct {
		name string
		prog string
		args []string
	}{
		{"git_status", "git", []string{"status", "--short"}},
		{"git_no_pager_diff", "git", []string{"--no-pager", "diff"}},
		{"git_log", "git", []string{"log", "-n", "5", "--oneline"}},
		{"git_show", "git", []string{"show", "--stat", "HEAD"}},
		{"git_rev_parse", "git", []string{"rev-parse", "--short", "HEAD"}},
		{"git_branch_list", "git", []string{"branch", "-a"}},
		{"git_branch_show_current", "git", []string{"branch", "--show-current"}},
		{"go_version", "go", []string{"version"}},
		{"go_test", "go", []string{"test", "-v", "./..."}},
		{"go_vet", "go", []string{"vet", "./..."}},
		{"go_build", "go", []string{"build", "./..."}},
		{"go_list", "go", []string{"list", "./..."}},
		{"go_fmt", "go", []string{"fmt", "./..."}},
		{"go_doc", "go", []string{"doc", "fmt.Println"}},
		{"go_env", "go", []string{"env", "GOTMPDIR"}},
		{"go_mod_verify", "go", []string{"mod", "verify"}},
		{"npm_test", "npm", []string{"test"}},
		{"npm_run_unit", "npm", []string{"run", "test:unit"}},
		{"pnpm_version", "pnpm", []string{"--version"}},
		{"yarn_v", "yarn", []string{"-v"}},
		{"python_pytest", "python", []string{"-m", "pytest", "-q"}},
		{"python3_unittest", "python3", []string{"-m", "unittest", "discover"}},
		{"python_version", "python", []string{"--version"}},
		{"node_test", "node", []string{"--test", "app.test.js"}},
		{"node_check", "node", []string{"--check", "app.js"}},
		{"node_version", "node", []string{"--version"}},
	}

	for _, tc := range allowedCases {
		t.Run("allow_"+tc.name, func(t *testing.T) {
			if err := validateSubcommand(tc.prog, tc.args); err != nil {
				t.Errorf("validateSubcommand(%q, %v) unexpectedly failed: %v", tc.prog, tc.args, err)
			}
		})
	}
}

func TestRunCommandArgTraversalAndSensitivePaths(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	sb, err := NewSandbox(root)
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()

	blockedArgs := [][]string{
		{"../outside"},
		{"sub/../../outside"},
		{`..\outside`},
		{"--file=../outside.go"},
		{".git"},
		{".git/config"},
		{"auth.json"},
		{"data/auth.json"},
		{"circuit.json"},
		{".env"},
		{".env.local"},
		{"certs/server.pem"},
		{"secrets/private.key"},
		{"ssh/id_rsa"},
		{"HEAD:auth.json"},
		{"HEAD:.env"},
		{"/etc/passwd"},
		{`C:\Windows\System32\cmd.exe`},
		{`\\server\share\file`},
		{"bad\x00arg"},
	}

	for _, args := range blockedArgs {
		if err := validateCommandArgs(sb, args, false); !errors.Is(err, ErrCommandDenied) {
			t.Errorf("validateCommandArgs(%v) = %v, want ErrCommandDenied", args, err)
		}
	}

	allowedArgs := [][]string{
		{"./..."},
		{"internal/tools"},
		{"-run=TestFoo/Sub"},
		{"HEAD~1..HEAD"},
		{"--short"},
	}
	for _, args := range allowedArgs {
		if err := validateCommandArgs(sb, args, false); err != nil {
			t.Errorf("validateCommandArgs(%v) unexpectedly failed: %v", args, err)
		}
	}
}

func TestRunCommandEnvSanitizationAndRedactionAndTempIsolation(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	// Create a minimal Go module with a test that asserts env sanitization, temp dir isolation,
	// and prints fake secrets to verify outbound redaction.
	goMod := "module example.com/exectest\n\ngo 1.24\n"
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"accountName":"alice","exp":1900000000}`))
	fakeJWT := "corp01:" + hdr + "." + pay + ".ExecSecretSig987654321"

	goTestSrc := `package exectest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInspectChildEnv(t *testing.T) {
	for _, forbidden := range []string{
		"AGY_TELEAGENT_CHANNEL_KEY",
		"AGY_TELEAGENT_DATA_DIR",
		"MY_SECRET_TOKEN",
		"OPENAI_API_KEY",
		"DB_PASSWORD",
		"SESSION_COOKIE",
		"GITHUB_AUTH",
	} {
		if v, ok := os.LookupEnv(forbidden); ok {
			t.Fatalf("forbidden env %s leaked with value %q", forbidden, v)
		}
	}
	for _, tmpVar := range []string{"TEMP", "TMP", "GOTMPDIR", "GOCACHE"} {
		v := os.Getenv(tmpVar)
		if !strings.Contains(filepath.ToSlash(v), "/.tmp/") {
			t.Fatalf("%s = %q does not point inside workspace .tmp/", tmpVar, v)
		}
	}
	fmt.Println("Authorization: Bearer sk-ChildOutputLeakSecret123456")
	fmt.Println("X-Token: ` + fakeJWT + `")
	fmt.Println("CLEAN_MARKER=ok")
}
`
	mustWriteFile(t, filepath.Join(root, "go.mod"), []byte(goMod))
	mustWriteFile(t, filepath.Join(root, "env_test.go"), []byte(goTestSrc))

	reg, err := NewRegistryWithOptions(root, ModeExec, RegistryOptions{
		Exec: ExecPolicy{
			CommandTimeout: 45 * time.Second,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	// Inject sensitive environment variables into the Registry's environ provider.
	reg.environ = func() []string {
		return append(os.Environ(),
			"AGY_TELEAGENT_CHANNEL_KEY=sk-ParentChannelKeySecret1234",
			"AGY_TELEAGENT_DATA_DIR=/should/not/leak",
			"MY_SECRET_TOKEN=super-secret-token-value",
			"OPENAI_API_KEY=sk-OpenAISecretKey123456",
			"DB_PASSWORD=top-secret-password",
			"SESSION_COOKIE=sid=secretcookie",
			"GITHUB_AUTH=ghp_secretauthvalue",
		)
	}

	rawOut, err := reg.Execute(context.Background(), ToolRunCommand, `{"program":"go","args":["test","-v","-run","TestInspectChildEnv","./..."]}`)
	if err != nil {
		t.Fatalf("run_command go test error: %v", err)
	}

	var res runCommandResult
	if err := json.Unmarshal([]byte(rawOut), &res); err != nil {
		t.Fatalf("unmarshal runCommandResult: %v (raw=%s)", err, rawOut)
	}
	if res.ExitCode != 0 || res.TimedOut {
		t.Fatalf("go test failed: exit=%d timedOut=%v output:\n%s", res.ExitCode, res.TimedOut, res.Output)
	}
	if !strings.Contains(res.Output, "CLEAN_MARKER=ok") {
		t.Errorf("expected CLEAN_MARKER=ok in output:\n%s", res.Output)
	}
	for _, secret := range []string{"sk-ChildOutputLeakSecret123456", "ExecSecretSig987654321"} {
		if strings.Contains(res.Output, secret) {
			t.Errorf("run_command output leaked secret %q:\n%s", secret, res.Output)
		}
	}
}

func TestRunCommandGitStatusAndWorkdirValidation(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "sub", "hello.txt"), []byte("hi\n"))

	reg, err := NewRegistry(root, ModeExec)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	// Invalid workdir cases must be rejected.
	for _, badWD := range []string{"../outside", ".git", "sub/hello.txt", "does_not_exist"} {
		rawArgs, _ := json.Marshal(map[string]any{
			"program": "go",
			"args":    []string{"version"},
			"workdir": badWD,
		})
		if _, err := reg.Execute(context.Background(), ToolRunCommand, string(rawArgs)); err == nil {
			t.Errorf("workdir %q unexpectedly succeeded", badWD)
		}
	}

	// Valid subdirectory workdir succeeds.
	rawOut, err := reg.Execute(context.Background(), ToolRunCommand, `{"program":"go","args":["version"],"workdir":"sub"}`)
	if err != nil {
		t.Fatalf("go version in sub workdir failed: %v", err)
	}
	var res runCommandResult
	if err := json.Unmarshal([]byte(rawOut), &res); err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || res.Workdir != "sub" || !strings.Contains(res.Output, "go version") {
		t.Fatalf("unexpected go version result: %+v", res)
	}

	// If git is installed, verify read-only git status is allowed while git push/commit are denied.
	if _, lookErr := exec.LookPath("git"); lookErr == nil {
		// Initialize a temporary repo directly via os/exec outside the sandbox tool so git status runs cleanly.
		initCmd := exec.Command("git", "init")
		initCmd.Dir = root
		if initOut, initErr := initCmd.CombinedOutput(); initErr == nil {
			gitOut, err := reg.Execute(context.Background(), ToolRunCommand, `{"program":"git","args":["status","--short","-uall"]}`)
			if err != nil {
				t.Fatalf("git status failed: %v", err)
			}
			var gitRes runCommandResult
			if err := json.Unmarshal([]byte(gitOut), &gitRes); err != nil {
				t.Fatal(err)
			}
			if gitRes.ExitCode != 0 || !strings.Contains(gitRes.Output, "hello.txt") {
				t.Errorf("unexpected git status result: %+v", gitRes)
			}
		} else {
			t.Logf("skipping git init subcheck: %v (%s)", initErr, strings.TrimSpace(string(initOut)))
		}
	}
}

func TestRunCommandTimeoutAndCommandLimitAndTruncation(t *testing.T) {
	t.Parallel()

	t.Run("per-command timeout terminates hanging test and reports timed_out=true", func(t *testing.T) {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, "go.mod"), []byte("module example.com/slowtest\n\ngo 1.24\n"))
		mustWriteFile(t, filepath.Join(root, "slow_test.go"), []byte(`package slowtest

import (
	"testing"
	"time"
)

func TestFast(t *testing.T) {}

func TestHang(t *testing.T) {
	time.Sleep(15 * time.Second)
}
`))

		// Warm build cache inside workspace .tmp/gocache using a generous timeout first.
		warmReg, err := NewRegistryWithOptions(root, ModeExec, RegistryOptions{
			Exec: ExecPolicy{CommandTimeout: 45 * time.Second},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := warmReg.Execute(context.Background(), ToolRunCommand, `{"program":"go","args":["test","-run","TestFast","./..."]}`); err != nil {
			warmReg.Close()
			t.Fatalf("warm go test failed: %v", err)
		}
		_ = warmReg.Close()

		// Now run the hanging test with a short command timeout.
		timeoutReg, err := NewRegistryWithOptions(root, ModeExec, RegistryOptions{
			Exec: ExecPolicy{CommandTimeout: 800 * time.Millisecond},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer timeoutReg.Close()

		start := time.Now()
		rawOut, err := timeoutReg.Execute(context.Background(), ToolRunCommand, `{"program":"go","args":["test","-run","TestHang","./..."]}`)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("timed-out command returned unexpected Go error: %v", err)
		}
		var res runCommandResult
		if err := json.Unmarshal([]byte(rawOut), &res); err != nil {
			t.Fatalf("unmarshal timeout result: %v", err)
		}
		if !res.TimedOut || res.ExitCode == 0 {
			t.Fatalf("expected timed_out=true and non-zero exit_code, got %+v", res)
		}
		if elapsed > 10*time.Second {
			t.Fatalf("command timeout took too long: %v", elapsed)
		}
	})

	t.Run("max commands per session is enforced", func(t *testing.T) {
		root := t.TempDir()
		reg, err := NewRegistryWithOptions(root, ModeExec, RegistryOptions{
			Exec: ExecPolicy{MaxCommands: 2},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer reg.Close()

		for i := 1; i <= 2; i++ {
			if _, err := reg.Execute(context.Background(), ToolRunCommand, `{"program":"go","args":["version"]}`); err != nil {
				t.Fatalf("call %d failed unexpectedly: %v", i, err)
			}
		}
		if _, err := reg.Execute(context.Background(), ToolRunCommand, `{"program":"go","args":["version"]}`); !errors.Is(err, ErrCommandLimitExceeded) {
			t.Fatalf("3rd call err = %v, want ErrCommandLimitExceeded", err)
		}
	})

	t.Run("limitedBuffer caps output at 32 KiB", func(t *testing.T) {
		buf := newLimitedBuffer(MaxExecOutputBytes)
		chunk := strings.Repeat("a", 4096)
		for i := 0; i < 20; i++ {
			n, err := buf.Write([]byte(chunk))
			if err != nil || n != len(chunk) {
				t.Fatalf("Write returned (%d, %v), want (%d, nil)", n, err, len(chunk))
			}
		}
		text, truncated, total := buf.Result()
		if !truncated || len(text) != MaxExecOutputBytes || total != 20*4096 {
			t.Fatalf("limitedBuffer = (len=%d, trunc=%v, total=%d), want (%d, true, %d)", len(text), truncated, total, MaxExecOutputBytes, 20*4096)
		}
	})
}
