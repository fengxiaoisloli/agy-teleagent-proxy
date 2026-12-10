package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func mustWriteFile(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSandboxPathTraversalAndPrefixBoundary(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	repo := filepath.Join(base, "repo")
	repo2 := filepath.Join(base, "repo2")
	mustWriteFile(t, filepath.Join(repo, "ok.txt"), []byte("hello"))
	mustWriteFile(t, filepath.Join(repo2, "secret.txt"), []byte("nope"))

	sb, err := NewSandbox(repo)
	if err != nil {
		t.Fatalf("NewSandbox error: %v", err)
	}
	defer sb.Close()

	// Valid relative and absolute paths inside workspace.
	if _, rel, err := sb.Resolve("ok.txt", false); err != nil || rel != "ok.txt" {
		t.Fatalf("Resolve(ok.txt) = (%q, %v), want (ok.txt, nil)", rel, err)
	}
	if _, rel, err := sb.Resolve(filepath.Join(repo, "ok.txt"), false); err != nil || rel != "ok.txt" {
		t.Fatalf("Resolve(abs ok.txt) = (%q, %v), want (ok.txt, nil)", rel, err)
	}
	// Non-existent nested write path inside workspace is permitted.
	if _, rel, err := sb.Resolve("a/b/new.go", true); err != nil || rel != "a/b/new.go" {
		t.Fatalf("Resolve(a/b/new.go) = (%q, %v), want (a/b/new.go, nil)", rel, err)
	}

	// Path traversal attacks and sibling prefix bypass attempts must fail.
	badPaths := []string{
		"",
		"   ",
		"ok\x00.txt",
		"../repo2/secret.txt",
		"sub/../../repo2/secret.txt",
		filepath.Join(repo2, "secret.txt"),
		filepath.Join(repo2, "newfile.txt"),
		filepath.Join(base, "outside.txt"),
	}
	for _, bp := range badPaths {
		if _, _, err := sb.Resolve(bp, false); err == nil {
			t.Errorf("Resolve(%q, read) unexpectedly succeeded", bp)
		}
		if _, _, err := sb.Resolve(bp, true); err == nil {
			t.Errorf("Resolve(%q, write) unexpectedly succeeded", bp)
		}
	}
}

func TestSandboxSensitivePathsBlocked(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	sensitiveCases := []string{
		".git",
		".git/config",
		".git/HEAD",
		"nested/.git/config",
		".env",
		".env.local",
		"config/.env.production",
		"auth.json",
		"data/auth.json",
		"circuit.json",
		"token.json",
		"certs/server.pem",
		"certs/private.key",
		"ssh/id_rsa",
		"ssh/id_rsa.pub",
		"ssh/id_rsa_work",
	}

	for _, rel := range sensitiveCases {
		if rel != ".git" {
			mustWriteFile(t, filepath.Join(root, filepath.FromSlash(rel)), []byte("secret"))
		}
	}

	sb, err := NewSandbox(root)
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()

	for _, rel := range sensitiveCases {
		if _, _, err := sb.Resolve(rel, false); !errors.Is(err, ErrSensitivePath) {
			t.Errorf("Resolve(%q, read) err = %v, want ErrSensitivePath", rel, err)
		}
		if _, _, err := sb.Resolve(rel, true); !errors.Is(err, ErrSensitivePath) {
			t.Errorf("Resolve(%q, write) err = %v, want ErrSensitivePath", rel, err)
		}
	}
}

func TestSandboxSymlinkEscapeBlocked(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	root := filepath.Join(base, "workspace")
	outside := filepath.Join(base, "outside")
	mustWriteFile(t, filepath.Join(root, "inside.txt"), []byte("ok"))
	mustWriteFile(t, filepath.Join(root, ".env"), []byte("SECRET=1"))
	mustWriteFile(t, filepath.Join(outside, "leak.txt"), []byte("external"))

	sb, err := NewSandbox(root)
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()

	// Verify logical containment logic unconditionally (even on unprivileged Windows).
	t.Run("logical_containment", func(t *testing.T) {
		if _, ok := relWithinRoot(sb.Root(), filepath.Join(outside, "leak.txt")); ok {
			t.Fatalf("relWithinRoot unexpectedly accepted external path")
		}
		if _, ok := relWithinRoot(sb.Root(), sb.Root()+"2"); ok {
			t.Fatalf("relWithinRoot unexpectedly accepted sibling prefix directory")
		}
	})

	// On Windows, NTFS directory junctions require no elevated privilege and are resolved by EvalSymlinks.
	if runtime.GOOS == "windows" {
		t.Run("windows_junction", func(t *testing.T) {
			juncDir := filepath.Join(root, "escape_junction")
			cmd := exec.Command("cmd", "/C", "mklink", "/J", juncDir, outside)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Skipf("mklink /J unavailable: %v (%s)", err, strings.TrimSpace(string(out)))
			}
			if _, _, err := sb.Resolve("escape_junction/leak.txt", false); !errors.Is(err, ErrPathOutsideWorkspace) {
				t.Errorf("junction read err = %v, want ErrPathOutsideWorkspace", err)
			}
			if _, _, err := sb.Resolve("escape_junction/new_escape.txt", true); !errors.Is(err, ErrPathOutsideWorkspace) {
				t.Errorf("junction write err = %v, want ErrPathOutsideWorkspace", err)
			}
		})
	}

	// Attempt real OS symlinks (file symlink, directory symlink, internal sensitive symlink, dangling symlink).
	t.Run("os_symlink", func(t *testing.T) {
		fileLink := filepath.Join(root, "escape_file.txt")
		if err := os.Symlink(filepath.Join(outside, "leak.txt"), fileLink); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("skipping privileged OS symlink subtest on unprivileged Windows: %v", err)
			}
			t.Fatalf("create file symlink: %v", err)
		}

		dirLink := filepath.Join(root, "escape_dir")
		if err := os.Symlink(outside, dirLink); err != nil {
			t.Fatalf("create dir symlink: %v", err)
		}

		sensLink := filepath.Join(root, "env_alias.txt")
		if err := os.Symlink(filepath.Join(root, ".env"), sensLink); err != nil {
			t.Fatalf("create sensitive symlink: %v", err)
		}

		danglingLink := filepath.Join(root, "dangling.txt")
		if err := os.Symlink(filepath.Join(outside, "future.txt"), danglingLink); err != nil {
			t.Fatalf("create dangling symlink: %v", err)
		}

		if _, _, err := sb.Resolve("escape_file.txt", false); !errors.Is(err, ErrPathOutsideWorkspace) {
			t.Errorf("file symlink read err = %v, want ErrPathOutsideWorkspace", err)
		}
		if _, _, err := sb.Resolve("escape_file.txt", true); !errors.Is(err, ErrPathOutsideWorkspace) {
			t.Errorf("file symlink write err = %v, want ErrPathOutsideWorkspace", err)
		}
		if _, _, err := sb.Resolve("escape_dir/leak.txt", false); !errors.Is(err, ErrPathOutsideWorkspace) {
			t.Errorf("dir symlink read err = %v, want ErrPathOutsideWorkspace", err)
		}
		if _, _, err := sb.Resolve("escape_dir/new_escape.txt", true); !errors.Is(err, ErrPathOutsideWorkspace) {
			t.Errorf("dir symlink write new file err = %v, want ErrPathOutsideWorkspace", err)
		}
		if _, _, err := sb.Resolve("env_alias.txt", false); !errors.Is(err, ErrSensitivePath) {
			t.Errorf("symlink to .env err = %v, want ErrSensitivePath", err)
		}
		if _, _, err := sb.Resolve("dangling.txt", true); !errors.Is(err, ErrPathOutsideWorkspace) {
			t.Errorf("dangling symlink write err = %v, want ErrPathOutsideWorkspace", err)
		}
	})
}

func TestReadListGlobGrepTools(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	var manyLines strings.Builder
	for i := 1; i <= 450; i++ {
		fmt.Fprintf(&manyLines, "line-%03d alpha beta\n", i)
	}
	mustWriteFile(t, filepath.Join(root, "big.txt"), []byte(manyLines.String()))
	mustWriteFile(t, filepath.Join(root, "bin.dat"), []byte{0x89, 0x50, 0x4E, 0x47, 0x00, 0x01, 0x02})
	mustWriteFile(t, filepath.Join(root, "pkg", "a.go"), []byte("package pkg\nfunc Hello() string { return \"world\" }\n"))
	mustWriteFile(t, filepath.Join(root, "pkg", "sub", "b.go"), []byte("package sub\n// TODO: check [literal]\nfunc Helper() {}\n"))
	mustWriteFile(t, filepath.Join(root, "docs", "readme.md"), []byte("# Title\nHello world\n"))
	// Directories/files that must be skipped automatically.
	mustWriteFile(t, filepath.Join(root, ".git", "config"), []byte("Hello hidden"))
	mustWriteFile(t, filepath.Join(root, "node_modules", "x", "index.js"), []byte("Hello nm"))
	mustWriteFile(t, filepath.Join(root, ".tmp", "scratch.go"), []byte("Hello tmp"))
	mustWriteFile(t, filepath.Join(root, ".env"), []byte("Hello=secret"))

	reg, err := NewRegistry(root, ModeReadonly)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()
	if defs := reg.Definitions(); len(defs) != 4 {
		t.Fatalf("ModeReadonly definitions len = %d, want 4", len(defs))
	}

	ctx := context.Background()

	// 1. read_file with line range.
	out, err := reg.Execute(ctx, ToolReadFile, `{"path":"big.txt","start_line":10,"end_line":12}`)
	if err != nil {
		t.Fatalf("read_file range error: %v", err)
	}
	if !strings.Contains(out, "10: line-010") || !strings.Contains(out, "12: line-012") || strings.Contains(out, "13: line-013") {
		t.Errorf("unexpected read_file range output:\n%s", out)
	}

	// 2. read_file line truncation at 400 lines.
	out, err = reg.Execute(ctx, ToolReadFile, `{"path":"big.txt"}`)
	if err != nil {
		t.Fatalf("read_file truncation error: %v", err)
	}
	if !strings.Contains(out, "[truncated:") || !strings.Contains(out, "start_line=401") {
		t.Errorf("expected truncation hint at line 401, got:\n%s", out[max(0, len(out)-200):])
	}

	// 3. read_file refuses binary file.
	if _, err := reg.Execute(ctx, ToolReadFile, `{"path":"bin.dat"}`); err == nil || !strings.Contains(err.Error(), "binary") {
		t.Errorf("read_file binary err = %v, want binary refusal", err)
	}

	// 4. list_dir skips .git and .env, shows dirs and file byte sizes.
	out, err = reg.Execute(ctx, ToolListDir, `{"path":"."}`)
	if err != nil {
		t.Fatalf("list_dir error: %v", err)
	}
	if strings.Contains(out, ".git") || strings.Contains(out, ".env") {
		t.Errorf("list_dir leaked sensitive entry:\n%s", out)
	}
	if !strings.Contains(out, "[dir]  pkg/") || !strings.Contains(out, "[file] big.txt (") {
		t.Errorf("list_dir missing expected entries:\n%s", out)
	}

	// 5. glob with ** recursive pattern skips .git, node_modules, .tmp.
	out, err = reg.Execute(ctx, ToolGlob, `{"pattern":"**/*.go"}`)
	if err != nil {
		t.Fatalf("glob error: %v", err)
	}
	if !strings.Contains(out, "pkg/a.go") || !strings.Contains(out, "pkg/sub/b.go") {
		t.Errorf("glob missing expected go files:\n%s", out)
	}
	if strings.Contains(out, ".tmp") || strings.Contains(out, "node_modules") || strings.Contains(out, ".git") {
		t.Errorf("glob leaked skipped dir:\n%s", out)
	}

	// 6. grep regex + include filter + fixed_string.
	out, err = reg.Execute(ctx, ToolGrep, `{"pattern":"Hello","include":"*.go"}`)
	if err != nil {
		t.Fatalf("grep regex error: %v", err)
	}
	if !strings.Contains(out, "pkg/a.go:2:") || strings.Contains(out, "readme.md") || strings.Contains(out, ".git") || strings.Contains(out, ".env") {
		t.Errorf("unexpected grep include output:\n%s", out)
	}

	out, err = reg.Execute(ctx, ToolGrep, `{"pattern":"[literal]","fixed_string":true,"path":"pkg/sub"}`)
	if err != nil {
		t.Fatalf("grep fixed_string error: %v", err)
	}
	if !strings.Contains(out, "pkg/sub/b.go:2:") {
		t.Errorf("fixed_string grep missed match:\n%s", out)
	}
}

func TestReadonlyHardRejectsWriteAndEdit(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "a.txt"), []byte("original"))

	reg, err := NewRegistry(root, ModeReadonly)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	ctx := context.Background()
	if _, err := reg.Execute(ctx, ToolWriteFile, `{"path":"b.txt","content":"hack"}`); !errors.Is(err, ErrToolNotAllowed) {
		t.Fatalf("readonly write_file err = %v, want ErrToolNotAllowed", err)
	}
	if _, err := reg.Execute(ctx, ToolEditFile, `{"path":"a.txt","target":"original","replacement":"hacked"}`); !errors.Is(err, ErrToolNotAllowed) {
		t.Fatalf("readonly edit_file err = %v, want ErrToolNotAllowed", err)
	}

	if _, err := os.Stat(filepath.Join(root, "b.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("readonly mode unexpectedly created b.txt")
	}
	got, _ := os.ReadFile(filepath.Join(root, "a.txt"))
	if string(got) != "original" {
		t.Fatalf("readonly mode unexpectedly modified a.txt: %q", string(got))
	}
	if mods := reg.ModifiedFiles(); len(mods) != 0 {
		t.Fatalf("readonly ModifiedFiles = %v, want empty", mods)
	}
}

func TestCoderWriteAndEditFile(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	reg, err := NewRegistry(root, ModeCoder)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()
	if defs := reg.Definitions(); len(defs) != 6 {
		t.Fatalf("ModeCoder definitions len = %d, want 6", len(defs))
	}

	ctx := context.Background()

	// 1. write_file creates nested parent dirs atomically.
	writeArgs, _ := json.Marshal(map[string]any{
		"path":    "nested/dir/hello.txt",
		"content": "foo bar\nfoo baz\n",
	})
	if _, err := reg.Execute(ctx, ToolWriteFile, string(writeArgs)); err != nil {
		t.Fatalf("write_file error: %v", err)
	}

	// 2. write_file with overwrite=false refuses existing file.
	noOverwriteArgs, _ := json.Marshal(map[string]any{
		"path":      "nested/dir/hello.txt",
		"content":   "nope",
		"overwrite": false,
	})
	if _, err := reg.Execute(ctx, ToolWriteFile, string(noOverwriteArgs)); err == nil || !strings.Contains(err.Error(), "overwrite=false") {
		t.Fatalf("write_file overwrite=false err = %v, want refusal", err)
	}

	// 3. edit_file rejects 0 matches.
	if _, err := reg.Execute(ctx, ToolEditFile, `{"path":"nested/dir/hello.txt","target":"missing","replacement":"x"}`); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("edit_file 0-match err = %v, want not found", err)
	}

	// 4. edit_file rejects ambiguous multiple matches when replace_all=false.
	if _, err := reg.Execute(ctx, ToolEditFile, `{"path":"nested/dir/hello.txt","target":"foo","replacement":"qux"}`); err == nil || !strings.Contains(err.Error(), "matched 2 times") {
		t.Fatalf("edit_file multi-match err = %v, want ambiguity error", err)
	}

	// 5. edit_file succeeds with unique context.
	if _, err := reg.Execute(ctx, ToolEditFile, `{"path":"nested/dir/hello.txt","target":"foo bar","replacement":"one bar"}`); err != nil {
		t.Fatalf("edit_file unique match error: %v", err)
	}

	// 6. edit_file succeeds with replace_all=true.
	if _, err := reg.Execute(ctx, ToolWriteFile, `{"path":"multi.txt","content":"a=1\na=1\n"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Execute(ctx, ToolEditFile, `{"path":"multi.txt","target":"a=1","replacement":"a=2","replace_all":true}`); err != nil {
		t.Fatalf("edit_file replace_all error: %v", err)
	}

	gotHello, _ := os.ReadFile(filepath.Join(root, "nested", "dir", "hello.txt"))
	if string(gotHello) != "one bar\nfoo baz\n" {
		t.Errorf("hello.txt = %q", string(gotHello))
	}
	gotMulti, _ := os.ReadFile(filepath.Join(root, "multi.txt"))
	if string(gotMulti) != "a=2\na=2\n" {
		t.Errorf("multi.txt = %q", string(gotMulti))
	}

	mods := reg.ModifiedFiles()
	wantMods := []string{"multi.txt", "nested/dir/hello.txt"}
	if strings.Join(mods, ",") != strings.Join(wantMods, ",") {
		t.Errorf("ModifiedFiles = %v, want %v", mods, wantMods)
	}
}

func TestValidateWorkspaceAllowed(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	allowedRoot := filepath.Join(base, "allowed")
	allowedSub := filepath.Join(allowedRoot, "sub", "proj")
	siblingPrefix := filepath.Join(base, "allowed2")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{allowedRoot, allowedSub, siblingPrefix, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Empty allowlist preserves backward-compatible single-machine mode.
	if err := ValidateWorkspaceAllowed(outside, nil); err != nil {
		t.Fatalf("empty allowlist rejected valid dir: %v", err)
	}

	allow := []string{allowedRoot}
	if err := ValidateWorkspaceAllowed(allowedRoot, allow); err != nil {
		t.Fatalf("allowed root itself rejected: %v", err)
	}
	if err := ValidateWorkspaceAllowed(allowedSub, allow); err != nil {
		t.Fatalf("allowed subdirectory rejected: %v", err)
	}
	if err := ValidateWorkspaceAllowed(siblingPrefix, allow); !errors.Is(err, ErrWorkspaceNotAllowed) {
		t.Fatalf("sibling prefix err = %v, want ErrWorkspaceNotAllowed", err)
	}
	if err := ValidateWorkspaceAllowed(outside, allow); !errors.Is(err, ErrWorkspaceNotAllowed) {
		t.Fatalf("outside dir err = %v, want ErrWorkspaceNotAllowed", err)
	}

	// Junction inside allowedRoot pointing outside must be rejected after link expansion.
	if runtime.GOOS == "windows" {
		t.Run("windows_junction_escape", func(t *testing.T) {
			junc := filepath.Join(allowedRoot, "junc_out")
			cmd := exec.Command("cmd", "/C", "mklink", "/J", junc, outside)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Skipf("mklink /J unavailable: %v (%s)", err, strings.TrimSpace(string(out)))
			}
			if err := ValidateWorkspaceAllowed(junc, allow); !errors.Is(err, ErrWorkspaceNotAllowed) {
				t.Fatalf("junction workspace err = %v, want ErrWorkspaceNotAllowed", err)
			}
		})
	}

	// POSIX / privileged Windows symlink inside allowedRoot pointing outside must be rejected.
	t.Run("os_symlink_escape", func(t *testing.T) {
		sym := filepath.Join(allowedRoot, "sym_out")
		if err := os.Symlink(outside, sym); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("skipping privileged OS symlink subtest on unprivileged Windows: %v", err)
			}
			t.Fatalf("create symlink: %v", err)
		}
		if err := ValidateWorkspaceAllowed(sym, allow); !errors.Is(err, ErrWorkspaceNotAllowed) {
			t.Fatalf("symlink workspace err = %v, want ErrWorkspaceNotAllowed", err)
		}
	})
}

func TestSandboxOSRootTOCTOUAndDeepCreate(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	root := filepath.Join(base, "workspace")
	outside := filepath.Join(base, "outside")
	mustWriteFile(t, filepath.Join(root, "swapdir", "legit.txt"), []byte("inside"))
	mustWriteFile(t, filepath.Join(outside, "secret.txt"), []byte("outside-secret"))

	sb, err := NewSandbox(root)
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()

	// Deep nested directory creation + write strictly via os.Root.
	if err := sb.WriteFile("deep/a/b/c/note.txt", []byte("nested-ok"), 0o644, true); err != nil {
		t.Fatalf("deep WriteFile failed: %v", err)
	}
	got, _, err := sb.ReadAll("deep/a/b/c/note.txt")
	if err != nil || string(got) != "nested-ok" {
		t.Fatalf("deep ReadAll = (%q, %v), want (nested-ok, nil)", string(got), err)
	}

	// Simulate a TOCTOU swap: Resolve succeeded before the directory was swapped for an escaping link.
	if _, rel, err := sb.Resolve("swapdir/legit.txt", false); err != nil || rel != "swapdir/legit.txt" {
		t.Fatalf("initial Resolve failed: rel=%q err=%v", rel, err)
	}

	swapPath := filepath.Join(root, "swapdir")
	if err := os.RemoveAll(swapPath); err != nil {
		t.Fatal(err)
	}

	linkCreated := false
	if runtime.GOOS == "windows" {
		cmd := exec.Command("cmd", "/C", "mklink", "/J", swapPath, outside)
		if err := cmd.Run(); err == nil {
			linkCreated = true
		}
	}
	if !linkCreated {
		if err := os.Symlink(outside, swapPath); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("neither junction nor symlink available: %v", err)
			}
			t.Fatalf("create swap symlink: %v", err)
		}
	}

	// Even bypassing Resolve and calling os.Root-backed methods directly with previously-validated rel paths,
	// os.Root + Lstat must reject both reads and writes targeting the swapped link.
	if f, err := sb.OpenRead("swapdir/secret.txt"); err == nil {
		_ = f.Close()
		t.Fatal("os.Root OpenRead unexpectedly traversed swapped escaping link")
	} else if !errors.Is(err, ErrPathOutsideWorkspace) {
		t.Errorf("os.Root OpenRead err = %v, want ErrPathOutsideWorkspace", err)
	}

	if err := sb.WriteFile("swapdir/pwned.txt", []byte("escaped"), 0o644, true); !errors.Is(err, ErrPathOutsideWorkspace) {
		t.Fatalf("os.Root WriteFile err = %v, want ErrPathOutsideWorkspace", err)
	}
	if _, statErr := os.Stat(filepath.Join(outside, "pwned.txt")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("escaped write created file outside workspace")
	}
}

func TestConcurrentEditProtectionAndConflict(t *testing.T) {
	t.Parallel()

	t.Run("stale snapshot edit returns ErrEditConflict and preserves earlier write", func(t *testing.T) {
		root := t.TempDir()
		initial := "section1=alpha\nsection2=beta\nsection3=gamma\n"
		mustWriteFile(t, filepath.Join(root, "shared.txt"), []byte(initial))

		reg1, err := NewRegistry(root, ModeCoder)
		if err != nil {
			t.Fatal(err)
		}
		defer reg1.Close()

		reg2, err := NewRegistry(root, ModeCoder)
		if err != nil {
			t.Fatal(err)
		}
		defer reg2.Close()

		ctx := context.Background()
		// Both sessions read the same initial snapshot.
		if _, err := reg1.Execute(ctx, ToolReadFile, `{"path":"shared.txt"}`); err != nil {
			t.Fatalf("reg1 read_file: %v", err)
		}
		if _, err := reg2.Execute(ctx, ToolReadFile, `{"path":"shared.txt"}`); err != nil {
			t.Fatalf("reg2 read_file: %v", err)
		}

		// Session 1 edits section1 successfully.
		if _, err := reg1.Execute(ctx, ToolEditFile, `{"path":"shared.txt","target":"section1=alpha","replacement":"section1=ALPHA"}`); err != nil {
			t.Fatalf("reg1 edit_file: %v", err)
		}

		// Session 2 tries to edit section2 based on stale snapshot -> must get ErrEditConflict.
		if _, err := reg2.Execute(ctx, ToolEditFile, `{"path":"shared.txt","target":"section2=beta","replacement":"section2=BETA"}`); !errors.Is(err, ErrEditConflict) {
			t.Fatalf("reg2 stale edit err = %v, want ErrEditConflict", err)
		}

		// Disk still has session 1's edit intact.
		got, _ := os.ReadFile(filepath.Join(root, "shared.txt"))
		if !strings.Contains(string(got), "section1=ALPHA") || !strings.Contains(string(got), "section2=beta") {
			t.Fatalf("unexpected disk state after conflict: %q", string(got))
		}

		// After re-reading the latest file, session 2's edit succeeds and both edits are preserved.
		if _, err := reg2.Execute(ctx, ToolReadFile, `{"path":"shared.txt"}`); err != nil {
			t.Fatalf("reg2 re-read: %v", err)
		}
		if _, err := reg2.Execute(ctx, ToolEditFile, `{"path":"shared.txt","target":"section2=beta","replacement":"section2=BETA"}`); err != nil {
			t.Fatalf("reg2 edit after re-read: %v", err)
		}
		finalBytes, _ := os.ReadFile(filepath.Join(root, "shared.txt"))
		if string(finalBytes) != "section1=ALPHA\nsection2=BETA\nsection3=gamma\n" {
			t.Fatalf("final file = %q, want both edits preserved", string(finalBytes))
		}
	})

	t.Run("partial line range read still hashes full file for conflict check", func(t *testing.T) {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, "lines.txt"), []byte("L1\nL2\nL3\nL4\nL5\n"))

		reg, err := NewRegistry(root, ModeCoder)
		if err != nil {
			t.Fatal(err)
		}
		defer reg.Close()

		ctx := context.Background()
		if _, err := reg.Execute(ctx, ToolReadFile, `{"path":"lines.txt","start_line":1,"end_line":2}`); err != nil {
			t.Fatalf("partial read_file: %v", err)
		}
		// External process edits line 5 (outside lines 1-2).
		mustWriteFile(t, filepath.Join(root, "lines.txt"), []byte("L1\nL2\nL3\nL4\nL5-external\n"))

		if _, err := reg.Execute(ctx, ToolEditFile, `{"path":"lines.txt","target":"L1","replacement":"L1-new"}`); !errors.Is(err, ErrEditConflict) {
			t.Fatalf("edit after external tail change err = %v, want ErrEditConflict", err)
		}
	})

	t.Run("parallel independent registries editing distinct sections keep all edits or report conflict", func(t *testing.T) {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, "parallel.txt"), []byte("partA=0\npartB=0\n"))

		regA, err := NewRegistry(root, ModeCoder)
		if err != nil {
			t.Fatal(err)
		}
		defer regA.Close()

		regB, err := NewRegistry(root, ModeCoder)
		if err != nil {
			t.Fatal(err)
		}
		defer regB.Close()

		ctx := context.Background()
		start := make(chan struct{})
		var wg sync.WaitGroup
		var errA, errB error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, errA = regA.Execute(ctx, ToolEditFile, `{"path":"parallel.txt","target":"partA=0","replacement":"partA=1"}`)
		}()
		go func() {
			defer wg.Done()
			<-start
			_, errB = regB.Execute(ctx, ToolEditFile, `{"path":"parallel.txt","target":"partB=0","replacement":"partB=1"}`)
		}()
		close(start)
		wg.Wait()

		if errA != nil || errB != nil {
			t.Fatalf("serialized direct edits failed: errA=%v errB=%v", errA, errB)
		}
		got, _ := os.ReadFile(filepath.Join(root, "parallel.txt"))
		if string(got) != "partA=1\npartB=1\n" {
			t.Fatalf("parallel.txt = %q, want both partA=1 and partB=1 preserved", string(got))
		}
	})
}
