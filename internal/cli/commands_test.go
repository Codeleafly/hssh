package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hssh/hssh/internal/recording"
)

func TestParseRepeatableForwardFlags(t *testing.T) {
	spec := connectFlags.Merge(FlagSpec{Values: []string{"local", "remote", "dynamic"}})
	f, err := Parse([]string{
		"http://localhost:8080",
		"-L", "8001:127.0.0.1:9001",
		"-L", "8002:127.0.0.1:9002",
		"--remote=7001:127.0.0.1:3001",
		"-D", "127.0.0.1:1080",
		"-D", "127.0.0.1:1081",
	}, spec)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	locals := f.Strings("local")
	if len(locals) != 2 || locals[0] != "8001:127.0.0.1:9001" || locals[1] != "8002:127.0.0.1:9002" {
		t.Fatalf("locals = %v", locals)
	}
	if r := f.Strings("remote"); len(r) != 1 || r[0] != "7001:127.0.0.1:3001" {
		t.Fatalf("remotes = %v", r)
	}
	if d := f.Strings("dynamic"); len(d) != 2 {
		t.Fatalf("dynamics = %v", d)
	}
}

func TestParseCPSpec(t *testing.T) {
	cases := []struct {
		in     string
		target string
		path   string
		remote bool
	}{
		{"prod:etc/hosts", "prod", "etc/hosts", true},
		{"http://127.0.0.1:8080:sub/file.txt", "http://127.0.0.1:8080", "sub/file.txt", true},
		{"http://127.0.0.1:8080:/abs/file.txt", "http://127.0.0.1:8080", "/abs/file.txt", true},
		{"https://host.example:file.txt", "https://host.example", "file.txt", true},
		{"http://[::1]:8080:dir/a.txt", "http://[::1]:8080", "dir/a.txt", true},
		{"./local/dir:name", "./local/dir:name", "", false},
		{"C:\\Windows\\file.txt", "C:\\Windows\\file.txt", "", false},
		{"plain.txt", "plain.txt", "", false},
	}
	for _, tc := range cases {
		gotT, gotP, gotR := parseCPSpec(tc.in)
		if gotT != tc.target || gotP != tc.path || gotR != tc.remote {
			t.Errorf("parseCPSpec(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.in, gotT, gotP, gotR, tc.target, tc.path, tc.remote)
		}
	}
}

func TestKnownHostsConfigProfileAndReplayCLI(t *testing.T) {
	dir := t.TempDir()

	// 1. known-hosts add / list / revoke / rm
	khFile := filepath.Join(dir, "known_hosts")
	var out bytes.Buffer
	app := New(&out, &out, nil)
	if code := app.Run([]string{"known-hosts", "--file", khFile, "add", "srv:8080", "SHA256:abc"}); code != 0 {
		t.Fatalf("known-hosts add failed (%d): %s", code, out.String())
	}
	if code := app.Run([]string{"known-hosts", "--file", khFile, "revoke", "srv:8080", "SHA256:abc"}); code != 0 {
		t.Fatalf("known-hosts revoke failed (%d): %s", code, out.String())
	}
	out.Reset()
	if code := app.Run([]string{"known-hosts", "--file", khFile, "list"}); code != 0 {
		t.Fatalf("known-hosts list failed (%d): %s", code, out.String())
	}
	if !strings.Contains(out.String(), "@revoked srv:8080 SHA256:abc") {
		t.Fatalf("expected revoked entry, got: %s", out.String())
	}
	if code := app.Run([]string{"known-hosts", "--file", khFile, "rm", "srv:8080"}); code != 0 {
		t.Fatalf("known-hosts rm failed (%d): %s", code, out.String())
	}

	// 2. config list / show
	cfgFile := filepath.Join(dir, "config")
	_ = os.WriteFile(cfgFile, []byte("Host prod\n  HostName prod.local\n  Port 8443\n  TLS yes\n  StrictHostKeyChecking yes\n"), 0o600)
	out.Reset()
	if code := app.Run([]string{"config", "--file", cfgFile, "show", "prod"}); code != 0 {
		t.Fatalf("config show failed (%d): %s", code, out.String())
	}
	if !strings.Contains(out.String(), "https://prod.local:8443") || !strings.Contains(out.String(), "strict_host_key_check: yes") {
		t.Fatalf("unexpected config show output:\n%s", out.String())
	}

	// 3. profile add / list / show / rm
	profFile := filepath.Join(dir, "profiles.json")
	out.Reset()
	if code := app.Run([]string{"profile", "--file", profFile, "add", "lab", "https://lab:8443", "--strict-host-key=yes", "--desc=Lab box"}); code != 0 {
		t.Fatalf("profile add failed (%d): %s", code, out.String())
	}
	out.Reset()
	if code := app.Run([]string{"profile", "--file", profFile, "show", "lab"}); code != 0 {
		t.Fatalf("profile show failed (%d): %s", code, out.String())
	}
	if !strings.Contains(out.String(), "https://lab:8443") {
		t.Fatalf("unexpected profile show output:\n%s", out.String())
	}
	if code := app.Run([]string{"profile", "--file", profFile, "rm", "lab"}); code != 0 {
		t.Fatalf("profile rm failed (%d): %s", code, out.String())
	}

	// 4. replay-verify
	castFile := filepath.Join(dir, "sess.cast")
	rec, err := recording.Open(castFile, 80, 24, "cli test")
	if err != nil {
		t.Fatal(err)
	}
	_ = rec.WriteEvent("o", []byte("hi"))
	_ = rec.Close()
	out.Reset()
	if code := app.Run([]string{"replay-verify", castFile}); code != 0 {
		t.Fatalf("replay-verify failed (%d): %s", code, out.String())
	}
	if !strings.Contains(out.String(), "Recording OK: 1 events") {
		t.Fatalf("unexpected replay-verify output: %s", out.String())
	}
}

func TestParseStopAfterForExec(t *testing.T) {
	spec := connectFlags.Merge(FlagSpec{Values: []string{"cwd", "exec-timeout"}})
	stopWhen := func(f *Flags) bool {
		need := 2
		if f.Has("url") || f.Has("server") {
			need = 1
		}
		return len(f.Args()) >= need
	}

	// `hssh exec http://host:8080 ls -la` without `--`
	f, err := ParseStopAfter([]string{"http://host:8080", "ls", "-la", "--color=always"}, spec, stopWhen)
	if err != nil {
		t.Fatalf("ParseStopAfter failed: %v", err)
	}
	args := f.Args()
	if len(args) != 4 || args[0] != "http://host:8080" || args[1] != "ls" || args[2] != "-la" || args[3] != "--color=always" {
		t.Fatalf("unexpected args: %v", args)
	}

	// HSSH flags between <target> and <command> still parse.
	f2, err := ParseStopAfter([]string{"http://host:8080", "--cwd", "/tmp", "ls", "-la"}, spec, stopWhen)
	if err != nil {
		t.Fatalf("ParseStopAfter with --cwd failed: %v", err)
	}
	if f2.String("cwd", "") != "/tmp" {
		t.Fatalf("cwd = %q, want /tmp", f2.String("cwd", ""))
	}
	if got := f2.Args(); len(got) != 3 || got[1] != "ls" || got[2] != "-la" {
		t.Fatalf("unexpected args: %v", got)
	}

	// With --url, command is arg 0 and `-la` passes straight through.
	f3, err := ParseStopAfter([]string{"--url=http://host:8080", "ls", "-la"}, spec, stopWhen)
	if err != nil {
		t.Fatalf("ParseStopAfter with --url failed: %v", err)
	}
	if f3.String("url", "") != "http://host:8080" {
		t.Fatalf("url = %q", f3.String("url", ""))
	}
	if got := f3.Args(); len(got) != 2 || got[0] != "ls" || got[1] != "-la" {
		t.Fatalf("unexpected args: %v", got)
	}
}

func TestHTTPBaseURL(t *testing.T) {
	cases := map[string]string{
		"ws://127.0.0.1:8080":  "http://127.0.0.1:8080",
		"WS://example.com:80":  "http://example.com:80",
		"wss://example.com":    "https://example.com",
		"WSS://[::1]:8443/p":   "https://[::1]:8443/p",
		"http://127.0.0.1:80":  "http://127.0.0.1:80",
		"https://example.com":  "https://example.com",
	}
	for in, want := range cases {
		if got := httpBaseURL(in); got != want {
			t.Errorf("httpBaseURL(%q) = %q, want %q", in, got, want)
		}
	}
}
