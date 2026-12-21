package cli

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/hssh/hssh/internal/audit"
	"github.com/hssh/hssh/internal/client"
	"github.com/hssh/hssh/internal/config"
	"github.com/hssh/hssh/internal/forward"
	"github.com/hssh/hssh/internal/hostkey"
	"github.com/hssh/hssh/internal/logging"
	"github.com/hssh/hssh/internal/sshconfig"
)

func (a *App) connectClientForExt(target string, f *Flags) (*client.Client, sshconfig.Entry, error) {
	resolvedURL, aliasEntry := resolveTargetWithProfiles(target)

	timeout, err := f.Duration("timeout", 15*time.Second)
	if err != nil {
		return nil, aliasEntry, err
	}
	ca := f.String("ca", aliasEntry.CAFile)
	cfg := &config.ClientConfig{
		URL:                   resolvedURL,
		Password:              f.String("password", os.Getenv("HSSH_PASSWORD")),
		Token:                 f.String("token", os.Getenv("HSSH_TOKEN")),
		CAFile:                ca,
		IdentityFile:          f.String("identity", aliasEntry.IdentityFile),
		StrictHostKeyChecking: f.String("strict-host-key", aliasEntry.StrictHostKeyChecking),
		Insecure:              f.Bool("insecure"),
		Timeout:               timeout,
		TLS: strings.HasPrefix(strings.ToLower(resolvedURL), "https://") ||
			strings.HasPrefix(strings.ToLower(resolvedURL), "wss://"),
		Host: hostOf(resolvedURL),
	}
	log := logging.New(a.Err, mustLevel(f.String("log-level", "warn")), false)
	if f.Bool("quiet") {
		log = logging.Discard()
	}
	cl, err := client.New(client.Options{Config: cfg, Log: log, In: a.In, Out: a.Out})
	if err != nil {
		return nil, aliasEntry, err
	}
	if err := cl.Connect(); err != nil {
		return nil, aliasEntry, err
	}
	return cl, aliasEntry, nil
}

// runKeygen generates an Ed25519 keypair for HSSH public-key authentication.
func (a *App) runKeygen(argv []string) int {
	spec := FlagSpec{Values: []string{"file", "comment"}}
	f, err := Parse(argv, spec)
	if err != nil {
		a.errf("%v", err)
		return 2
	}
	outPath := f.String("file", hostkey.DefaultKeyPath())
	comment := f.String("comment", "hssh-user")
	kp, err := hostkey.Generate(comment)
	if err != nil {
		a.errf("keygen failed: %v", err)
		return 1
	}
	if err := kp.SavePair(outPath); err != nil {
		a.errf("save keypair failed: %v", err)
		return 1
	}
	fmt.Fprintf(a.Out, "Generated Ed25519 keypair:\n  private: %s\n  public:  %s.pub\n  fp:      %s\n",
		outPath, outPath, hostkey.Fingerprint(kp.Public))
	return 0
}

// runExec runs a single non-interactive command with separate stdout/stderr.
func (a *App) runExec(argv []string) int {
	spec := connectFlags.Merge(FlagSpec{Values: []string{"cwd", "exec-timeout"}})
	f, err := ParseStopAfter(argv, spec, func(f *Flags) bool {
		// Once target and command name are collected, pass all remaining
		// tokens (like `-la`) verbatim to the remote command.
		need := 2
		if f.Has("url") || f.Has("server") {
			need = 1
		}
		return len(f.Args()) >= need
	})
	if err != nil {
		a.errf("%v", err)
		return 2
	}
	hasURLFlag := f.Has("url") || f.Has("server")
	target := f.String("url", f.String("server", f.Arg(0)))
	execArgs := f.Args()
	if !hasURLFlag && len(execArgs) > 0 {
		execArgs = execArgs[1:]
	}
	if target == "" || len(execArgs) < 1 {
		a.errf("usage: hssh exec <target> <command...>")
		return 2
	}
	cmdStr := execArgs[0]
	var cmdArgs []string
	if len(execArgs) > 1 {
		cmdArgs = execArgs[1:]
	}
	execTO, err := f.Duration("exec-timeout", 0)
	if err != nil {
		a.errf("%v", err)
		return 2
	}
	cl, entry, err := a.connectClientForExt(target, f)
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	defer cl.CloseConn()

	cwd := f.String("cwd", entry.Cwd)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	res, err := cl.Exec(ctx, cmdStr, cmdArgs, cwd, nil, execTO, a.Out, a.Err)
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	if res.Error != "" {
		a.errf("%s", res.Error)
	}
	return res.Code
}

// runLS lists a remote directory over the HSSH fileops channel.
func (a *App) runLS(argv []string) int {
	f, err := Parse(argv, connectFlags)
	if err != nil {
		a.errf("%v", err)
		return 2
	}
	target := f.String("url", f.Arg(0))
	if target == "" {
		a.errf("usage: hssh ls <target> [remote-path]")
		return 2
	}
	rpath := f.Arg(1)
	if rpath == "" {
		rpath = "."
	}
	cl, _, err := a.connectClientForExt(target, f)
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	defer cl.CloseConn()

	entries, err := cl.FileList(rpath)
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	for _, e := range entries {
		kind := "-"
		if e.IsDir {
			kind = "d"
		}
		fmt.Fprintf(a.Out, "%s%04o %10d %s\n", kind, e.Mode, e.Size, e.Name)
	}
	return 0
}

// runGet downloads a remote file with SHA-256 verification.
func (a *App) runGet(argv []string) int {
	f, err := Parse(argv, connectFlags)
	if err != nil {
		a.errf("%v", err)
		return 2
	}
	target, remotePath, localPath := f.Arg(0), f.Arg(1), f.Arg(2)
	if target == "" || remotePath == "" {
		a.errf("usage: hssh get <target> <remote-path> [local-path]")
		return 2
	}
	if localPath == "" {
		localPath = filepath.Base(remotePath)
	}
	cl, _, err := a.connectClientForExt(target, f)
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	defer cl.CloseConn()

	n, sha, err := cl.FileGet(remotePath, localPath)
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	fmt.Fprintf(a.Out, "Downloaded %s -> %s (%d bytes, sha256=%s)\n", remotePath, localPath, n, sha[:12])
	return 0
}

// runPut uploads a local file atomically with SHA-256 verification.
func (a *App) runPut(argv []string) int {
	f, err := Parse(argv, connectFlags)
	if err != nil {
		a.errf("%v", err)
		return 2
	}
	target, localPath, remotePath := f.Arg(0), f.Arg(1), f.Arg(2)
	if target == "" || localPath == "" || remotePath == "" {
		a.errf("usage: hssh put <target> <local-path> <remote-path>")
		return 2
	}
	cl, _, err := a.connectClientForExt(target, f)
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	defer cl.CloseConn()

	n, sha, err := cl.FilePut(localPath, remotePath)
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	fmt.Fprintf(a.Out, "Uploaded %s -> %s (%d bytes, sha256=%s)\n", localPath, remotePath, n, sha[:12])
	return 0
}

// runSFTP provides an interactive SFTP-like remote file browser shell.
func (a *App) runSFTP(argv []string) int {
	f, err := Parse(argv, connectFlags)
	if err != nil {
		a.errf("%v", err)
		return 2
	}
	target := f.String("url", f.Arg(0))
	if target == "" {
		a.errf("usage: hssh sftp <target> [remote-dir]")
		return 2
	}
	cwd := f.Arg(1)
	if cwd == "" {
		cwd = "."
	}
	cl, _, err := a.connectClientForExt(target, f)
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	defer cl.CloseConn()

	resolve := func(p string) string {
		if p == "" {
			return cwd
		}
		if strings.HasPrefix(p, "/") {
			return p
		}
		return filepath.ToSlash(filepath.Clean(filepath.Join(cwd, p)))
	}

	sc := bufio.NewScanner(a.In)
	fmt.Fprintf(a.Out, "Connected to %s. Type 'help' for commands.\n", target)
	for {
		fmt.Fprintf(a.Out, "hssh-sftp:%s> ", cwd)
		if !sc.Scan() {
			fmt.Fprintln(a.Out)
			return 0
		}
		parts := strings.Fields(sc.Text())
		if len(parts) == 0 {
			continue
		}
		switch parts[0] {
		case "exit", "quit":
			return 0
		case "help":
			fmt.Fprintln(a.Out, "Commands: ls [p], pwd, cd <p>, stat <p>, mkdir <p>, rm <p>, mv <src> <dst>, get <remote> [local], put <local> [remote], exit")
		case "pwd":
			fmt.Fprintln(a.Out, cwd)
		case "cd":
			if len(parts) < 2 {
				continue
			}
			next := resolve(parts[1])
			st, err := cl.FileStat(next)
			if err != nil || !st.IsDir {
				a.errf("cd failed: %v", err)
				continue
			}
			cwd = next
		case "ls":
			p := cwd
			if len(parts) > 1 {
				p = resolve(parts[1])
			}
			entries, err := cl.FileList(p)
			if err != nil {
				a.errf("%v", err)
				continue
			}
			for _, e := range entries {
				kind := "-"
				if e.IsDir {
					kind = "d"
				}
				fmt.Fprintf(a.Out, "%s%04o %10d %s\n", kind, e.Mode, e.Size, e.Name)
			}
		case "stat":
			if len(parts) < 2 {
				continue
			}
			st, err := cl.FileStat(resolve(parts[1]))
			if err != nil {
				a.errf("%v", err)
				continue
			}
			fmt.Fprintf(a.Out, "%s dir=%v size=%d mode=%04o\n", st.Path, st.IsDir, st.Size, st.Mode)
		case "mkdir":
			if len(parts) < 2 {
				continue
			}
			if err := cl.FileMkdir(resolve(parts[1])); err != nil {
				a.errf("%v", err)
			}
		case "rm":
			if len(parts) < 2 {
				continue
			}
			if err := cl.FileRemove(resolve(parts[1])); err != nil {
				a.errf("%v", err)
			}
		case "mv", "rename":
			if len(parts) < 3 {
				continue
			}
			if err := cl.FileRename(resolve(parts[1]), resolve(parts[2])); err != nil {
				a.errf("%v", err)
			}
		case "get":
			if len(parts) < 2 {
				continue
			}
			r := resolve(parts[1])
			l := filepath.Base(r)
			if len(parts) > 2 {
				l = parts[2]
			}
			n, sha, err := cl.FileGet(r, l)
			if err != nil {
				a.errf("%v", err)
				continue
			}
			fmt.Fprintf(a.Out, "ok %d bytes sha256=%s\n", n, sha[:12])
		case "put":
			if len(parts) < 2 {
				continue
			}
			l := parts[1]
			r := resolve(filepath.Base(l))
			if len(parts) > 2 {
				r = resolve(parts[2])
			}
			n, sha, err := cl.FilePut(l, r)
			if err != nil {
				a.errf("%v", err)
				continue
			}
			fmt.Fprintf(a.Out, "ok %d bytes sha256=%s\n", n, sha[:12])
		default:
			a.errf("unknown command: %s", parts[0])
		}
	}
}

// runForward starts local (-L), remote (-R), or dynamic SOCKS5 (-D) forwarding.
func (a *App) runForward(argv []string) int {
	spec := connectFlags.Merge(FlagSpec{Values: []string{"local", "remote", "dynamic"}})
	f, err := Parse(argv, spec)
	if err != nil {
		a.errf("%v", err)
		return 2
	}
	target := f.String("url", f.Arg(0))
	if target == "" {
		a.errf("usage: hssh forward <target> [--local port:host:port] [--remote port:host:port] [--dynamic addr]")
		return 2
	}
	_, entry := resolveTargetWithProfiles(target)

	var specs []forward.Spec
	add := func(kind, raw string) error {
		if raw == "" {
			return nil
		}
		sp, err := forward.ParseForwardSpec(kind, raw)
		if err != nil {
			return err
		}
		specs = append(specs, sp)
		return nil
	}
	for _, r := range entry.LocalForwards {
		if err := add("local", r); err != nil {
			a.errf("%v", err)
			return 2
		}
	}
	for _, r := range entry.RemoteForwards {
		if err := add("remote", r); err != nil {
			a.errf("%v", err)
			return 2
		}
	}
	for _, r := range entry.DynamicForwards {
		if err := add("dynamic", r); err != nil {
			a.errf("%v", err)
			return 2
		}
	}
	for _, raw := range f.Strings("local") {
		if err := add("local", raw); err != nil {
			a.errf("%v", err)
			return 2
		}
	}
	for _, raw := range f.Strings("remote") {
		if err := add("remote", raw); err != nil {
			a.errf("%v", err)
			return 2
		}
	}
	for _, raw := range f.Strings("dynamic") {
		if err := add("dynamic", raw); err != nil {
			a.errf("%v", err)
			return 2
		}
	}
	if len(specs) == 0 {
		a.errf("no forwarding specs supplied (use --local, --remote, or --dynamic)")
		return 2
	}

	cl, _, err := a.connectClientForExt(target, f)
	if err != nil {
		a.errf("%v", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := cl.RunForward(ctx, specs, func(msg string) {
		fmt.Fprintln(a.Out, msg)
	}); err != nil && ctx.Err() == nil {
		a.errf("%v", err)
		return 1
	}
	return 0
}

// runRPC calls a typed RPC method on an HSSH host [PROTOCOL-008].
func (a *App) runRPC(argv []string) int {
	f, err := Parse(argv, connectFlags)
	if err != nil {
		a.errf("%v", err)
		return 2
	}
	target, method, params := f.Arg(0), f.Arg(1), f.Arg(2)
	if target == "" || method == "" {
		a.errf("usage: hssh rpc <target> <method> [json-params]")
		return 2
	}
	cl, _, err := a.connectClientForExt(target, f)
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	defer cl.CloseConn()

	resp, err := cl.CallRPC(method, params)
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	fmt.Fprintln(a.Out, resp.Result)
	return 0
}

// runAuditVerify validates the tamper-evident SHA-256 hash chain of an audit log.
func (a *App) runAuditVerify(argv []string) int {
	path := ""
	if len(argv) > 0 {
		path = argv[0]
	} else if home, err := os.UserHomeDir(); err == nil {
		path = filepath.Join(home, ".hssh", "audit.jsonl")
	}
	n, err := audit.VerifyChain(path)
	if err != nil {
		a.errf("audit verify FAILED: %v", err)
		return 1
	}
	fmt.Fprintf(a.Out, "Audit log OK: %d records verified (%s)\n", n, path)
	return 0
}

// runSync performs wire-level block-delta sync against remotePath [FILE-002].
func (a *App) runSync(argv []string) int {
	f, err := Parse(argv, connectFlags)
	if err != nil {
		a.errf("%v", err)
		return 2
	}
	target, localPath, remotePath := f.Arg(0), f.Arg(1), f.Arg(2)
	if target == "" || localPath == "" || remotePath == "" {
		a.errf("usage: hssh sync <target> <local-path> <remote-path>")
		return 2
	}
	cl, _, err := a.connectClientForExt(target, f)
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	defer cl.CloseConn()

	total, sent, sha, delta, err := cl.SyncFileDelta(localPath, remotePath)
	if err != nil {
		a.errf("%v", err)
		return 1
	}
	mode := "full"
	if delta {
		mode = "delta"
	}
	fmt.Fprintf(a.Out, "Synced (%s) %s -> %s (total=%d sent=%d sha256=%s)\n", mode, localPath, remotePath, total, sent, sha[:12])
	return 0
}
