//go:build linux || android || darwin || freebsd || netbsd || openbsd

package pty

import (
	"errors"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"
)

const supported = true

// unixWinsize matches struct winsize in <sys/ioctl.h> (note: rows precedes cols).
type unixWinsize struct {
	Rows uint16
	Cols uint16
	X    uint16
	Y    uint16
}

// OpenPair allocates a raw master/slave PTY pair on Unix without external libraries.
func OpenPair() (master, slave *os.File, err error) {
	return openPair()
}

// SetWinsize applies a TIOCSWINSZ ioctl to the given PTY file descriptor.
func SetWinsize(f *os.File, ws Winsize) error {
	uws := unixWinsize{
		Rows: ws.Rows,
		Cols: ws.Cols,
		X:    ws.X,
		Y:    ws.Y,
	}
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		uintptr(syscall.TIOCSWINSZ),
		uintptr(unsafe.Pointer(&uws)),
	)
	if errno != 0 {
		return errno
	}
	return nil
}

// unixPTY owns the master side of a Unix PTY pair plus the child process.
type unixPTY struct {
	master *os.File
	cmd    *exec.Cmd
	mu     sync.Mutex
	closed bool
}

// fileExists reports whether path is an existing, non-directory file.
func fileExists(path string) bool {
	if path == "" {
		return false
	}
	fi, err := os.Stat(path)
	if err != nil {
		return false
	}
	return !fi.IsDir()
}

func openPlatform(opts OpenOptions) (PTY, error) {
	bin := opts.Command
	if bin == "" {
		bin, _ = lookup(opts.OnUnix)
	}
	if bin == "" {
		return nil, errors.New("pty: no shell executable found")
	}

	master, slave, err := openPair()
	if err != nil {
		return nil, err
	}

	if opts.Winsize.Cols > 0 || opts.Winsize.Rows > 0 {
		if err := SetWinsize(master, opts.Winsize); err != nil {
			_ = slave.Close()
			_ = master.Close()
			return nil, err
		}
	}

	cmd := exec.Command(bin, opts.Args...)
	cmd.Env = opts.mergeEnv()
	cmd.Dir = opts.Dir
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
		Ctty:    0,
	}

	err = cmd.Start()
	// Always drop parent's handle to the slave fd so EOF/SIGHUP works properly
	// when the child exits.
	_ = slave.Close()
	if err != nil {
		_ = master.Close()
		return nil, err
	}
	return &unixPTY{master: master, cmd: cmd}, nil
}

func (p *unixPTY) Read(b []byte) (int, error)  { return p.master.Read(b) }
func (p *unixPTY) Write(b []byte) (int, error) { return p.master.Write(b) }

// Resize issues TIOCSWINSZ, which makes the kernel both report the new size to
// the child and deliver SIGWINCH to its foreground process group.
func (p *unixPTY) Resize(ws Winsize) error {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return ErrClosed
	}
	return SetWinsize(p.master, ws)
}

func (p *unixPTY) Pid() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

func (p *unixPTY) Name() string    { return p.master.Name() }
func (p *unixPTY) IsWindows() bool { return false }

// Close drops the master fd. The kernel then sends SIGHUP to the slave's
// foreground process group, which is exactly what happens when a real terminal
// disappears.
func (p *unixPTY) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	p.mu.Unlock()
	return p.master.Close()
}

// Terminate signals the child process directly.
func (p *unixPTY) Terminate(sig syscall.Signal) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.cmd == nil || p.cmd.Process == nil {
		return ErrClosed
	}
	return p.cmd.Process.Signal(sig)
}

// cmdProcess returns the child process handle, or nil if there is none.
// Callers must hold p.mu.
func (p *unixPTY) cmdProcess() *os.Process {
	if p.cmd == nil {
		return nil
	}
	return p.cmd.Process
}

// Wait reaps the child and returns its exit error, if any.
func (p *unixPTY) Wait() (*exec.ExitError, error) {
	p.mu.Lock()
	cmd := p.cmd
	p.mu.Unlock()
	if cmd == nil {
		return nil, ErrClosed
	}
	err := cmd.Wait()
	if err == nil {
		return nil, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee, nil
	}
	return nil, err
}
