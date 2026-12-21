//go:build windows

package pty

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

const supported = true

var (
	kernel32                              = syscall.NewLazyDLL("kernel32.dll")
	procCreatePseudoConsole               = kernel32.NewProc("CreatePseudoConsole")
	procResizePseudoConsole               = kernel32.NewProc("ResizePseudoConsole")
	procClosePseudoConsole                = kernel32.NewProc("ClosePseudoConsole")
	procInitializeProcThreadAttributeList = kernel32.NewProc("InitializeProcThreadAttributeList")
	procUpdateProcThreadAttribute         = kernel32.NewProc("UpdateProcThreadAttribute")
	procDeleteProcThreadAttributeList     = kernel32.NewProc("DeleteProcThreadAttributeList")
	procCreateProcessW                    = kernel32.NewProc("CreateProcessW")
	procTerminateProcess                  = kernel32.NewProc("TerminateProcess")
	procGetExitCodeProcess                = kernel32.NewProc("GetExitCodeProcess")
)

const (
	winProcThreadAttributePseudoConsole = 0x00020016
	winCreateUnicodeEnvironment         = 0x00000400
	winExtendedStartupInfoPresent       = 0x00080000
	winInfinite                         = 0xFFFFFFFF
)

type winCoord struct {
	X int16
	Y int16
}

func (c winCoord) pack() uintptr {
	return uintptr(uint32(uint16(c.X)) | (uint32(uint16(c.Y)) << 16))
}

type winStartupInfoEx struct {
	StartupInfo   syscall.StartupInfo
	AttributeList unsafe.Pointer
}

// windowsPTY drives a Windows ConPTY (pseudo console) using only the Go
// standard library syscall package (zero external dependencies).
type windowsPTY struct {
	pid      int
	hPC      syscall.Handle
	inW      *os.File
	outR     *os.File
	mu       sync.Mutex
	closed   bool
	pcClose  bool
	hProcess syscall.Handle
}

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
	if err := procCreatePseudoConsole.Find(); err != nil {
		return nil, fmt.Errorf("pty: ConPTY requires Windows 10 1809+: %w", err)
	}

	bin := opts.Command
	if bin == "" {
		bin, _ = lookup(opts.OnWindows)
	}
	if bin == "" {
		return nil, errors.New("pty: no shell executable found (tried COMSPEC, powershell.exe, pwsh.exe)")
	}

	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		return nil, err
	}

	size := winCoord{X: int16(opts.Winsize.Cols), Y: int16(opts.Winsize.Rows)}
	var hPC syscall.Handle
	hr, _, _ := procCreatePseudoConsole.Call(
		size.pack(),
		inR.Fd(),
		outW.Fd(),
		0,
		uintptr(unsafe.Pointer(&hPC)),
	)
	if hr != 0 {
		_ = inR.Close()
		_ = inW.Close()
		_ = outR.Close()
		_ = outW.Close()
		return nil, fmt.Errorf("pty: CreatePseudoConsole HRESULT %#x", hr)
	}

	_ = inR.Close()
	_ = outW.Close()

	p := &windowsPTY{
		hPC:  hPC,
		inW:  inW,
		outR: outR,
	}

	if err := p.spawn(bin, opts); err != nil {
		_, _, _ = procClosePseudoConsole.Call(uintptr(hPC))
		_ = inW.Close()
		_ = outR.Close()
		return nil, err
	}
	return p, nil
}

func (p *windowsPTY) spawn(bin string, opts OpenOptions) error {
	var attrSize uintptr
	_, _, _ = procInitializeProcThreadAttributeList.Call(0, 1, 0, uintptr(unsafe.Pointer(&attrSize)))
	if attrSize == 0 {
		return errors.New("pty: InitializeProcThreadAttributeList returned size 0")
	}

	attrBuf := make([]byte, attrSize)
	attrList := unsafe.Pointer(&attrBuf[0])
	ok, _, err := procInitializeProcThreadAttributeList.Call(uintptr(attrList), 1, 0, uintptr(unsafe.Pointer(&attrSize)))
	if ok == 0 {
		return fmt.Errorf("pty: InitializeProcThreadAttributeList: %w", err)
	}
	defer procDeleteProcThreadAttributeList.Call(uintptr(attrList))

	ok, _, err = procUpdateProcThreadAttribute.Call(
		uintptr(attrList),
		0,
		winProcThreadAttributePseudoConsole,
		uintptr(p.hPC),
		unsafe.Sizeof(p.hPC),
		0,
		0,
	)
	if ok == 0 {
		return fmt.Errorf("pty: UpdateProcThreadAttribute(pseudoconsole): %w", err)
	}

	si := &winStartupInfoEx{}
	si.StartupInfo.Cb = uint32(unsafe.Sizeof(*si))
	si.AttributeList = attrList

	cmdLineStr := composeCommandLine(append([]string{bin}, opts.Args...))
	cmdLine, err := syscall.UTF16PtrFromString(cmdLineStr)
	if err != nil {
		return err
	}

	envPtr, err := envBlockPtr(opts.mergeEnv())
	if err != nil {
		return err
	}

	var dirPtr *uint16
	if opts.Dir != "" {
		dirPtr, err = syscall.UTF16PtrFromString(opts.Dir)
		if err != nil {
			return err
		}
	}

	var appNamePtr *uint16
	if strings.ContainsAny(bin, `/\:`) {
		appNamePtr, err = syscall.UTF16PtrFromString(bin)
		if err != nil {
			return err
		}
	}

	var pi syscall.ProcessInformation
	flags := uint32(winCreateUnicodeEnvironment | winExtendedStartupInfoPresent)
	ok, _, err = procCreateProcessW.Call(
		uintptr(unsafe.Pointer(appNamePtr)),
		uintptr(unsafe.Pointer(cmdLine)),
		0,
		0,
		0,
		uintptr(flags),
		uintptr(unsafe.Pointer(envPtr)),
		uintptr(unsafe.Pointer(dirPtr)),
		uintptr(unsafe.Pointer(&si.StartupInfo)),
		uintptr(unsafe.Pointer(&pi)),
	)
	if ok == 0 {
		return fmt.Errorf("pty: CreateProcessW: %w", err)
	}

	_ = syscall.CloseHandle(pi.Thread)
	p.hProcess = pi.Process
	p.pid = int(pi.ProcessId)
	return nil
}

func composeCommandLine(args []string) string {
	var b strings.Builder
	for i, arg := range args {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(syscall.EscapeArg(arg))
	}
	return b.String()
}

func envBlockPtr(env []string) (*uint16, error) {
	keys := make(map[string]string, len(env))
	for _, kv := range env {
		i := strings.IndexByte(kv, '=')
		if i <= 0 {
			continue
		}
		keys[strings.ToUpper(kv[:i])] = kv
	}
	out := make([]string, 0, len(keys))
	for _, v := range keys {
		out = append(out, v)
	}
	sort.Strings(out)

	var b strings.Builder
	for _, kv := range out {
		b.WriteString(kv)
		b.WriteByte(0)
	}
	b.WriteByte(0)
	return syscall.UTF16PtrFromString(b.String())
}

func (p *windowsPTY) Read(b []byte) (int, error) {
	p.mu.Lock()
	f := p.outR
	p.mu.Unlock()
	if f == nil {
		return 0, ErrClosed
	}
	return f.Read(b)
}

func (p *windowsPTY) Write(b []byte) (int, error) {
	p.mu.Lock()
	f := p.inW
	p.mu.Unlock()
	if f == nil {
		return 0, ErrClosed
	}
	return f.Write(b)
}

func (p *windowsPTY) Resize(ws Winsize) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.pcClose {
		return ErrClosed
	}
	hr, _, _ := procResizePseudoConsole.Call(
		uintptr(p.hPC),
		winCoord{X: int16(ws.Cols), Y: int16(ws.Rows)}.pack(),
	)
	if hr != 0 {
		return fmt.Errorf("pty: ResizePseudoConsole HRESULT %#x", hr)
	}
	return nil
}

func (p *windowsPTY) Pid() int        { return p.pid }
func (p *windowsPTY) Name() string    { return fmt.Sprintf("ConPTY:%d", p.pid) }
func (p *windowsPTY) IsWindows() bool { return true }

func (p *windowsPTY) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	if !p.pcClose {
		p.pcClose = true
		_, _, _ = procClosePseudoConsole.Call(uintptr(p.hPC))
	}
	inW, outR := p.inW, p.outR
	p.inW, p.outR = nil, nil
	p.mu.Unlock()
	if inW != nil {
		_ = inW.Close()
	}
	if outR != nil {
		_ = outR.Close()
	}
	return nil
}

func (p *windowsPTY) Terminate(sig int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.hProcess == 0 {
		return ErrClosed
	}
	if sig == 0 {
		return nil
	}
	ok, _, err := procTerminateProcess.Call(uintptr(p.hProcess), uintptr(uint32(sig)))
	if ok == 0 {
		return err
	}
	return nil
}

func (p *windowsPTY) ExitCode() int {
	p.mu.Lock()
	h := p.hProcess
	p.hProcess = 0
	p.mu.Unlock()
	if h == 0 {
		return -1
	}
	_, _ = syscall.WaitForSingleObject(h, winInfinite)
	var code uint32
	_, _, _ = procGetExitCodeProcess.Call(uintptr(h), uintptr(unsafe.Pointer(&code)))
	_ = syscall.CloseHandle(h)
	return int(code)
}
