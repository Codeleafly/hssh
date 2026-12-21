//go:build windows

package terminal

import (
	"errors"
	"io"
	"syscall"
	"unsafe"
)

var (
	kernel32                       = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode             = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode             = kernel32.NewProc("SetConsoleMode")
	procGetConsoleScreenBufferInfo = kernel32.NewProc("GetConsoleScreenBufferInfo")
)

const (
	enableProcessedInput       = 0x0001
	enableLineInput            = 0x0002
	enableEchoInput            = 0x0004
	enableVirtualTerminalInput = 0x0200
)

type winCoord struct{ X, Y int16 }
type winSmallRect struct{ Left, Top, Right, Bottom int16 }
type consoleScreenBufferInfo struct {
	Size              winCoord
	CursorPosition    winCoord
	Attributes        uint16
	Window            winSmallRect
	MaximumWindowSize winCoord
}

type platformState struct {
	mode uint32
}

func isTerminalFD(fd int) bool {
	var mode uint32
	ok, _, _ := procGetConsoleMode.Call(uintptr(fd), uintptr(unsafe.Pointer(&mode)))
	return ok != 0
}

func getSizeFD(fd int) (width, height int, err error) {
	var info consoleScreenBufferInfo
	ok, _, e := procGetConsoleScreenBufferInfo.Call(uintptr(fd), uintptr(unsafe.Pointer(&info)))
	if ok == 0 {
		return 0, 0, e
	}
	return int(info.Window.Right - info.Window.Left + 1), int(info.Window.Bottom - info.Window.Top + 1), nil
}

func makeRawFD(fd int) (*platformState, error) {
	var mode uint32
	ok, _, err := procGetConsoleMode.Call(uintptr(fd), uintptr(unsafe.Pointer(&mode)))
	if ok == 0 {
		return nil, err
	}
	raw := mode &^ (enableEchoInput | enableProcessedInput | enableLineInput)
	raw |= enableVirtualTerminalInput
	ok, _, err = procSetConsoleMode.Call(uintptr(fd), uintptr(raw))
	if ok == 0 {
		return nil, err
	}
	return &platformState{mode: mode}, nil
}

func restoreFD(fd int, s *platformState) error {
	if s == nil {
		return nil
	}
	ok, _, err := procSetConsoleMode.Call(uintptr(fd), uintptr(s.mode))
	if ok == 0 {
		return err
	}
	return nil
}

func readPasswordFD(fd int) ([]byte, error) {
	var mode uint32
	ok, _, err := procGetConsoleMode.Call(uintptr(fd), uintptr(unsafe.Pointer(&mode)))
	if ok == 0 {
		return nil, err
	}
	newMode := mode &^ enableEchoInput
	newMode |= enableProcessedInput | enableLineInput
	ok, _, err = procSetConsoleMode.Call(uintptr(fd), uintptr(newMode))
	if ok == 0 {
		return nil, err
	}
	defer func() { _, _, _ = procSetConsoleMode.Call(uintptr(fd), uintptr(mode)) }()

	var buf [1]byte
	var out []byte
	for {
		var read uint32
		rerr := syscall.ReadFile(syscall.Handle(fd), buf[:], &read, nil)
		if read > 0 {
			switch buf[0] {
			case '\r', '\n':
				return out, nil
			default:
				out = append(out, buf[0])
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) || read == 0 {
				return out, nil
			}
			return out, rerr
		}
		if read == 0 {
			return out, nil
		}
	}
}
