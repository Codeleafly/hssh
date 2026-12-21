//go:build linux || android || darwin || freebsd || netbsd || openbsd

package terminal

import (
	"errors"
	"io"
	"syscall"
	"unsafe"
)

type platformState struct {
	termios syscall.Termios
}

type unixWinsize struct {
	Row    uint16
	Col    uint16
	Xpixel uint16
	Ypixel uint16
}

func getTermios(fd int) (syscall.Termios, error) {
	var t syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(ioctlGetTermios), uintptr(unsafe.Pointer(&t)))
	if errno != 0 {
		return syscall.Termios{}, errno
	}
	return t, nil
}

func setTermios(fd int, t *syscall.Termios) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(ioctlSetTermios), uintptr(unsafe.Pointer(t)))
	if errno != 0 {
		return errno
	}
	return nil
}

func isTerminalFD(fd int) bool {
	_, err := getTermios(fd)
	return err == nil
}

func getSizeFD(fd int) (width, height int, err error) {
	var ws unixWinsize
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(&ws)))
	if errno != 0 {
		return 0, 0, errno
	}
	return int(ws.Col), int(ws.Row), nil
}

func makeRawFD(fd int) (*platformState, error) {
	oldState, err := getTermios(fd)
	if err != nil {
		return nil, err
	}
	newState := oldState
	// Exact POSIX raw mode flags matching x/term.MakeRaw.
	newState.Iflag &^= syscall.IGNBRK | syscall.BRKINT | syscall.PARMRK | syscall.ISTRIP |
		syscall.INLCR | syscall.IGNCR | syscall.ICRNL | syscall.IXON
	newState.Oflag &^= syscall.OPOST
	newState.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	newState.Cflag &^= syscall.CSIZE | syscall.PARENB
	newState.Cflag |= syscall.CS8
	newState.Cc[syscall.VMIN] = 1
	newState.Cc[syscall.VTIME] = 0

	if err := setTermios(fd, &newState); err != nil {
		return nil, err
	}
	return &platformState{termios: oldState}, nil
}

func restoreFD(fd int, s *platformState) error {
	if s == nil {
		return nil
	}
	return setTermios(fd, &s.termios)
}

func readPasswordFD(fd int) ([]byte, error) {
	oldState, err := getTermios(fd)
	if err != nil {
		return nil, err
	}
	newState := oldState
	newState.Lflag &^= syscall.ECHO
	newState.Lflag |= syscall.ICANON | syscall.ISIG
	newState.Iflag |= syscall.ICRNL
	if err := setTermios(fd, &newState); err != nil {
		return nil, err
	}
	defer func() { _ = setTermios(fd, &oldState) }()

	var buf [1]byte
	var out []byte
	for {
		n, rerr := syscall.Read(fd, buf[:])
		if n > 0 {
			switch buf[0] {
			case '\n', '\r':
				return out, nil
			case 0x7f, 0x08: // backspace/delete
				if len(out) > 0 {
					out = out[:len(out)-1]
				}
			default:
				out = append(out, buf[0])
			}
		}
		if rerr != nil {
			if errors.Is(rerr, syscall.EINTR) {
				continue
			}
			if errors.Is(rerr, io.EOF) || n == 0 {
				if len(out) == 0 {
					return nil, io.EOF
				}
				return out, nil
			}
			return out, rerr
		}
		if n == 0 {
			if len(out) == 0 {
				return nil, io.EOF
			}
			return out, nil
		}
	}
}
