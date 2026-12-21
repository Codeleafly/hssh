//go:build darwin

package pty

import (
	"bytes"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// openPair allocates a macOS pseudo-terminal master/slave pair using pure
// standard-library syscalls (/dev/ptmx + TIOCPTYGRANT + TIOCPTYUNLK + TIOCPTYGNAME).
func openPair() (master, slave *os.File, err error) {
	p, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}

	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, p.Fd(), uintptr(syscall.TIOCPTYGRANT), 0); errno != 0 {
		_ = p.Close()
		return nil, nil, fmt.Errorf("pty: TIOCPTYGRANT: %w", errno)
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, p.Fd(), uintptr(syscall.TIOCPTYUNLK), 0); errno != 0 {
		_ = p.Close()
		return nil, nil, fmt.Errorf("pty: TIOCPTYUNLK: %w", errno)
	}

	var nameBuf [128]byte
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, p.Fd(), uintptr(syscall.TIOCPTYGNAME), uintptr(unsafe.Pointer(&nameBuf[0]))); errno != 0 {
		_ = p.Close()
		return nil, nil, fmt.Errorf("pty: TIOCPTYGNAME: %w", errno)
	}
	if i := bytes.IndexByte(nameBuf[:], 0); i >= 0 {
		sname := string(nameBuf[:i])
		t, err := os.OpenFile(sname, os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
		if err != nil {
			_ = p.Close()
			return nil, nil, fmt.Errorf("pty: open %s: %w", sname, err)
		}
		return p, t, nil
	}
	_ = p.Close()
	return nil, nil, fmt.Errorf("pty: TIOCPTYGNAME returned unterminated name")
}
