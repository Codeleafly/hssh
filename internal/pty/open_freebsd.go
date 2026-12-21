//go:build freebsd

package pty

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// openPair allocates a FreeBSD pseudo-terminal master/slave pair using pure
// standard-library syscalls (/dev/ptmx + TIOCGPTN).
func openPair() (master, slave *os.File, err error) {
	p, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}

	var n uint32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, p.Fd(), uintptr(syscall.TIOCGPTN), uintptr(unsafe.Pointer(&n))); errno != 0 {
		_ = p.Close()
		return nil, nil, fmt.Errorf("pty: TIOCGPTN: %w", errno)
	}

	sname := fmt.Sprintf("/dev/pts/%d", n)
	t, err := os.OpenFile(sname, os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		_ = p.Close()
		return nil, nil, fmt.Errorf("pty: open %s: %w", sname, err)
	}
	return p, t, nil
}
