//go:build netbsd || openbsd

package pty

import (
	"bytes"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// ptmget matches struct ptmget from <sys/tty.h> on OpenBSD and NetBSD.
type ptmget struct {
	cfd int32
	sfd int32
	cn  [16]byte
	sn  [16]byte
}

// ioctlPTMGET is _IOR('t', 1, struct ptmget).
const ioctlPTMGET = 0x40287401

// openPair allocates an OpenBSD/NetBSD pseudo-terminal pair via /dev/ptm.
func openPair() (master, slave *os.File, err error) {
	ptm, err := os.OpenFile("/dev/ptm", os.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	defer ptm.Close()

	var pg ptmget
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, ptm.Fd(), uintptr(ioctlPTMGET), uintptr(unsafe.Pointer(&pg))); errno != 0 {
		return nil, nil, fmt.Errorf("pty: PTMGET: %w", errno)
	}
	syscall.CloseOnExec(int(pg.cfd))
	syscall.CloseOnExec(int(pg.sfd))

	cEnd := bytes.IndexByte(pg.cn[:], 0)
	if cEnd < 0 {
		cEnd = len(pg.cn)
	}
	sEnd := bytes.IndexByte(pg.sn[:], 0)
	if sEnd < 0 {
		sEnd = len(pg.sn)
	}
	cname := string(pg.cn[:cEnd])
	sname := string(pg.sn[:sEnd])
	if cname == "" {
		cname = "/dev/ptm"
	}
	if sname == "" {
		sname = "/dev/tty"
	}
	return os.NewFile(uintptr(pg.cfd), cname), os.NewFile(uintptr(pg.sfd), sname), nil
}
