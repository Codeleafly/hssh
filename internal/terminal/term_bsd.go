//go:build darwin || freebsd || netbsd || openbsd

package terminal

import "syscall"

const (
	ioctlGetTermios = syscall.TIOCGETA
	ioctlSetTermios = syscall.TIOCSETA
)
