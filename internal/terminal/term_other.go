//go:build !(linux || android || darwin || freebsd || netbsd || openbsd || windows)

package terminal

type platformState struct{}

func isTerminalFD(int) bool { return false }

func getSizeFD(int) (int, int, error) { return 0, 0, ErrNotATerminal }

func makeRawFD(int) (*platformState, error) { return nil, ErrNotATerminal }

func restoreFD(int, *platformState) error { return nil }

func readPasswordFD(int) ([]byte, error) { return nil, ErrNotATerminal }
