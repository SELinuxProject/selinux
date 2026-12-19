// SPDX-License-Identifier: GPL-2.0-or-later

// Package pyio provides standard output and error streams that buffer
// like Python's: standard output is line buffered on a terminal and
// block buffered otherwise (so that, as with the Python tool, an error
// message on standard error can appear before earlier normal output when
// both go to the same pipe), standard error is unbuffered.
package pyio

import (
	"bufio"
	"io"
	"math"
	"os"
	"syscall"
	"unsafe"

	"github.com/SELinuxProject/selinux/go/internal/pyfmt"
)

// countingWriter records whether any data reached the file before
// exit, i.e. whether Python would have flushed its buffer (and seen a
// closed pipe) while the program was still running.
type countingWriter struct {
	f       *os.File
	written bool
}

func (c *countingWriter) Write(p []byte) (int, error) {
	c.written = true
	return c.f.Write(p)
}

// FlushedBeforeExit tells whether standard output was written to
// before the final flush.
func FlushedBeforeExit() bool { return stdoutFile.written }

var stdoutFile = &countingWriter{f: os.Stdout}

type lineWriter struct {
	w *bufio.Writer
}

func (l *lineWriter) Write(p []byte) (int, error) {
	n, err := l.w.Write(p)
	if err != nil {
		return n, err
	}
	for _, c := range p {
		if c == '\n' {
			return n, l.w.Flush()
		}
	}
	return n, nil
}

var (
	stdoutBuf *bufio.Writer
	// Stdout is the current standard output; "export -f FILE" replaces
	// it, like the Python tool replaces sys.stdout.
	Stdout io.Writer
	// Stderr is standard error.
	Stderr io.Writer = os.Stderr
	// StdoutIsTTY tells whether the original standard output is a
	// terminal.
	StdoutIsTTY bool
)

func init() {
	stdoutBuf = bufio.NewWriterSize(stdoutFile, 8192)
	StdoutIsTTY = IsTerminal(1)
	if StdoutIsTTY {
		Stdout = &lineWriter{stdoutBuf}
	} else {
		Stdout = stdoutBuf
	}
}

// IsTerminal reports whether fd refers to a terminal.
func IsTerminal(fd int) bool {
	var t syscall.Termios
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.TCGETS, uintptr(unsafe.Pointer(&t)))
	return e == 0
}

// file is set when standard output was redirected to a file.
var file *os.File

// RedirectStdout makes Stdout write to f (buffered).
func RedirectStdout(f *os.File) {
	Flush()
	file = f
	stdoutBuf = bufio.NewWriterSize(f, 8192)
	Stdout = stdoutBuf
}

// Flush writes out the buffered standard output.
func Flush() error {
	err := stdoutBuf.Flush()
	if file != nil {
		if cerr := file.Close(); err == nil {
			err = cerr
		}
		file = nil
	}
	return err
}

// WriteError is called when writing to standard output fails; the
// main program sets it to raise the matching Python exception.
var WriteError = func(err error) {}

// Print writes a line, like Python's print().
func Print(s string) {
	if _, err := io.WriteString(Stdout, s+"\n"); err != nil {
		WriteError(err)
	}
}

// TerminalColumns returns the width used by Python's
// shutil.get_terminal_size(): $COLUMNS, then the size of the terminal
// on standard output, then 80.
func TerminalColumns() int {
	// int(os.environ["COLUMNS"]), 0 if that fails; huge values are
	// clamped, which does not change the output.
	if c, ok := os.LookupEnv("COLUMNS"); ok {
		if n, err := pyfmt.Int(c, 10); err == nil && n > 0 {
			return int(min(n, math.MaxInt32))
		}
	}
	var ws struct{ Row, Col, X, Y uint16 }
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, 1, syscall.TIOCGWINSZ, uintptr(unsafe.Pointer(&ws)))
	if e == 0 && ws.Col > 0 {
		return int(ws.Col)
	}
	return 80
}
