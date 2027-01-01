// SPDX-License-Identifier: GPL-2.0-or-later

// Package pyfmt contains small helpers that reproduce the observable
// behaviour of a few Python built-ins (repr() of strings, int() parsing,
// truthiness, the text of OSError exceptions) which the Python semanage
// exposes in its output and error messages.
package pyfmt

/*
#include <string.h>
*/
import "C"

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"os"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
)

// None stands for Python's None where the semanage code passes an
// optional string argument around: it is never equal to "", it is
// false, it prints as "None" (see Display) and it is passed to C as
// NULL. Command line arguments cannot contain NUL bytes, so it cannot
// clash with a real value.
const None = "\x00None"

// Display replaces None markers in s with "None", like "%s" % None.
func Display(s string) string { return strings.ReplaceAll(s, None, "None") }

// StrTruthy is the truth value of an optional string.
func StrTruthy(s string) bool { return s != "" && s != None }

// Repr returns the Python repr() of a str value.
func Repr(s string) string {
	quote := byte('\'')
	if strings.ContainsRune(s, '\'') && !strings.ContainsRune(s, '"') {
		quote = '"'
	}
	var b strings.Builder
	b.WriteByte(quote)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			// Python would have decoded such a byte as a surrogate escape.
			fmt.Fprintf(&b, "\\udc%02x", s[i])
			i++
			continue
		}
		i += size
		switch {
		case r == rune(quote) || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, "\\x%02x", r)
		case r < 0x7f:
			b.WriteRune(r)
		case isPrintable(r):
			b.WriteRune(r)
		case r <= 0xff:
			fmt.Fprintf(&b, "\\x%02x", r)
		case r <= 0xffff:
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			fmt.Fprintf(&b, "\\U%08x", r)
		}
	}
	b.WriteByte(quote)
	return b.String()
}

func isPrintable(r rune) bool {
	if r == ' ' {
		return true
	}
	if unicode.IsSpace(r) {
		return false
	}
	return unicode.IsPrint(r)
}

// IntError is the ValueError raised by int() for an invalid literal.
type IntError struct {
	Base  int
	Value string
}

func (e *IntError) Error() string {
	return fmt.Sprintf("invalid literal for int() with base %d: %s", e.Base, Repr(e.Value))
}

// Int parses s the way Python's int(s, base) does, for base 10 or 0.
// Values outside the int64 range are clamped, which is enough for the
// range checks done by semanage.
func Int(s string, base int) (int64, error) {
	t := strings.TrimFunc(s, unicode.IsSpace)
	neg := false
	if t != "" && (t[0] == '+' || t[0] == '-') {
		neg = t[0] == '-'
		t = t[1:]
	}
	b := 10
	if base == 0 {
		lower := strings.ToLower(t)
		switch {
		case strings.HasPrefix(lower, "0x"):
			b, t = 16, t[2:]
		case strings.HasPrefix(lower, "0o"):
			b, t = 8, t[2:]
		case strings.HasPrefix(lower, "0b"):
			b, t = 2, t[2:]
		}
		// int(x, 0) allows an underscore right after the prefix.
		if b != 10 && strings.HasPrefix(t, "_") {
			t = t[1:]
		}
	}
	if t == "" || t[0] == '_' || t[len(t)-1] == '_' || strings.Contains(t, "__") {
		return 0, &IntError{base, s}
	}
	digits := strings.ReplaceAll(t, "_", "")
	if base == 0 && b == 10 && len(digits) > 1 && digits[0] == '0' && strings.Trim(digits, "0") != "" {
		return 0, &IntError{base, s}
	}
	for _, r := range digits {
		if r > unicode.MaxASCII {
			return 0, &IntError{base, s}
		}
	}
	n, ok := new(big.Int).SetString(digits, b)
	if !ok {
		return 0, &IntError{base, s}
	}
	if neg {
		n.Neg(n)
	}
	if !n.IsInt64() {
		if n.Sign() < 0 {
			return math.MinInt64, nil
		}
		return math.MaxInt64, nil
	}
	return n.Int64(), nil
}

// Truthy reports the Python truth value of an argparse value.
func Truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return StrTruthy(x)
	case int:
		return x != 0
	case int64:
		return x != 0
	case []string:
		return len(x) > 0
	}
	return true
}

// Strerror returns the C library message for an errno value, as used in
// the text of Python OSError exceptions.
func Strerror(errno syscall.Errno) string {
	return C.GoString(C.strerror(C.int(errno)))
}

// OSErrorClass returns the name of the Python OSError subclass that
// corresponds to errno.
func OSErrorClass(errno syscall.Errno) string {
	switch errno {
	case syscall.ENOENT:
		return "FileNotFoundError"
	case syscall.EACCES, syscall.EPERM:
		return "PermissionError"
	case syscall.EEXIST:
		return "FileExistsError"
	case syscall.EISDIR:
		return "IsADirectoryError"
	case syscall.ENOTDIR:
		return "NotADirectoryError"
	case syscall.EPIPE:
		return "BrokenPipeError"
	case syscall.EINTR:
		return "InterruptedError"
	case syscall.ECHILD:
		return "ChildProcessError"
	case syscall.ECONNREFUSED:
		return "ConnectionRefusedError"
	case syscall.ECONNRESET:
		return "ConnectionResetError"
	case syscall.ETIMEDOUT:
		return "TimeoutError"
	}
	return "OSError"
}

// Errno extracts the errno value from a Go error, if there is one.
func Errno(err error) (syscall.Errno, bool) {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno, true
	}
	return 0, false
}

// OSError describes a failed operating-system call the way Python
// reports it: the exception class and str() of the exception.
type OSError struct {
	Errno    syscall.Errno
	Filename string
	HasFile  bool
}

// NewOSError converts a Go error from the os package to an OSError.
func NewOSError(err error) *OSError {
	e := &OSError{Errno: syscall.EIO}
	var pe *os.PathError
	if errors.As(err, &pe) {
		e.Filename, e.HasFile = pe.Path, true
	}
	var le *os.LinkError
	if errors.As(err, &le) {
		e.Filename, e.HasFile = le.Old, true
	}
	if errno, ok := Errno(err); ok {
		e.Errno = errno
	}
	return e
}

// Class is the Python exception class name.
func (e *OSError) Class() string { return OSErrorClass(e.Errno) }

// Strerror is e.args[1] of the Python exception.
func (e *OSError) Strerror() string { return Strerror(e.Errno) }

// Error is str() of the Python exception.
func (e *OSError) Error() string {
	if e.HasFile {
		return fmt.Sprintf("[Errno %d] %s: %s", int(e.Errno), e.Strerror(), Repr(e.Filename))
	}
	return fmt.Sprintf("[Errno %d] %s", int(e.Errno), e.Strerror())
}
