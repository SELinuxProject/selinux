// SPDX-License-Identifier: GPL-2.0-or-later

// Package pyexc models the Python exceptions through which the Python
// semanage reports errors. The semanage code raises them with panic(),
// and the top level recovers them and turns them into the same
// messages and exit codes as the Python tool (see do_parser() in the
// Python semanage script).
package pyexc

import (
	"fmt"
	"syscall"

	"github.com/SELinuxProject/selinux/go/internal/pyfmt"
)

// SystemExit ends the program with the given exit status, like
// sys.exit().
type SystemExit struct {
	Code int
}

// Exit raises SystemExit.
func Exit(code int) {
	panic(SystemExit{code})
}

// Exception is a Python exception other than SystemExit.
type Exception struct {
	// Class is the exception class, e.g. "ValueError".
	Class string
	// Arg is e.args[0] (for an OSError: e.args[1], the strerror text).
	Arg string
	// Str is str(e).
	Str string
	// OSError is set for OSError and its subclasses.
	OSError bool
}

func (e *Exception) Error() string { return e.Class + ": " + e.Str }

// New returns an exception whose str() is its only argument.
func New(class, msg string) *Exception {
	return &Exception{Class: class, Arg: msg, Str: msg}
}

// ValueError raises a ValueError with a formatted message.
func ValueError(format string, args ...any) {
	msg := format
	if len(args) > 0 {
		msg = fmt.Sprintf(format, args...)
	}
	panic(New("ValueError", msg))
}

// Raise raises an arbitrary exception class.
func Raise(class, msg string) {
	panic(New(class, msg))
}

// FromOSError converts an error from the os package to an OSError
// exception.
func FromOSError(err error) *Exception {
	oe := pyfmt.NewOSError(err)
	return &Exception{Class: oe.Class(), Arg: oe.Strerror(), Str: oe.Error(), OSError: true}
}

// FromErrno is the OSError that PyErr_SetFromErrno() raises.
func FromErrno(errno syscall.Errno) *Exception {
	strerror := "Error"
	if errno != 0 {
		strerror = pyfmt.Strerror(errno)
	}
	return &Exception{Class: pyfmt.OSErrorClass(errno), Arg: strerror,
		Str: fmt.Sprintf("[Errno %d] %s", int(errno), strerror), OSError: true}
}

// RaiseOSError raises the OSError that corresponds to err.
func RaiseOSError(err error) {
	panic(FromOSError(err))
}
