// SPDX-License-Identifier: GPL-2.0-or-later

// Command semanage manages local customizations of the SELinux policy.
// It is a drop-in replacement for the Python semanage tool: the command
// line, the output, the exit status, the stored data and the audit
// records are the same; see go/README.md.
package main

/*
#include <stdio.h>
*/
import "C"

import (
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/SELinuxProject/selinux/go/internal/cli"
	"github.com/SELinuxProject/selinux/go/internal/pyexc"
	"github.com/SELinuxProject/selinux/go/internal/pyfmt"
	"github.com/SELinuxProject/selinux/go/internal/pyio"
)

func exit(code int) {
	early := pyio.FlushedBeforeExit()
	err := pyio.Flush()
	// messages libsemanage printed with C stdio; the Python interpreter
	// flushes them when it exits, after its own output
	C.fflush(nil)
	if err != nil {
		if errno, ok := pyfmt.Errno(err); ok && errno == syscall.EPIPE {
			if early && code == 0 {
				// The output did not fit in the buffer, so the
				// (slower) Python tool would have hit the closed
				// pipe while running, in do_parser().
				io.WriteString(os.Stderr, "BrokenPipeError: [Errno 32] Broken pipe\n")
				code = 1
			} else {
				// what the Python interpreter does when flushing
				// standard output fails at exit
				io.WriteString(os.Stderr, "Exception ignored on flushing sys.stdout:\nBrokenPipeError: [Errno 32] Broken pipe\n")
				code = 120
			}
		}
	}
	os.Exit(code)
}

func init() {
	// All C library calls run on one thread, so that errno carries
	// over between them as in the single-threaded Python process; the
	// Python bindings report failures with whatever errno is left.
	runtime.LockOSThread()
}

func main() {
	// Like Python, report a closed pipe as an error instead of dying
	// from SIGPIPE.
	signal.Ignore(syscall.SIGPIPE)
	// Python's KeyboardInterrupt handler in do_parser() exits with 0.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt)
	go func() {
		<-sigs
		os.Exit(0)
	}()

	pyio.WriteError = func(err error) {
		if errno, ok := pyfmt.Errno(err); ok {
			panic(pyexc.FromErrno(errno))
		}
		panic(pyexc.FromOSError(err))
	}

	defer func() {
		r := recover()
		if r == nil {
			exit(0)
		}
		switch e := r.(type) {
		case pyexc.SystemExit:
			exit(e.Code)
		case *pyexc.Exception:
			pyio.WriteError = func(error) {}
			switch {
			case e.Class == "BrokenPipeError":
				fmt.Fprintf(os.Stderr, "%s: %s\n", e.Class, e.Str)
				// discard the rest of the output, like do_parser()
				// redirecting stdout to /dev/null
				if f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0); err == nil {
					pyio.RedirectStdout(f)
				}
				exit(1)
			case e.OSError:
				fmt.Fprintf(os.Stderr, "%s: %s\n", e.Class, e.Arg)
				exit(1)
			case e.Class == "ValueError" || e.Class == "KeyError" || e.Class == "RuntimeError":
				fmt.Fprintf(os.Stderr, "%s: %s\n", e.Class, e.Arg)
				exit(1)
			default:
				// an uncaught Python exception: traceback, status 1
				fmt.Fprintf(os.Stderr, "Traceback (most recent call last):\n%s: %s\n", e.Class, e.Str)
				exit(1)
			}
		default:
			panic(r)
		}
	}()
	cli.Run(os.Args)
}
