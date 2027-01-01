// SPDX-License-Identifier: GPL-2.0-or-later

// Package selinux wraps the few libselinux functions semanage uses.
package selinux

/*
#cgo pkg-config: libselinux
#include <stdlib.h>
#include <fcntl.h>
#include <selinux/selinux.h>
#include <selinux/get_context_list.h>
#include <errno.h>

static int get_errno(void) { return errno; }
*/
import "C"

import (
	"os"
	"syscall"
	"unsafe"
)

// Errno returns the current C errno value; the Python bindings raise
// OSError with it when a function fails.
func Errno() syscall.Errno { return syscall.Errno(C.get_errno()) }

// GetPolicyType returns the policy type in use (SELINUXTYPE).
func GetPolicyType() (string, error) {
	var p *C.char
	if C.selinux_getpolicytype(&p) < 0 {
		return "", Errno()
	}
	defer C.free(unsafe.Pointer(p))
	return C.GoString(p), nil
}

// Path is selinux_path() ("/etc/selinux/").
func Path() string { return C.GoString(C.selinux_path()) }

// PolicyRoot is selinux_policy_root().
func PolicyRoot() string { return C.GoString(C.selinux_policy_root()) }

// SetPolicyRoot is selinux_set_policy_root().
func SetPolicyRoot(path string) error {
	cs := C.CString(path)
	defer C.free(unsafe.Pointer(cs))
	if C.selinux_set_policy_root(cs) < 0 {
		return Errno()
	}
	return nil
}

// BinaryPolicyPath is selinux_binary_policy_path().
func BinaryPolicyPath() string { return C.GoString(C.selinux_binary_policy_path()) }

// FileContextSubsPath is selinux_file_context_subs_path().
func FileContextSubsPath() string { return C.GoString(C.selinux_file_context_subs_path()) }

// FileContextSubsDistPath is selinux_file_context_subs_dist_path().
func FileContextSubsDistPath() string {
	return C.GoString(C.selinux_file_context_subs_dist_path())
}

// PolicyOpen opens a policy configuration file for reading, searching
// the fallback configuration roots, like selinux.policy_open().
func PolicyOpen(path string) (*os.File, error) {
	cs := C.CString(path)
	defer C.free(unsafe.Pointer(cs))
	fd, err := C.selinux_policy_open(cs, C.O_RDONLY|C.O_CLOEXEC)
	if fd < 0 {
		if err == nil {
			err = syscall.EIO
		}
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// RawToTrans is selinux_raw_to_trans_context().
func RawToTrans(raw string) (string, int, error) {
	cs := C.CString(raw)
	defer C.free(unsafe.Pointer(cs))
	var out *C.char
	rc := C.selinux_raw_to_trans_context(cs, &out)
	if rc < 0 {
		return "", int(rc), Errno()
	}
	if rc != 0 {
		return "", int(rc), nil
	}
	defer C.freecon(out)
	return C.GoString(out), 0, nil
}

// TransToRaw is selinux_trans_to_raw_context().
func TransToRaw(trans string) (string, int, error) {
	cs := C.CString(trans)
	defer C.free(unsafe.Pointer(cs))
	var out *C.char
	rc := C.selinux_trans_to_raw_context(cs, &out)
	if rc < 0 {
		return "", int(rc), Errno()
	}
	if rc != 0 {
		return "", int(rc), nil
	}
	defer C.freecon(out)
	return C.GoString(out), 0, nil
}

// GetSeuserByName is getseuserbyname(); it returns the SELinux user and
// level ("" when unknown), like the Python binding does.
func GetSeuserByName(name string) (string, string, error) {
	cs := C.CString(name)
	defer C.free(unsafe.Pointer(cs))
	var seuser, level *C.char
	if C.getseuserbyname(cs, &seuser, &level) < 0 {
		return "", "", Errno()
	}
	defer C.free(unsafe.Pointer(seuser))
	defer C.free(unsafe.Pointer(level))
	return C.GoString(seuser), C.GoString(level), nil
}

// BooleanNames is security_get_boolean_names().
func BooleanNames() ([]string, bool) {
	var names **C.char
	var n C.int
	if C.security_get_boolean_names(&names, &n) < 0 {
		return nil, false
	}
	list := unsafe.Slice(names, int(n))
	res := make([]string, int(n))
	for i, p := range list {
		res[i] = C.GoString(p)
		C.free(unsafe.Pointer(p))
	}
	C.free(unsafe.Pointer(names))
	return res, true
}

// BooleanPending is security_get_boolean_pending().
func BooleanPending(name string) (int, error) {
	cs := C.CString(name)
	defer C.free(unsafe.Pointer(cs))
	v := int(C.security_get_boolean_pending(cs))
	if v < 0 {
		return v, Errno()
	}
	return v, nil
}

// BooleanActive is security_get_boolean_active().
func BooleanActive(name string) (int, error) {
	cs := C.CString(name)
	defer C.free(unsafe.Pointer(cs))
	v := int(C.security_get_boolean_active(cs))
	if v < 0 {
		return v, Errno()
	}
	return v, nil
}

// BooleanSub is selinux_boolean_sub().
func BooleanSub(name string) string {
	cs := C.CString(name)
	defer C.free(unsafe.Pointer(cs))
	out := C.selinux_boolean_sub(cs)
	if out == nil {
		return name
	}
	defer C.free(unsafe.Pointer(out))
	return C.GoString(out)
}
