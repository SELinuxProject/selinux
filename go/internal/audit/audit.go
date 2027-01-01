// SPDX-License-Identifier: GPL-2.0-or-later

// Package audit sends the audit records the Python semanage sends
// through the Python audit bindings, using libaudit directly.
package audit

/*
#cgo pkg-config: audit
#include <stdlib.h>
#include <string.h>
#include <libaudit.h>
#include <syslog.h>

// openlog() keeps the ident pointer instead of copying the string,
// so the copy must live as long as the log is open (like the string
// object the Python syslog module keeps a reference to).
static void log_info(const char *ident, const char *msg)
{
	static char *saved_ident;
	if (!saved_ident) {
		saved_ident = strdup(ident);
		if (!saved_ident)
			return;
		openlog(saved_ident, 0, LOG_USER);
	}
	syslog(LOG_INFO, "%s", msg);
}
*/
import "C"

import "unsafe"

// Record types.
const (
	RoleAssign          = int(C.AUDIT_ROLE_ASSIGN)
	RoleRemove          = int(C.AUDIT_ROLE_REMOVE)
	UserMacConfigChange = int(C.AUDIT_USER_MAC_CONFIG_CHANGE)
)

// Open is audit_open(); it returns -1 if the audit system is not
// available, which libaudit's logging functions tolerate.
func Open() int { return int(C.audit_open()) }

// Close is audit_close().
func Close(fd int) { C.audit_close(C.int(fd)) }

type cstrings []*C.char

func (c *cstrings) s(v string) *C.char {
	p := C.CString(v)
	*c = append(*c, p)
	return p
}

func (c cstrings) free() {
	for _, p := range c {
		C.free(unsafe.Pointer(p))
	}
}

// SemanageMessage is audit_log_semanage_message().
func SemanageMessage(fd, typ int, pgname, op, name string, id uint, newSeuser, newRole, newRange, oldSeuser, oldRole, oldRange, host, addr, tty string, result int) {
	var c cstrings
	defer c.free()
	C.audit_log_semanage_message(C.int(fd), C.int(typ), c.s(pgname), c.s(op), c.s(name), C.uint(id),
		c.s(newSeuser), c.s(newRole), c.s(newRange), c.s(oldSeuser), c.s(oldRole), c.s(oldRange),
		c.s(host), c.s(addr), c.s(tty), C.int(result))
}

// UserCommMessage is audit_log_user_comm_message().
func UserCommMessage(fd, typ int, message, comm, host, addr, tty string, result int) {
	var c cstrings
	defer c.free()
	C.audit_log_user_comm_message(C.int(fd), C.int(typ), c.s(message), c.s(comm), c.s(host), c.s(addr), c.s(tty), C.int(result))
}

// EncodeNVString is audit_encode_nv_string(name, value, 0).
func EncodeNVString(name, value string) string {
	var c cstrings
	defer c.free()
	p := C.audit_encode_nv_string(c.s(name), c.s(value), 0)
	if p == nil {
		return ""
	}
	defer C.free(unsafe.Pointer(p))
	return C.GoString(p)
}

// Syslog sends a message with priority LOG_INFO, like Python's
// syslog.syslog(syslog.LOG_INFO, msg) (which opens the log with the
// program name as identifier on first use).
func Syslog(ident, msg string) {
	var c cstrings
	defer c.free()
	C.log_info(c.s(ident), c.s(msg))
}
