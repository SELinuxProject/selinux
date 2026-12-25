/* Author: James Athey
 */

/* Never build rpm_execcon interface */
#ifndef DISABLE_RPM
#define DISABLE_RPM
#endif

%module selinux
%begin %{
	/* For O_PATH. The same value as in pyconfig.h, which may define it. */
	#ifndef _GNU_SOURCE
	#define _GNU_SOURCE 1
	#endif
%}
%{
	#include <fcntl.h>
	#include "selinux/selinux.h"
%}

/* For chcon() below: PyPy lacks os.O_PATH, and the value depends on the arch. */
%constant int _O_PATH = O_PATH;

%pythoncode %{

import shutil
import os

DISABLED = -1
PERMISSIVE = 0
ENFORCING = 1

def restorecon(path, recursive=False, verbose=False, force=False, nthreads=1):
    """ Restore SELinux context on a given path

    Arguments:
    path -- The pathname for the file or directory to be relabeled.

    Keyword arguments:
    recursive -- Change files and directories file labels recursively (default False)
    verbose -- Show changes in file labels (default False)
    force -- Force reset of context to match file_context for customizable files,
    and the default file context, changing the user, role, range portion  as well
    as the type (default False)
    nthreads -- The number of threads to use during relabeling, or 0 to use as many
    threads as there are online CPU cores (default 1)
    """

    restorecon_flags = SELINUX_RESTORECON_IGNORE_DIGEST | SELINUX_RESTORECON_REALPATH
    if recursive:
        restorecon_flags |= SELINUX_RESTORECON_RECURSE
    if verbose:
        restorecon_flags |= SELINUX_RESTORECON_VERBOSE
    if force:
        restorecon_flags |= SELINUX_RESTORECON_SET_SPECFILE_CTX
    selinux_restorecon_parallel(os.path.expanduser(path), restorecon_flags, nthreads)

def chcon(path, context, recursive=False):
    """ Set the SELinux context on a given path

    Keyword arguments:
    recursive -- Also set the context on everything below path, without
    following symbolic links, except for path itself (default False). Path is
    looked up once, before anything is labeled, and each entry is named relative
    to the open descriptor of its directory in /proc/self/fd, so that a file
    replaced by a symbolic link in the meantime does not lead outside of the
    directory. If path is a symbolic link, the link that was found is labeled,
    and the directory is the one that it leads to when its target is looked up
    next. If path is replaced before the directory is opened, either this has
    no effect, or OSError is raised and nothing is labeled. Without /proc,
    pathnames are used for the entries, as in selinux_restorecon(3), and for
    path itself unless it is a directory.
    """
    import errno
    import stat

    if not recursive:
        lsetfilecon(path, context)
        return
    if not path:
        raise OSError(errno.ENOENT, os.strerror(errno.ENOENT), path)

    # Names must be of the type of path, str or bytes.
    dot = b"." if isinstance(path, bytes) else "."
    have_proc = os.path.isdir("/proc/self/fd")
    fds = []

    def open_fd(name, flags, dir_fd=None):
        fds.append(os.open(name, flags | os.O_CLOEXEC, dir_fd=dir_fd))
        return fds[-1]

    try:
        # Look at path once: it could be replaced before a second look. Keep
        # its parent, too, as the target of a link can be relative to it.
        parent = open_fd(os.path.dirname(path) or dot,
                         _O_PATH | os.O_DIRECTORY)
        name = os.path.basename(path) or dot
        pinned = open_fd(name, _O_PATH | os.O_NOFOLLOW, parent)
        observed = os.fstat(pinned)
        is_link = stat.S_ISLNK(observed.st_mode)
        if is_link:
            try:
                observed = os.stat(os.readlink(dot[:0], dir_fd=pinned),
                                   dir_fd=parent)
            except OSError:
                pass

        top = None
        if stat.S_ISDIR(observed.st_mode):
            # Let the kernel follow the link: it may refuse to, see
            # fs.protected_symlinks in proc_sys_fs(5).
            top = open_fd(name, os.O_RDONLY | os.O_DIRECTORY |
                          (0 if is_link else os.O_NOFOLLOW), parent)
            if not os.path.samestat(observed, os.fstat(top)):
                raise OSError(errno.ESTALE, "Directory was replaced", path)
            if not have_proc:
                realpath = os.path.realpath(path)

        if top is not None and not is_link:
            fsetfilecon(top, context)
        elif have_proc:
            # This needs /proc for a descriptor opened with O_PATH.
            fsetfilecon(pinned, context)
        else:
            lsetfilecon(path, context)
        if top is None:
            return

        for root, dirs, files, dirfd in os.fwalk(dot, dir_fd=top):
            if have_proc:
                root = "/proc/self/fd/%d" % dirfd
                if isinstance(path, bytes):
                    root = os.fsencode(root)
            else:
                root = os.path.normpath(os.path.join(realpath, root))
            for name in files + dirs:
                lsetfilecon(os.path.join(root, name), context)
    finally:
        for fd in fds:
            os.close(fd)

def copytree(src, dest):
    """ An SELinux-friendly shutil.copytree method """
    shutil.copytree(src, dest)
    restorecon(dest, recursive=True)

def install(src, dest):
    """ An SELinux-friendly shutil.move method """
    # move() tells where src ended up, which is a name in dest when dest
    # is a directory.  None means that dest is src itself.
    path = shutil.move(src, dest) or dest
    restorecon(path, recursive=True)

def policy_open(path, mode="r", **kwargs):
    """ Open a policy configuration file for reading, searching fallback configuration roots (see selinux_policy_open(3)). Returns a file object """
    def opener(name, flags):
        return selinux_policy_open(name, os.O_RDONLY | os.O_CLOEXEC)

    return open(os.fspath(path), mode, opener=opener, **kwargs)
%}

/* security_get_boolean_names() typemap */
%typemap(argout) (char ***names, int *len) {
	PyObject* list = PyList_New(*$2);
	int i;
	for (i = 0; i < *$2; i++) {
		PyList_SetItem(list, i, PyUnicode_FromString((*$1)[i]));
	}
	$result = SWIG_AppendOutput($result, list);
}

/* return a sid along with the result */
%typemap(argout) (security_id_t * sid) {
	if (*$1) {
                %append_output(SWIG_NewPointerObj(*$1, $descriptor(security_id_t), 0));
	} else {
		Py_INCREF(Py_None);
		%append_output(Py_None);
	}
}

%typemap(in,numinputs=0) security_id_t *(security_id_t temp) {
  $1 = &temp;
}

/*
 * Auto-supply NULL for the opaque auditdata parameter on avc_has_perm(),
 * avc_audit(), and selinux_check_access(); it is not usable from Python.
 * Restricted by parameter name so that it does not swallow other void * args.
 */
%typemap(in, numinputs=0) void *auditdata {
	$1 = NULL;
}

/*
 * security_load_policy(const void *data, size_t len) accept any
 * object exposing the buffer protocol (bytes, bytearray, mmap, ...)
 * as a single Python argument.
 */
%typemap(in) (const void *data, size_t len)(Py_buffer view) {
	view.obj = NULL;
	if (PyObject_GetBuffer($input, &view, PyBUF_SIMPLE) < 0)
		SWIG_fail;
	$1 = view.buf;
	$2 = (size_t)view.len;
}
%typemap(freearg) (const void *data, size_t len) {
	PyBuffer_Release(&view$argnum);
 }

/* Makes security_compute_user() return a Python list of contexts */
%typemap(argout) (char ***con) {
	PyObject* plist;
	int i, len = 0;
	
	if (*$1) {
		while((*$1)[len])
			len++;
		plist = PyList_New(len);
		for (i = 0; i < len; i++) {
			PyList_SetItem(plist, i, PyUnicode_FromString((*$1)[i]));
		}
	} else {
		plist = PyList_New(0);
	}

	$result = SWIG_AppendOutput($result, plist);
}

/* Makes functions in get_context_list.h return a Python list of contexts */
%typemap(argout) (char ***list) {
	PyObject* plist;
	int i;
	
	if (*$1) {
		plist = PyList_New(result);
		for (i = 0; i < result; i++) {
			PyList_SetItem(plist, i, PyUnicode_FromString((*$1)[i]));
		}
	} else {
		plist = PyList_New(0);
	}
	/* Only return the Python list, don't need to return the length anymore */
	$result = plist;
}

%typemap(in,noblock=1,numinputs=0) char ** (char * temp = 0) {
	$1 = &temp;
}
%typemap(freearg,match="in") char ** "";
%typemap(argout,noblock=1) char ** {
	if (*$1) {
		%append_output(SWIG_FromCharPtr(*$1));
		freecon(*$1);
	}
	else {
		Py_INCREF(Py_None);
		%append_output(Py_None);
	}
}

%typemap(in,noblock=1,numinputs=0) char ** (char * temp = 0) {
	$1 = &temp;
}
%typemap(freearg,match="in") char ** "";
%typemap(argout,noblock=1) char ** {
	if (*$1) {
		%append_output(SWIG_FromCharPtr(*$1));
		free(*$1);
	}
	else {
		Py_INCREF(Py_None);
		%append_output(Py_None);
	}
}

%include "selinuxswig_python_exception.i"
%include "selinuxswig.i"
