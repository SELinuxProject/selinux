#include "restore.h"
#include <stdarg.h>

/*
 * Log callback for libselinux.  Its messages name the files that appear in
 * the watched directories, and those names are not to be trusted.  Write
 * control characters as octal escapes, so that a file name cannot end the
 * line and start one of its own in whatever collects stderr (the journal,
 * when started by restorecond.service).  Tabs and the newline that ends the
 * message are kept.
 */
static int __attribute__((format(printf, 2, 3)))
log_callback(int type __attribute__((unused)), const char *fmt, ...)
{
	char *msg, *buf, *p;
	int len, i;
	size_t n;
	va_list ap;

	va_start(ap, fmt);
	len = vasprintf(&msg, fmt, ap);
	va_end(ap);
	if (len < 0)
		return -1;

	/* An escaped byte takes four bytes. */
	buf = calloc((size_t)len + 1, 4);
	if (!buf) {
		free(msg);
		return -1;
	}

	for (i = 0, p = buf; i < len; i++) {
		unsigned char c = (unsigned char)msg[i];

		if ((c < 0x20 && c != '\t' && !(c == '\n' && i == len - 1)) ||
		    c == 0x7f)
			p += sprintf(p, "\\%03o", c);
		else
			*p++ = (char)c;
	}

	/* A single write, so that concurrent messages do not interleave. */
	n = (size_t)(p - buf);
	if (fwrite(buf, 1, n, stderr) != n)
		len = -1;

	free(buf);
	free(msg);
	return len;
}

void restore_init(struct restore_opts *opts)
{
	int rc;
	union selinux_callback cb;

	struct selinux_opt selinux_opts[] = {
		{ SELABEL_OPT_VALIDATE, opts->selabel_opt_validate },
		{ SELABEL_OPT_PATH, opts->selabel_opt_path },
		{ SELABEL_OPT_DIGEST, opts->selabel_opt_digest }
	};

	cb.func_log = log_callback;
	selinux_set_callback(SELINUX_CB_LOG, cb);

	opts->hnd = selabel_open(SELABEL_CTX_FILE, selinux_opts, 3);
	if (!opts->hnd) {
		perror(opts->selabel_opt_path);
		exit(1);
	}

	opts->restorecon_flags = 0;
	opts->restorecon_flags =
		opts->nochange | opts->verbose | opts->progress |
		opts->set_specctx | opts->add_assoc | opts->ignore_digest |
		opts->recurse | opts->userealpath | opts->xdev |
		opts->abort_on_error | opts->syslog_changes |
		opts->log_matches | opts->ignore_noent | opts->ignore_mounts |
		opts->skip_multilink;

	/* Use setfiles, restorecon and restorecond own handles */
	selinux_restorecon_set_sehandle(opts->hnd);

	if (opts->rootpath) {
		rc = selinux_restorecon_set_alt_rootpath(opts->rootpath);
		if (rc) {
			fprintf(stderr,
				"selinux_restorecon_set_alt_rootpath error: %s.\n",
				strerror(errno));
			exit(-1);
		}
	}
}
