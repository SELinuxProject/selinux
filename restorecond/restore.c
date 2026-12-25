#include "restore.h"
#include "restorecond.h"
#include <fcntl.h>
#include <stdarg.h>
#include <unistd.h>

/*
 * What selabel_open(3) reads for a file contexts path: each specification
 * file in its text and compiled form, and the two substitution files.
 */
static const char *const fc_inputs[] = {
	"",	  ".bin",	".homedirs", ".homedirs.bin",
	".local", ".local.bin", ".subs",     ".subs_dist",
};
#define FC_INPUTS (sizeof(fc_inputs) / sizeof(fc_inputs[0]))

/* The inputs as they were when opts->hnd was opened. */
static struct stat fc_loaded[FC_INPUTS];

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

static void fc_stat(const struct restore_opts *opts, struct stat *sb)
{
	const char *path = opts->selabel_opt_path;
	char buf[PATH_MAX];
	size_t i;
	int fd, len;

	/* An input that cannot be opened is one that is not there. */
	memset(sb, 0, FC_INPUTS * sizeof(*sb));
	if (!path)
		path = selinux_file_context_path();
	if (!path)
		return;

	for (i = 0; i < FC_INPUTS; i++) {
		len = snprintf(buf, sizeof(buf), "%s%s", path, fc_inputs[i]);
		if (len < 0 || (size_t)len >= sizeof(buf))
			continue;
		fd = selinux_policy_open(buf, O_RDONLY | O_CLOEXEC);
		if (fd < 0)
			continue;
		if (fstat(fd, &sb[i]) < 0)
			memset(&sb[i], 0, sizeof(sb[i]));
		close(fd);
	}
}

static int fc_changed(const struct stat *a, const struct stat *b)
{
	return a->st_dev != b->st_dev || a->st_ino != b->st_ino ||
	       a->st_size != b->st_size ||
	       a->st_mtim.tv_sec != b->st_mtim.tv_sec ||
	       a->st_mtim.tv_nsec != b->st_mtim.tv_nsec ||
	       a->st_ctim.tv_sec != b->st_ctim.tv_sec ||
	       a->st_ctim.tv_nsec != b->st_ctim.tv_nsec;
}

static struct selabel_handle *restore_open(const struct restore_opts *opts)
{
	struct selinux_opt selinux_opts[] = {
		{ SELABEL_OPT_VALIDATE, opts->selabel_opt_validate },
		{ SELABEL_OPT_PATH, opts->selabel_opt_path },
		{ SELABEL_OPT_DIGEST, opts->selabel_opt_digest }
	};

	return selabel_open(SELABEL_CTX_FILE, selinux_opts, 3);
}

/*
 * A label handle is a snapshot of the file contexts, and restorecond
 * outlives many changes to them (semanage fcontext, policy updates).
 * Reopen the handle when its inputs have changed, so that files are
 * labeled by the installed file contexts and not by the ones from the
 * time restorecond was started.
 */
void restore_refresh(struct restore_opts *opts)
{
	struct stat sb[FC_INPUTS];
	struct selabel_handle *hnd;
	size_t i;

	fc_stat(opts, sb);
	for (i = 0; i < FC_INPUTS; i++)
		if (fc_changed(&sb[i], &fc_loaded[i]))
			break;
	if (i == FC_INPUTS)
		return;

	hnd = restore_open(opts);
	if (!hnd) {
		/* Keep the old handle and try again on the next event. */
		if (!run_as_user)
			syslog(LOG_ERR, "Unable to reload file contexts (%s)",
			       strerror(errno));
		else
			fprintf(stderr, "Unable to reload file contexts (%s)\n",
				strerror(errno));
		return;
	}

	/* This also closes the handle that was in use. */
	selinux_restorecon_set_sehandle(hnd);
	opts->hnd = hnd;
	memcpy(fc_loaded, sb, sizeof(sb));
}

void restore_init(struct restore_opts *opts)
{
	int rc;
	union selinux_callback cb;

	cb.func_log = log_callback;
	selinux_set_callback(SELINUX_CB_LOG, cb);

	fc_stat(opts, fc_loaded);
	opts->hnd = restore_open(opts);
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
