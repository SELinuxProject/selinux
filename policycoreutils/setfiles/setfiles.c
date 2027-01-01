#include "restore.h"
#include <stdbool.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio_ext.h>
#include <ctype.h>
#include <regex.h>
#include <sys/vfs.h>
#include <libgen.h>
#ifdef USE_AUDIT
#include <libaudit.h>

#ifndef AUDIT_FS_RELABEL
#define AUDIT_FS_RELABEL 2309
#endif
#endif

static char *policyfile;
static int warn_no_match;
static int null_terminated;
static int request_digest;
static struct restore_opts r_opts;

#define SETFILES "setfiles"
#define RESTORECON "restorecon"
static bool iamrestorecon;

/* Behavior flags determined based on setfiles vs. restorecon */
static int ctx_validate; /* Validate contexts */
static const char *altpath; /* Alternate path to file_contexts */

static __attribute__((__noreturn__)) void usage(const char *const name)
{
	if (iamrestorecon) {
		fprintf(stderr,
			"usage:  %s [-ciIDFUmnprRv0xT] [-e excludedir] pathname...\n"
			"usage:  %s [-ciIDFUmnprRv0xT] [-e excludedir] -f filename\n",
			name, name);
	} else {
		fprintf(stderr,
			"usage:  %s [-diIDlmnpqvACEFUWT] [-e excludedir] [-r alt_root_path] [-c policyfile] spec_file pathname...\n"
			"usage:  %s [-diIDlmnpqvACEFUWT] [-e excludedir] [-r alt_root_path] [-c policyfile] spec_file -f filename\n"
			"usage:  %s -s [-diIDlmnpqvAFUWT] spec_file\n",
			name, name, name);
	}
	exit(-1);
}

static void set_rootpath(const char *arg)
{
	/*
	 * SELINUX_RESTORECON_REALPATH canonicalizes the pathnames to label,
	 * and they are matched against the alternate root as strings, so
	 * the alternate root has to be canonical as well.
	 */
	r_opts.rootpath = realpath(arg, NULL);
	if (!r_opts.rootpath) {
		fprintf(stderr, "%s:  cannot resolve alt_rootpath %s: %s\n",
			r_opts.progname, arg, strerror(errno));
		exit(-1);
	}

	/* Check the canonical name, to catch every spelling of "/". */
	if (strcmp(r_opts.rootpath, "/") == 0) {
		fprintf(stderr, "%s:  invalid alt_rootpath: %s\n",
			r_opts.progname, arg);
		exit(-1);
	}
}

/*
 * Parse a thread count, as given by the -T option or the
 * RESTORECON_THREADS environment variable.  Returns -1 on invalid input.
 */
static int parse_nthreads(const char *str, size_t *nthreads)
{
	unsigned long long value;
	char *endptr;

	/*
	 * Reject anything strtoull(3) would silently accept but that is not
	 * a plain thread count, most notably negative values, which would
	 * otherwise wrap around to a huge number of threads.
	 */
	if (!isdigit((unsigned char)*str))
		return -1;

	errno = 0;
	value = strtoull(str, &endptr, 10);
	if (errno != 0 || *endptr != '\0' || value > SIZE_MAX)
		return -1;

	*nthreads = value;
	return 0;
}

static int canoncon(char **contextp)
{
	char *context = *contextp, *tmpcon;
	int rc = 0;

	if (policyfile) {
		if (sepol_check_context(context) < 0) {
			fprintf(stderr, "invalid context %s\n", context);
			exit(-1);
		}
	} else if (security_canonicalize_context_raw(context, &tmpcon) == 0) {
		free(context);
		*contextp = tmpcon;
	} else if (errno != ENOENT) {
		rc = -1;
	}

	return rc;
}

#ifndef USE_AUDIT
static void audit_mass_relabel(int mass_relabel_errs __attribute__((unused)))
{
#else
static void audit_mass_relabel(int mass_relabel_errs)
{
	int audit_fd = -1;
	int rc = 0;

	audit_fd = audit_open();

	if (audit_fd < 0) {
		fprintf(stderr, "Error connecting to audit system: %s.\n",
			strerror(errno));
		return;
	}

	rc = audit_log_user_message(audit_fd, AUDIT_FS_RELABEL,
				    "op=mass relabel", NULL, NULL, NULL,
				    !mass_relabel_errs);
	if (rc <= 0) {
		fprintf(stderr, "Error sending audit message: %s.\n",
			strerror(errno));
		/* exit(-1); -- don't exit atm. as fix for eff_cap isn't
		 * in most kernels.
		 */
	}
	audit_close(audit_fd);
#endif
}

/*
 * The messages of libselinux name the files that are found, and a file name
 * can hold any byte but '/' and NUL. Write control characters as \ooo, so
 * that a name cannot end the line it is in and start one of its own, or
 * send an escape sequence to the terminal. Tabs and the newline that ends a
 * message are kept.
 */
static int __attribute__((format(printf, 2, 3)))
log_callback(int type, const char *fmt, ...)
{
	char *msg, *buf, *p;
	int len, i;
	FILE *out;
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

	if (type == SELINUX_INFO) {
		out = stdout;
	} else {
		out = stderr;
		fflush(stdout);
		fprintf(out, "%s: ", r_opts.progname);
	}
	if (fputs(buf, out) == EOF)
		len = -1;

	free(buf);
	free(msg);
	return len;
}

int main(int argc, char **argv)
{
	struct stat sb;
	int opt, i = 0;
	const char *input_filename = NULL;
	const char *env_nthreads;
	int use_input_file = 0;
	char *buf = NULL;
	size_t buf_len = 0, nthreads = 0;
	const char *base;
	int errors = 0;
	const char *ropts = "ce:f:hijIDlmno:pqrsvFURW0xT:";
	const char *sopts = "c:de:f:hijIDlmno:pqr:svACEFUR:W0T:";
	const char *opts;
	union selinux_callback cb;
	long unsigned skipped_errors;
	long unsigned relabeled_files;

	/* Initialize variables */
	memset(&r_opts, 0, sizeof(r_opts));
	altpath = NULL;
	null_terminated = 0;
	warn_no_match = 0;
	request_digest = 0;
	policyfile = NULL;
	skipped_errors = 0;
	relabeled_files = 0;

	if (!argv[0]) {
		fprintf(stderr, "Called without required program name!\n");
		exit(-1);
	}
	r_opts.progname = strdup(argv[0]);
	if (!r_opts.progname) {
		fprintf(stderr, "%s:  Out of memory!\n", argv[0]);
		exit(-1);
	}
	base = basename(r_opts.progname);

	/* Common to setfiles and restorecon */
	r_opts.userealpath = SELINUX_RESTORECON_REALPATH;

	if (!strcmp(base, SETFILES)) {
		/*
		 * setfiles:
		 * Recursive descent,
		 * Try to track inode associations for conflict detection,
		 * Does not follow mounts (sets SELINUX_RESTORECON_XDEV),
		 * Validates all file contexts at init time.
		 */
		iamrestorecon = false;
		r_opts.recurse = SELINUX_RESTORECON_RECURSE;
		r_opts.add_assoc = SELINUX_RESTORECON_ADD_ASSOC;
		/* FTS_PHYSICAL and FTS_NOCHDIR are always set by selinux_restorecon(3) */
		r_opts.xdev = SELINUX_RESTORECON_XDEV;
		r_opts.ignore_mounts = 0; /* SELINUX_RESTORECON_IGNORE_MOUNTS */
		ctx_validate = 1;
		opts = sopts;
	} else {
		/*
		 * restorecon:
		 * No recursive descent unless -r/-R,
		 * Do not try to track inode associations for conflict detection,
		 * Follows mounts,
		 * Does lazy validation of contexts upon use.
		 */
		if (strcmp(base, RESTORECON))
			fprintf(stderr,
				"Executed with unrecognized name (%s), defaulting to %s behavior.\n",
				base, RESTORECON);

		iamrestorecon = true;
		r_opts.recurse = 0;
		r_opts.add_assoc = 0;
		r_opts.xdev = 0;
		r_opts.ignore_mounts = 0;
		ctx_validate = 0;
		opts = ropts;

		/* restorecon only:  silent exit if no SELinux.
		 * Allows unconditional execution by scripts.
		 */
		if (is_selinux_enabled() <= 0)
			exit(0);
	}

	/*
	 * An explicit -T option takes precedence over the environment.  An
	 * invalid value is not fatal, so that a bogus setting inherited by
	 * every child process does not break unrelated callers;
	 * parse_nthreads() leaves nthreads alone in that case.
	 */
	env_nthreads = getenv("RESTORECON_THREADS");
	if (env_nthreads && env_nthreads[0] != '\0' &&
	    parse_nthreads(env_nthreads, &nthreads) < 0)
		fprintf(stderr,
			"%s:  invalid RESTORECON_THREADS value \"%s\", ignoring\n",
			r_opts.progname, env_nthreads);

	/* Process any options. */
	while ((opt = getopt(argc, argv, opts)) > 0) {
		switch (opt) {
		case 'c':
			if (iamrestorecon) {
				r_opts.count_relabeled =
					SELINUX_RESTORECON_COUNT_RELABELED;
				break;
			} else {
				FILE *policystream;

				policyfile = optarg;

				policystream = fopen(policyfile, "r");
				if (!policystream) {
					fprintf(stderr,
						"Error opening %s: %s\n",
						policyfile, strerror(errno));
					exit(-1);
				}
				__fsetlocking(policystream,
					      FSETLOCKING_BYCALLER);

				if (sepol_set_policydb_from_file(policystream) <
				    0) {
					fprintf(stderr,
						"Error reading policy %s: %s\n",
						policyfile, strerror(errno));
					exit(-1);
				}
				fclose(policystream);

				ctx_validate = 1;
				break;
			}
		case 'e':
			if (lstat(optarg, &sb) < 0 && errno != EACCES) {
				fprintf(stderr,
					"Can't stat exclude path \"%s\", %s - ignoring.\n",
					optarg, strerror(errno));
				break;
			}
			exclude_directory(r_opts.progname, optarg);
			break;
		case 'f':
			use_input_file = 1;
			input_filename = optarg;
			break;
		case 'd':
			r_opts.debug = 1;
			r_opts.log_matches = SELINUX_RESTORECON_LOG_MATCHES;
			break;
		case 'i':
			r_opts.ignore_noent = SELINUX_RESTORECON_IGNORE_NOENTRY;
			break;
		case 'j':
			r_opts.skip_multilink =
				SELINUX_RESTORECON_SKIP_MULTILINK;
			break;
		case 'I': /* Force label check by ignoring directory digest. */
			r_opts.ignore_digest = SELINUX_RESTORECON_IGNORE_DIGEST;
			request_digest = 1;
			break;
		case 'D': /*
			   * Request file_contexts digest in selabel_open
			   * This will effectively enable usage of the
			   * security.restorecon_last extended attribute.
			   */
			request_digest = 1;
			break;
		case 'l':
			r_opts.syslog_changes =
				SELINUX_RESTORECON_SYSLOG_CHANGES;
			break;
		case 'C':
			r_opts.count_errors = SELINUX_RESTORECON_COUNT_ERRORS;
			break;
		case 'E':
			r_opts.conflict_error =
				SELINUX_RESTORECON_CONFLICT_ERROR;
			break;
		case 'F':
			r_opts.set_specctx =
				SELINUX_RESTORECON_SET_SPECFILE_CTX;
			break;
		case 'U':
			r_opts.set_user_role = SELINUX_RESTORECON_SET_USER_ROLE;
			break;
		case 'm':
			r_opts.ignore_mounts = SELINUX_RESTORECON_IGNORE_MOUNTS;
			break;
		case 'n':
			r_opts.nochange = SELINUX_RESTORECON_NOCHANGE;
			break;
		case 'o': /* Deprecated */
			fprintf(stderr, "%s: -o option no longer supported\n",
				r_opts.progname);
			break;
		case 'q':
			/* Deprecated - Was only used to say whether print
			 * filespec_eval() params. Now uses verbose flag.
			 */
			break;
		case 'R':
		case 'r':
			if (iamrestorecon) {
				r_opts.recurse = SELINUX_RESTORECON_RECURSE;
				break;
			}

			if (lstat(optarg, &sb) < 0 && errno != EACCES) {
				fprintf(stderr,
					"Can't stat alt_root_path \"%s\", %s\n",
					optarg, strerror(errno));
				exit(-1);
			}

			if (r_opts.rootpath) {
				fprintf(stderr,
					"%s: only one -r can be specified\n",
					argv[0]);
				exit(-1);
			}
			set_rootpath(optarg);
			break;
		case 's':
			use_input_file = 1;
			input_filename = "-";
			r_opts.add_assoc = 0;
			break;
		case 'v':
			if (r_opts.progress) {
				fprintf(stderr,
					"Progress and Verbose mutually exclusive\n");
				usage(argv[0]);
			}
			r_opts.verbose = SELINUX_RESTORECON_VERBOSE;
			break;
		case 'p':
			if (r_opts.verbose) {
				fprintf(stderr,
					"Progress and Verbose mutually exclusive\n");
				usage(argv[0]);
			}
			r_opts.progress = SELINUX_RESTORECON_PROGRESS;
			break;
		case 'W':
			warn_no_match = 1; /* Print selabel_stats() */
			break;
		case '0':
			null_terminated = 1;
			break;
		case 'x':
			r_opts.xdev = SELINUX_RESTORECON_XDEV;
			break;
		case 'T':
			if (parse_nthreads(optarg, &nthreads) < 0)
				usage(argv[0]);
			break;
		case 'A':
			r_opts.add_assoc = 0;
			break;
		case 'h':
		case '?':
			usage(argv[0]);
		}
	}

	for (i = optind; i < argc; i++) {
		if (!strcmp(argv[i], "/"))
			r_opts.mass_relabel = SELINUX_RESTORECON_MASS_RELABEL;
	}

	cb.func_log = log_callback;
	selinux_set_callback(SELINUX_CB_LOG, cb);

	if (!iamrestorecon) {
		if (policyfile) {
			if (optind > (argc - 1))
				usage(argv[0]);
		} else if (use_input_file) {
			if (optind != (argc - 1)) {
				/* Cannot mix with pathname arguments. */
				usage(argv[0]);
			}
		} else {
			if (optind > (argc - 2))
				usage(argv[0]);
		}

		/* Use our own invalid context checking function so that
		 * we can support either checking against the active policy or
		 * checking against a binary policy file.
		 */
		cb.func_validate = canoncon;
		selinux_set_callback(SELINUX_CB_VALIDATE, cb);

		/* With an empty spec file, use the default file contexts. */
		altpath = argv[optind][0] ? argv[optind] : NULL;

		if (altpath && stat(altpath, &sb) < 0) {
			perror(altpath);
			exit(-1);
		}
		if (altpath && !S_ISREG(sb.st_mode)) {
			fprintf(stderr,
				"%s:  spec file %s is not a regular file.\n",
				argv[0], altpath);
			exit(-1);
		}

		optind++;
	} else if (argc < 2)
		usage(argv[0]);

	/* Set selabel_open options. */
	r_opts.selabel_opt_validate = (ctx_validate ? (char *)1 : NULL);
	r_opts.selabel_opt_digest = (request_digest ? (char *)1 : NULL);
	r_opts.selabel_opt_path = altpath;

	restore_init(&r_opts);

	if (use_input_file) {
		FILE *f = stdin;
		ssize_t len;
		int delim;

		if (strcmp(input_filename, "-") != 0)
			f = fopen(input_filename, "r");

		if (f == NULL) {
			fprintf(stderr, "Unable to open %s: %s\n",
				input_filename, strerror(errno));
			usage(argv[0]);
		}
		__fsetlocking(f, FSETLOCKING_BYCALLER);

		delim = (null_terminated != 0) ? '\0' : '\n';
		while ((len = getdelim(&buf, &buf_len, delim, f)) > 0) {
			if (buf[len - 1] == delim)
				buf[len - 1] = '\0';
			if (!strcmp(buf, "/")) {
				r_opts.mass_relabel =
					SELINUX_RESTORECON_MASS_RELABEL;
				r_opts.restorecon_flags |=
					SELINUX_RESTORECON_MASS_RELABEL;
			}
			/*
			 * Names separated by null characters, such as the
			 * output of find -print0, are literal pathnames and
			 * may be chosen by whoever owns the files: never
			 * expand them as glob(3) patterns, and do not
			 * follow the links of other users in them.
			 */
			if (null_terminated)
				errors |= process_literal(buf, &r_opts,
							  nthreads,
							  &skipped_errors,
							  &relabeled_files) < 0;
			else
				errors |= process_glob(buf, &r_opts, nthreads,
						       &skipped_errors,
						       &relabeled_files) < 0;
		}
		if (strcmp(input_filename, "-") != 0)
			fclose(f);
	} else {
		for (i = optind; i < argc; i++)
			errors |= process_glob(argv[i], &r_opts, nthreads,
					       &skipped_errors,
					       &relabeled_files) < 0;
	}

	if (r_opts.mass_relabel && !r_opts.nochange)
		audit_mass_relabel(errors || skipped_errors);

	if (warn_no_match)
		selabel_stats(r_opts.hnd);

	selabel_close(r_opts.hnd);
	restore_finish();

	if (r_opts.progress)
		fprintf(stdout, "\n");

	/* Output relabeled file count if requested */
	if (r_opts.count_relabeled) {
		printf("Relabeled %lu files\n", relabeled_files);

		/* Set exit code to 0 if at least one file was relabeled */
		exit(errors ? -1 : relabeled_files ? 0 : 1);
	}

	exit(errors ? -1 : skipped_errors ? 1 : 0);
}
