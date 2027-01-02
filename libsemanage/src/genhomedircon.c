/* Author: Mark Goldman	  <mgoldman@tresys.com>
 * 	   Paul Rosenfeld <prosenfeld@tresys.com>
 * 	   Todd C. Miller <tmiller@tresys.com>
 *
 * Copyright (C) 2007 Tresys Technology, LLC
 *
 *  This library is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU Lesser General Public License as
 *  published by the Free Software Foundation; either version 2.1 of the
 *  License, or (at your option) any later version.
 *
 *  This library is distributed in the hope that it will be useful, but
 *  WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 *  Lesser General Public License for more details.
 *
 *  You should have received a copy of the GNU Lesser General Public
 *  License along with this library; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA
 *  02110-1301  USA
 */

#include <semanage/handle.h>
#include <semanage/seusers_policy.h>
#include <semanage/users_policy.h>
#include <semanage/user_record.h>
#include <semanage/fcontext_record.h>
#include <semanage/fcontexts_policy.h>
#include <sepol/context.h>
#include <sepol/context_record.h>
#include "fcontext_internal.h"
#include "semanage_store.h"
#include "seuser_internal.h"
#include "user_internal.h"
#include "debug.h"

#include "utilities.h"
#include "genhomedircon.h"
#include "path_subs.h"

#include <selinux/selinux.h>

#include <assert.h>
#include <ctype.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <paths.h>
#include <pwd.h>
#include <errno.h>
#include <unistd.h>
#include <grp.h>
#include <search.h>

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>

/* paths used in get_home_dirs() */
#define PATH_ETC_USERADD "/etc/default/useradd"
#define PATH_ETC_LIBUSER "/etc/libuser.conf"
#define PATH_DEFAULT_HOME "/home"
#define PATH_EXPORT_HOME "/export/home"
#define PATH_ETC_LOGIN_DEFS "/etc/login.defs"

/* other paths */
#define PATH_SHELLS_FILE "/etc/shells"
#define PATH_NOLOGIN_SHELL "/sbin/nologin"

/* fallback values */
#define FALLBACK_MINUID 1000
#define FALLBACK_MAXUID 60000
#define FALLBACK_LU_UIDNUMBER 500

/* comments written to context file */
#define COMMENT_FILE_CONTEXT_HEADER                                \
	"#\n#\n# "                                                 \
	"User-specific file contexts, generated via libsemanage\n" \
	"# use semanage command to manage system users to change"  \
	" the file_context\n#\n#\n"

#define COMMENT_USER_HOME_CONTEXT           \
	"\n\n#\n# Home Context for user %s" \
	"\n#\n\n"

/* placeholders used in the template file
   which are searched for and replaced */
#define TEMPLATE_HOME_ROOT "HOME_ROOT"
#define TEMPLATE_HOME_DIR "HOME_DIR"
/* these are legacy */
#define TEMPLATE_USER "USER"
#define TEMPLATE_ROLE "ROLE"
/* new names */
#define TEMPLATE_USERNAME "%{USERNAME}"
#define TEMPLATE_USERID "%{USERID}"

#define FALLBACK_SENAME "user_u"
#define FALLBACK_PREFIX "user"
#define FALLBACK_LEVEL "s0"
#define FALLBACK_NAME "[^/]+"
#define FALLBACK_UIDGID "[0-9]+"
#define DEFAULT_LOGIN "__default__"

#define CONTEXT_NONE "<<none>>"

typedef struct user_entry {
	char *name;
	char *name_re;
	char *uid;
	char *gid;
	char *sename;
	char *prefix;
	char *home;
	char *level;
	char *login;
	char *homedir_role;
	struct user_entry *next;
} genhomedircon_user_entry_t;

typedef struct {
	const char *fcfilepath;
	int usepasswd;
	const char *homedir_template_path;
	genhomedircon_user_entry_t *fallback;
	semanage_handle_t *h_semanage;
	sepol_policydb_t *policydb;
	/* path substitution rules (see file_contexts.subs(5)) used to
	 * canonicalize home directory paths */
	semanage_path_subs_t *local_subs;
	semanage_path_subs_t *dist_subs;
	/* the home roots that get_home_dirs() found, for add_user() */
	semanage_list_t *home_roots;
} genhomedircon_settings_t;

typedef struct {
	const char *search_for;
	const char *replace_with;
} replacement_pair_t;

typedef struct {
	semanage_handle_t *h_semanage;
	const char *dir;
	int matched;
	/* a home root that dir is below: a file context for a whole tree
	 * that holds it does not count as one for dir */
	const char *within;
} fc_match_handle_t;

typedef struct IgnoreDir {
	struct IgnoreDir *next;
	char *dir;
} ignoredir_t;

static ignoredir_t *ignore_head = NULL;

static void ignore_free(void)
{
	ignoredir_t *next;

	while (ignore_head) {
		next = ignore_head->next;
		free(ignore_head->dir);
		free(ignore_head);
		ignore_head = next;
	}
}

/* Remove repeated and trailing slashes from a home directory path in
 * place.  libselinux does the same to every path it looks up, so a file
 * context entry generated from a path that still has them never matches. */
static void normalize_homedir(char *path)
{
	char *src = path, *dst = path;

	while (*src) {
		*dst++ = *src;
		if (*src++ == '/') {
			while (*src == '/')
				src++;
		}
	}
	if (dst > path + 1 && dst[-1] == '/')
		dst--;
	*dst = '\0';
}

static int ignore_setup(const char *ignoredirs)
{
	char *copy, *tok, *saveptr = NULL;
	ignoredir_t *ptr = NULL;
	size_t len;

	/* The list belongs to the handle's configuration and is used again
	 * by every later commit, so tokenize a copy and leave it intact. */
	copy = strdup(ignoredirs);
	if (!copy)
		return -1;

	for (tok = strtok_r(copy, ";", &saveptr); tok;
	     tok = strtok_r(NULL, ";", &saveptr)) {
		/*
		 * ignore() compares the entries with home directories
		 * that normalize_homedir() has been applied to, so store
		 * them in the same form, without the white space around
		 * the separators.
		 */
		while (isspace((unsigned char)*tok))
			tok++;
		len = strlen(tok);
		while (len > 0 && isspace((unsigned char)tok[len - 1]))
			len--;
		if (len == 0)
			continue;

		ptr = calloc(1, sizeof(ignoredir_t));
		if (!ptr)
			goto err;
		ptr->dir = strndup(tok, len);
		if (!ptr->dir)
			goto err;
		normalize_homedir(ptr->dir);

		ptr->next = ignore_head;
		ignore_head = ptr;
	}

	free(copy);
	return 0;
err:
	free(ptr);
	free(copy);
	ignore_free();
	return -1;
}

static int ignore(const char *homedir)
{
	const ignoredir_t *ptr = ignore_head;
	while (ptr) {
		if (strcmp(ptr->dir, homedir) == 0) {
			return 1;
		}
		ptr = ptr->next;
	}
	return 0;
}

/* Turn the canonical home directory of a user, in place, into the home
 * root that holds it, without trailing slashes, which a rule target may
 * add.  Returns false if the home is not an absolute path or its root
 * would be "/". */
static bool home_to_root(char *home)
{
	size_t len = strlen(home);

	while (len > 1 && home[len - 1] == '/')
		home[--len] = '\0';
	if (home[0] != '/' || semanage_str_count(home, '/') <= 1)
		return false;
	semanage_rtrim(home, '/');
	len = strlen(home);
	while (len > 1 && home[len - 1] == '/')
		home[--len] = '\0';
	return len > 1;
}

/* Canonicalize every entry of a home directory list.  An entry stands
 * for the directory itself and for the home directories below it, and
 * a substitution rule need not treat the two alike: one whose source
 * ends in a wildcard rewrites the paths below a directory, but not the
 * directory.  So a home directory below the entry is canonicalized as
 * well and its parent is added to the list, as is done for the home
 * directories of the passwd entries.  Since canonicalization may make
 * entries collide (e.g. when the useradd and libuser defaults resolve
 * to the same directory), the list is rebuilt without duplicates,
 * preserving its order. */
static int canonicalize_homedir_list(genhomedircon_settings_t *s,
				     semanage_list_t **list)
{
	semanage_list_t *canonical = NULL, *h, *prev = NULL, *next;
	char *newpath = NULL, *home = NULL;

	/* semanage_list_push() skips duplicates but prepends, so the
	 * rebuilt list has to be reversed afterwards */
	for (h = *list; h; h = h->next) {
		if (semanage_path_subs_canonicalize(s->local_subs, s->dist_subs,
						    h->data, &newpath) < 0)
			goto err;
		if (semanage_list_push(&canonical, newpath ? newpath : h->data))
			goto err;
		free(newpath);
		newpath = NULL;

		/* The user name placeholder of the templates is a single
		 * path component that no rule names, so this is the home
		 * directory of any user without a rule of their own. */
		if (asprintf(&home, "%s/%s", h->data, TEMPLATE_USERNAME) < 0) {
			home = NULL;
			goto err;
		}
		if (semanage_path_subs_canonicalize(s->local_subs, s->dist_subs,
						    home, &newpath) < 0)
			goto err;
		if (newpath && home_to_root(newpath)) {
			if (semanage_list_push(&canonical, newpath))
				goto err;
		}
		free(newpath);
		newpath = NULL;
		free(home);
		home = NULL;
	}

	h = canonical;
	while (h) {
		next = h->next;
		h->next = prev;
		prev = h;
		h = next;
	}
	canonical = prev;

	semanage_list_destroy(list);
	*list = canonical;
	return STATUS_SUCCESS;

err:
	free(newpath);
	free(home);
	semanage_list_destroy(&canonical);
	return STATUS_ERR;
}

/* Load a path substitution file (file_contexts.subs or
 * file_contexts.subs_dist) of the selected store: below the final
 * SELinux policy directory or, failing that, below the vendor
 * configuration root, both below the semanage root.  A
 * file_contexts.subs that the transaction has set, see
 * semanage_fcontext_set_subs(), comes before both: it is the one that
 * the commit installs.  A file that none of them has is not an error.
 * Returns 0 on success, -1 on error. */
static int load_subs_file(semanage_handle_t *sh, bool dist,
			  semanage_path_subs_t **rules)
{
	const char *abs_path = dist ? selinux_file_context_subs_dist_path() :
				      selinux_file_context_subs_path();
	const char *policy_root = selinux_policy_root();
	const char *toplevel = semanage_final_path(SEMANAGE_FINAL_SELINUX,
						   SEMANAGE_FINAL_TOPLEVEL);
	const char *root = semanage_root();
	const char *staged =
		semanage_final_path(SEMANAGE_FINAL_TMP, SEMANAGE_FC_SUBS);
	const char *suffix, *store;
	char *paths[3] = { NULL, NULL, NULL };
	FILE *fp;
	int refused = 0;
	int rc = -1;
	int i, n = 0;

	*rules = NULL;

	if (!abs_path || !policy_root || !toplevel || !root || !staged)
		return -1;

	/* the part of the libselinux path below the policy root */
	suffix = abs_path + strlen(policy_root);

	/* the store part of the final SELinux policy directory */
	if (strlen(toplevel) < strlen(root) + strlen(selinux_path()))
		return -1;
	store = toplevel + strlen(root) + strlen(selinux_path());

	if (!dist) {
		paths[n] = strdup(staged);
		if (!paths[n++])
			goto out;
	}
	if (asprintf(&paths[n++], "%s%s", toplevel, suffix) < 0)
		goto out;
	if (asprintf(&paths[n++], "%s/usr/lib/selinux/%s%s", root, store,
		     suffix) < 0)
		goto out;

	for (i = 0; i < n; i++) {
		fp = fopen(paths[i], "re");
		if (fp)
			break;
		if (errno == EACCES)
			refused = 1;
		else if (errno != ENOENT)
			goto out;
	}
	if (!fp) {
		if (!refused) {
			/* not an error: neither root has the file */
			rc = 0;
		} else {
			errno = EACCES;
		}
		goto out;
	}

	rc = semanage_path_subs_load_file(sh, fp, paths[i], rules);

	fclose(fp);

out:
	free(paths[0]);
	free(paths[1]);
	free(paths[2]);
	return rc;
}

/* What a message shows of a name or a path: the rest is cut off. */
#define MSG_STR_MAX 1024

struct msg_str {
	char text[MSG_STR_MAX + sizeof("...")];
};

/*
 * The name service chooses the login names and the home directories, and a
 * message may go to a terminal or to a log, where a line feed in one of them
 * starts a line that reads like another message, and an escape sequence does
 * what it says. Show a printable ASCII character as it is, and a backslash
 * and any other byte as \xHH.
 */
static const char *msg_str(struct msg_str *buf, const char *str)
{
	static const char digits[] = "0123456789abcdef";
	char *p = buf->text;

	for (; *str; str++) {
		unsigned char c = (unsigned char)*str;
		bool plain = c >= ' ' && c <= '~' && c != '\\';

		if ((size_t)(p - buf->text) + (plain ? 1 : 4) > MSG_STR_MAX) {
			p = stpcpy(p, "...");
			break;
		}
		if (plain) {
			*p++ = (char)c;
			continue;
		}
		*p++ = '\\';
		*p++ = 'x';
		*p++ = digits[c >> 4];
		*p++ = digits[c & 0xf];
	}
	*p = '\0';
	return buf->text;
}

/* str for a message; the result lasts to the end of the enclosing block. */
#define MSG_STR(str) msg_str(&(struct msg_str){ .text = "" }, (str))

/* The characters that fc_regex_escape() puts a backslash before. */
static const char fc_regex_meta[] = "\\^$.[]|()*+?{}";

/*
 * libselinux does not compile an expression of 4096 bytes or more. Half of
 * that is for the name or the home directory, the rest for the template
 * that it is put into.
 */
#define FC_SAFE_MAX 2048

#define UTF8_TAIL(x) ((x) >= 0x80 && (x) <= 0xBF)

/*
 * Return the length of the UTF-8 character (RFC 3629) at s, or 0 if there
 * is none.
 */
static size_t utf8_char_len(const unsigned char *s)
{
	if (s[0] < 0x80)
		return s[0] != '\0';
	if (s[0] < 0xC2 || !UTF8_TAIL(s[1]))
		return 0;
	if (s[0] <= 0xDF)
		return 2;
	if (!UTF8_TAIL(s[2]) || (s[0] == 0xE0 && s[1] < 0xA0) ||
	    (s[0] == 0xED && s[1] > 0x9F))
		return 0;
	if (s[0] <= 0xEF)
		return 3;
	if (!UTF8_TAIL(s[3]) || s[0] > 0xF4 || (s[0] == 0xF0 && s[1] < 0x90) ||
	    (s[0] == 0xF4 && s[1] > 0x8F))
		return 0;
	return 4;
}

/*
 * White space or a control character would end an entry of a file context
 * file or its line. fc_regex_escape() writes the byte as \xHH, which
 * matches it and is neither.
 */
static bool fc_needs_hex(unsigned char c)
{
	return isspace(c) || iscntrl(c);
}

/*
 * Return whether str can be part of an entry of a file context file once
 * fc_regex_escape() has written it: libselinux refuses to load a file with
 * an entry that is not UTF-8 or that is too long, which makes the commit
 * fail. With plain, a string that fc_regex_escape() has to write white
 * space or a control character of as \xHH does not pass either.
 */
static bool fc_check(const char *str, bool plain)
{
	const unsigned char *p = (const unsigned char *)str;
	size_t escaped = 0, len;

	while (*p) {
		if (fc_needs_hex(*p)) {
			if (plain)
				return false;
			escaped += 4;
			p++;
			continue;
		}
		len = utf8_char_len(p);
		if (!len)
			return false;
		escaped += len + (strchr(fc_regex_meta, *p) != NULL);
		p += len;
	}
	return escaped < FC_SAFE_MAX;
}

/* Return whether str can be written to a file context file as it is. */
static bool is_fc_safe(const char *str)
{
	return fc_check(str, true);
}

/* Return whether str can be written to a file context file once escaped. */
static bool is_fc_usable(const char *str)
{
	return fc_check(str, false);
}

static char *fc_regex_escape(const char *s)
{
	static const char hex[] = "0123456789abcdef";
	size_t len = strlen(s);
	char *out = malloc(4 * len + 1);
	char *p = out;

	if (!out)
		return NULL;
	for (; *s; s++) {
		unsigned char c = (unsigned char)*s;

		if (fc_needs_hex(c)) {
			*p++ = '\\';
			*p++ = 'x';
			*p++ = hex[c >> 4];
			*p++ = hex[c & 0xf];
			continue;
		}
		if (strchr(fc_regex_meta, c))
			*p++ = '\\';
		*p++ = *s;
	}
	*p = '\0';
	return out;
}

static int prefix_is_homedir_role(const semanage_user_t *user,
				  const char *prefix)
{
	/* the login may map to an SELinux user that could not be found */
	return strcmp(OBJECT_R, prefix) == 0 ||
	       (user && semanage_user_has_role(user, prefix));
}

static semanage_list_t *default_shell_list(void)
{
	semanage_list_t *list = NULL;

	if (semanage_list_push(&list, "/bin/csh") ||
	    semanage_list_push(&list, "/usr/bin/csh") ||
	    semanage_list_push(&list, "/bin/tcsh") ||
	    semanage_list_push(&list, "/usr/bin/tcsh") ||
	    semanage_list_push(&list, "/bin/ksh") ||
	    semanage_list_push(&list, "/usr/bin/ksh") ||
	    semanage_list_push(&list, "/bin/bsh") ||
	    semanage_list_push(&list, "/usr/bin/bsh") ||
	    semanage_list_push(&list, "/bin/ash") ||
	    semanage_list_push(&list, "/usr/bin/ash") ||
	    semanage_list_push(&list, "/bin/pdksh") ||
	    semanage_list_push(&list, "/usr/bin/pdksh") ||
	    semanage_list_push(&list, "/bin/zsh") ||
	    semanage_list_push(&list, "/usr/bin/zsh") ||
	    semanage_list_push(&list, "/bin/sh") ||
	    semanage_list_push(&list, "/usr/bin/sh") ||
	    semanage_list_push(&list, "/bin/bash") ||
	    semanage_list_push(&list, "/usr/bin/bash"))
		goto fail;

	return list;

fail:
	semanage_list_destroy(&list);
	return NULL;
}

static bool is_nologin_shell(const char *path)
{
	return strcmp(path, PATH_NOLOGIN_SHELL) == 0 ||
	       strcmp(path, "/usr" PATH_NOLOGIN_SHELL) == 0;
}

/* The list may be empty: the shells file need not name any login shell. */
static int get_shell_list(semanage_list_t **out)
{
	FILE *shells;
	char *temp = NULL, *shell;
	semanage_list_t *list = NULL;
	size_t buff_len = 0;

	*out = NULL;

	shells = fopen(PATH_SHELLS_FILE, "re");
	if (!shells) {
		*out = default_shell_list();
		return *out ? STATUS_SUCCESS : STATUS_ERR;
	}
	while (getline(&temp, &buff_len, shells) > 0) {
		/*
		 * As getusershell(3): an entry starts at the first slash and
		 * ends at white space or a comment.
		 */
		shell = temp + strcspn(temp, "#/");
		if (*shell != '/')
			continue;
		shell[strcspn(shell, "# \t\n\v\f\r")] = '\0';
		if (is_nologin_shell(shell))
			continue;
		if (semanage_list_push(&list, shell)) {
			free(temp);
			semanage_list_destroy(&list);
			fclose(shells);
			return STATUS_ERR;
		}
	}
	free(temp);
	fclose(shells);

	*out = list;
	return STATUS_SUCCESS;
}

/* Whether the first len characters of expr end in a backslash that escapes
 * what follows them */
static bool ends_in_escape(const char *expr, size_t len)
{
	size_t n = 0;

	while (n < len && expr[len - 1 - n] == '\\')
		n++;

	return n % 2;
}

/* Tell whether the first len characters of expr are known to label all of a
 * tree that holds dir: the path of dir or of a directory above it, as it
 * is, and then "(/.*)?".  Any other expression is not, also where it does
 * match dir and all that is below it: "/home(/svc(/.*)?)?" matches /home
 * and /home/svc, and no other home in /home.
 */
static bool labels_tree_with(const char *expr, size_t len, const char *dir)
{
	static const char tail[] = "(/.*)?";
	size_t path;

	if (len < sizeof(tail) || strncmp(expr + len - (sizeof(tail) - 1), tail,
					  sizeof(tail) - 1) != 0)
		return false;
	path = len - (sizeof(tail) - 1);
	/* nothing but a path up to the "(" */
	if (strcspn(expr, ".[]()*+?{}|\\^$") != path)
		return false;
	return strncmp(dir, expr, path) == 0 &&
	       (dir[path] == '\0' || dir[path] == '/');
}

/* Helper function called via semanage_fcontext_iterate() */
static int fcontext_matches(const semanage_fcontext_t *fcontext, void *varg)
{
	const char *oexpr = semanage_fcontext_get_expr(fcontext);
	fc_match_handle_t *handp = varg;
	char *expr = NULL;
	pcre2_compile_context *cctx = NULL;
	pcre2_match_data *match_data = NULL;
	pcre2_code *re = NULL;
	PCRE2_UCHAR errmsg[256];
	PCRE2_SIZE erroffset;
	int type, errcode, rc, retval = -1;
	size_t len;

	/* Only match ALL or DIR */
	type = semanage_fcontext_get_type(fcontext);
	if (type != SEMANAGE_FCONTEXT_ALL && type != SEMANAGE_FCONTEXT_DIR)
		return 0;

	len = strlen(oexpr);
	/*
	 * Define a macro to strip a literal string from the end of oexpr,
	 * unless its first character is escaped: "\.*" is not ".*"
	 */
#define rstrip_oexpr_len(cstr, cstrlen)                                     \
	do {                                                                \
		if (len >= (cstrlen) &&                                     \
		    !strncmp(oexpr + len - (cstrlen), (cstr), (cstrlen)) && \
		    !ends_in_escape(oexpr, len - (cstrlen)))                \
			len -= (cstrlen);                                   \
	} while (0)
#define rstrip_oexpr(cstr) rstrip_oexpr_len(cstr, sizeof(cstr) - 1)

	/*
	 * "(/.*)?" stays: an entry that ends in it labels the directory
	 * and all that is below it, so a directory anywhere in that tree
	 * conflicts with it.
	 */
	rstrip_oexpr(".+");
	rstrip_oexpr(".*");
	rstrip_oexpr("/");

#undef rstrip_oexpr_len
#undef rstrip_oexpr

	/*
	 * The expression is matched from the start of dir, so what it has
	 * before its first special character has to be the start of dir,
	 * less a last character that is made optional.  Do not compile an
	 * expression that cannot match for that reason: this is done for
	 * every member of a group.  Alternatives have no common start.
	 */
	if (!memchr(oexpr, '|', len)) {
		size_t lit = strcspn(oexpr, ".[]()*+?{}|\\^$");

		if (lit > len)
			lit = len;
		if (lit > 0 && lit < len && strchr("*?{", oexpr[lit]))
			lit--;
		if (strncmp(handp->dir, oexpr, lit) != 0)
			return 0;
	}

	/* Append pattern to eat up trailing slashes, after each alternative */
	if (asprintf(&expr, "(?:%.*s)/*", (int)len, oexpr) < 0)
		return -1;

	/*
	 * File context expressions are PCRE: compile and anchor expr the way
	 * libselinux does, so that it matches here what it matches when
	 * labeling.
	 */
	cctx = pcre2_compile_context_create(NULL);
	if (!cctx)
		goto done;
	pcre2_set_compile_extra_options(cctx, PCRE2_EXTRA_MATCH_LINE);

	re = pcre2_compile((PCRE2_SPTR)expr, PCRE2_ZERO_TERMINATED,
			   PCRE2_DOTALL | PCRE2_DOLLAR_ENDONLY, &errcode,
			   &erroffset, cctx);
	if (!re) {
		errmsg[0] = '\0';
		(void)pcre2_get_error_message(errcode, errmsg, sizeof(errmsg));
		ERR(handp->h_semanage,
		    "Could not compile file context expression %s: %s", oexpr,
		    (const char *)errmsg);
		goto done;
	}

	match_data = pcre2_match_data_create_from_pattern(re, NULL);
	if (!match_data)
		goto done;

	/*
	 * Check dir against expr.  If the match cannot be decided (e.g. the
	 * match limit was hit), err on the side of not labeling dir as a
	 * home root.
	 */
	rc = pcre2_match(re, (PCRE2_SPTR)handp->dir, PCRE2_ZERO_TERMINATED, 0,
			 0, match_data, NULL);
	/*
	 * An entry for a tree that holds the home root labels all the homes
	 * in that root alike, and the entries for the home root take its
	 * place for them: it does not tell dir from the homes of users.
	 * That it matches the home root as well does not show that: only
	 * an entry that is known to label the whole tree is left out.
	 */
	if (rc != PCRE2_ERROR_NOMATCH && handp->within &&
	    labels_tree_with(oexpr, len, handp->within))
		rc = PCRE2_ERROR_NOMATCH;
	if (rc != PCRE2_ERROR_NOMATCH)
		handp->matched = 1;

	retval = 0;

done:
	pcre2_match_data_free(match_data);
	pcre2_code_free(re);
	pcre2_compile_context_free(cctx);
	free(expr);

	return retval;
}

/*
 * Parses `file` for `key` seperated by `sep` into `out`.
 * `last` selects the last instead of the first line that sets `key`.
 * Returns:
 *   true on success.
 *   false on failure.
 *   `out` is guaranteed to be initalised.
 *   `fallback_set` is initalised to false, and set to true if a fallback was used.
 */
static bool parse_uid_config(const char *file, const char *key, const char *sep,
			     bool last, uid_t fallback, uid_t *out,
			     bool *fallback_set)
{
	assert(out);
	assert(fallback_set);

	*fallback_set = false;

	char *uid_str = last ? semanage_findval_last(file, key, sep) :
			       semanage_findval(file, key, sep);
	if (!uid_str || !*uid_str) {
		free(uid_str);
		*fallback_set = true;
		*out = fallback;
		return true;
	}

	char *endptr;
	errno = 0;
	const unsigned long val = strtoul(uid_str, &endptr, 0);

	/* White space after the number is not part of the value: shadow
	   strips it from the lines of login.defs as well.  */
	if (endptr != uid_str) {
		while (isspace((unsigned char)*endptr))
			endptr++;
	}

	if (endptr != uid_str && *endptr == '\0' && errno != ERANGE) {
		*out = (uid_t)val;
		free(uid_str);
		return true;
	}

	free(uid_str);
	*fallback_set = true;
	*out = fallback;
	return false;
}

/* Find where the substitution rules put the homes of the tree holding
 * the home directory home: canonicalize the home of a user without a
 * rule of their own in the same parent directory, as
 * canonicalize_homedir_list() does.  Returns 0 on success, -1 on
 * error. */
static int tree_home(genhomedircon_settings_t *s, const char *home, char **out)
{
	char *parent = NULL, *other = NULL, *canonical = NULL;

	*out = NULL;
	parent = strdup(home);
	if (!parent)
		return -1;
	semanage_rtrim(parent, '/');
	if (asprintf(&other, "%s/%s", parent, TEMPLATE_USERNAME) < 0) {
		free(parent);
		return -1;
	}
	free(parent);
	if (semanage_path_subs_canonicalize(s->local_subs, s->dist_subs, other,
					    &canonical) < 0) {
		free(other);
		return -1;
	}
	if (canonical) {
		free(other);
		other = canonical;
	}
	*out = other;
	return 0;
}

/* Find the home root that a substitution rule gives the tree holding
 * the home directory home: the home of another user of the tree, see
 * tree_home(), without the user name.  Sets *root to NULL if
 * home_to_root() rejects the result.  Returns 0 on success, -1 on
 * error. */
static int tree_home_root(genhomedircon_settings_t *s, const char *home,
			  char **root)
{
	char *other = NULL;

	*root = NULL;
	if (tree_home(s, home, &other) < 0)
		return -1;
	if (!home_to_root(other)) {
		free(other);
		return 0;
	}
	*root = other;
	return 0;
}

/*
 * Tell whether the directory is the home directory of a user, or inside of
 * one, that is labeled as a home directory: one that is directly in a home
 * root.  Returns that home directory, NULL if there is none.
 */
static const char *home_around(semanage_list_t *roots, semanage_list_t *homes,
			       const char *dir)
{
	for (; homes; homes = homes->next) {
		const char *home = homes->data;
		size_t len = strlen(home);
		size_t rlen = strrchr(home, '/') - home;
		semanage_list_t *r;

		if (strncmp(dir, home, len) ||
		    (dir[len] != '/' && dir[len] != '\0'))
			continue;

		for (r = roots; r; r = r->next) {
			if (strlen(r->data) == rlen &&
			    !strncmp(r->data, home, rlen))
				return home;
		}
	}

	return NULL;
}

/* The length of the name of the directory that holds path, without
 * trailing slashes; 1 for the root directory. */
static size_t parent_len(const char *path)
{
	const char *slash = strrchr(path, '/');
	size_t len = slash ? (size_t)(slash - path) : 0;

	while (len > 1 && path[len - 1] == '/')
		len--;
	return len ? len : 1;
}

/* Tell whether a substitution rule moves the home directory home of a
 * passwd entry out of the tree that holds it: its substituted path
 * canonical is then neither in the directory that the passwd entry
 * puts the home in, nor where the rules put the other homes of that
 * directory.  get_home_dirs() takes no home root from such a home.
 * Returns 1 if so, 0 if not, -1 on error. */
static int home_moved(genhomedircon_settings_t *s, const char *home,
		      const char *canonical)
{
	const size_t len = parent_len(canonical);
	char *other = NULL;
	int moved;

	if (len == parent_len(home) && !strncmp(canonical, home, len))
		return 0;
	if (tree_home(s, home, &other) < 0)
		return -1;
	moved = len != parent_len(other) || strncmp(canonical, other, len);
	free(other);
	return moved;
}

static int get_home_dirs(genhomedircon_settings_t *s, semanage_list_t **out)
{
	semanage_list_t *homedir_list = NULL;
	semanage_list_t *passwd_roots = NULL;
	semanage_list_t *user_homes = NULL;
	semanage_list_t *shells = NULL;
	semanage_list_t *r;
	fc_match_handle_t hand = { 0 };
	char *path = NULL;
	char *home = NULL;
	struct passwd *pwbuf;
	struct stat buf;

	*out = NULL;

	/* As for the homes of passwd entries below, the root directory
	 * is never used as a home root.
	 * As for useradd, the last HOME= line is the one that counts. */
	path = semanage_findval_last(PATH_ETC_USERADD, "HOME", "=");
	if (path)
		normalize_homedir(path);
	if (path && *path && strcmp(path, "/") != 0) {
		if (semanage_list_push(&homedir_list, path))
			goto fail;
	}
	free(path);

	path = semanage_findval(PATH_ETC_LIBUSER, "LU_HOMEDIRECTORY", "=");
	if (path) {
		/*
		 * LU_HOMEDIRECTORY is not a directory that contains home
		 * directories but the template for the home directory of one
		 * user, e.g. " /home/%n", in which libuser replaces %n by the
		 * user name, %u by the UID and %d by the date.  Use the
		 * directory the homes are created in.  A template with a
		 * placeholder before its last component, or with the homes
		 * directly below the root, has no such directory and is
		 * ignored.
		 */
		char *tmpl = path + strspn(path, " \t");
		size_t len = strlen(tmpl);
		char *sub;

		while (len > 0 && isspace((unsigned char)tmpl[len - 1]))
			tmpl[--len] = '\0';

		for (sub = strchr(tmpl, '%'); sub; sub = strchr(sub + 1, '%')) {
			if (sub[1] == 'n' || sub[1] == 'u' || sub[1] == 'd')
				break;
		}
		if (sub) {
			const char *rest = strchr(sub, '/');

			if (rest && rest[strspn(rest, "/")] != '\0') {
				*tmpl = '\0';
			} else {
				while (sub > tmpl && *sub != '/')
					sub--;
				while (sub > tmpl && sub[-1] == '/')
					sub--;
				*sub = '\0';
			}
		}

		if (*tmpl)
			normalize_homedir(tmpl);
		if (*tmpl && strcmp(tmpl, "/") != 0 &&
		    semanage_list_push(&homedir_list, tmpl))
			goto fail;
	}
	free(path);
	path = NULL;

	if (!homedir_list) {
		if (semanage_list_push(&homedir_list, PATH_DEFAULT_HOME)) {
			goto fail;
		}
	}

	if (!stat(PATH_EXPORT_HOME, &buf)) {
		if (S_ISDIR(buf.st_mode)) {
			if (semanage_list_push(&homedir_list,
					       PATH_EXPORT_HOME)) {
				goto fail;
			}
		}
	}

	if (canonicalize_homedir_list(s, &homedir_list))
		goto fail;

	if (!(s->usepasswd)) {
		*out = homedir_list;
		return STATUS_SUCCESS;
	}

	if (get_shell_list(&shells) != STATUS_SUCCESS) {
		ERR(s->h_semanage, "Allocation failure!");
		goto fail;
	}

#define genhomedircon_warn_conv_fail(key, val)                           \
	WARN(s->h_semanage,                                              \
	     "Conversion failed for key " key ", is its value a number?" \
	     "  Falling back to default value of `%s`.",                 \
	     #val);

	/* For shadow a later line in login.defs replaces an earlier one.
	   libuser.conf has sections and is left at the first match.  */
	uid_t minuid;
	bool fallback_set;
	if (!parse_uid_config(PATH_ETC_LOGIN_DEFS, "UID_MIN", NULL, true,
			      FALLBACK_MINUID, &minuid, &fallback_set))
		genhomedircon_warn_conv_fail("UID_MIN", FALLBACK_MINUID);

	const bool logindefs_minuid_fallback_set = fallback_set;

	uid_t temp;
	if (!parse_uid_config(PATH_ETC_LIBUSER, "LU_UIDNUMBER", "=", false,
			      FALLBACK_LU_UIDNUMBER, &temp, &fallback_set))
		genhomedircon_warn_conv_fail("LU_UIDNUMBER",
					     FALLBACK_LU_UIDNUMBER);

	if (logindefs_minuid_fallback_set)
		minuid = temp;

	uid_t maxuid;
	/* We don't actually check fallback_set here, PATH_ETC_LOGIN_DEFS is the one source of
	   truth for UID_MAX.  */
	if (!parse_uid_config(PATH_ETC_LOGIN_DEFS, "UID_MAX", NULL, true,
			      FALLBACK_MAXUID, &maxuid, &fallback_set))
		genhomedircon_warn_conv_fail("UID_MAX", FALLBACK_MAXUID);

#undef genhomedircon_warn_conv_fail

	errno = 0;
	setpwent();
	while (1) {
		errno = 0;
		pwbuf = getpwent();
		if (pwbuf == NULL)
			break;
		if (pwbuf->pw_uid < minuid || pwbuf->pw_uid > maxuid)
			continue;
		/* passwd(5): an empty shell field means /bin/sh */
		if (!semanage_list_find(shells, pwbuf->pw_shell[0] ?
							pwbuf->pw_shell :
							_PATH_BSHELL))
			continue;
		normalize_homedir(pwbuf->pw_dir);
		if (pwbuf->pw_dir[0] != '/' || !is_fc_safe(pwbuf->pw_dir)) {
			WARN(s->h_semanage,
			     "user %s has an invalid home directory, ignoring",
			     MSG_STR(pwbuf->pw_name));
			continue;
		}
		if (strcmp(pwbuf->pw_dir, "/") == 0)
			continue;
		if (ignore(pwbuf->pw_dir))
			continue;
		if (semanage_str_count(pwbuf->pw_dir, '/') <= 1)
			continue;
		if (!(path = strdup(pwbuf->pw_dir))) {
			break;
		}

		{
			char *canonical = NULL;

			if (semanage_path_subs_canonicalize(s->local_subs,
							    s->dist_subs, path,
							    &canonical) < 0)
				goto fail;

			if (canonical) {
				free(path);
				path = canonical;
				normalize_homedir(path);
				if (path[0] != '/' ||
				    semanage_str_count(path, '/') <= 1 ||
				    ignore(path)) {
					free(path);
					path = NULL;
					continue;
				}
			}
		}

		/* Substitutions can match the username component of the home. */
		free(home);
		home = strdup(path);
		if (!home)
			goto fail;
		semanage_rtrim(path, '/');

		/*
		 * A rule may rewrite this one home rather than the tree
		 * holding it, e.g. to make it equivalent to a directory
		 * the policy labels.  The parent of such a target is no
		 * home root: making it one would label all of its other
		 * entries as user homes.  Use the root of the tree that
		 * the home is in instead, as for its other users, unless
		 * the rule keeps the home in the directory that the
		 * passwd entry puts it in (an exception to a rule for the
		 * whole tree, e.g. /srv -> /canonical with /srv/alice ->
		 * /srv/special): that directory is a home root anyway
		 * without the rules.
		 */
		{
			char *root = NULL;
			size_t plen =
				strrchr(pwbuf->pw_dir, '/') - pwbuf->pw_dir;
			bool own_parent = strlen(path) == plen &&
					  !strncmp(path, pwbuf->pw_dir, plen);

			/* the passwd directory needs no root from the rules */
			if (!own_parent) {
				if (tree_home_root(s, pwbuf->pw_dir, &root) < 0)
					goto fail;
				if (!root) {
					free(path);
					path = NULL;
					continue;
				}
				if (strcmp(path, root)) {
					free(path);
					path = root;
				} else {
					free(root);
				}
			}
		}

		if (!semanage_list_find(homedir_list, path) &&
		    !semanage_list_find(passwd_roots, path)) {
			/*
			 * Now check for an existing file context that matches
			 * so we don't label a non-homedir as a homedir.
			 */
			hand.h_semanage = s->h_semanage;
			hand.dir = path;
			hand.matched = 0;
			if (semanage_fcontext_iterate(s->h_semanage,
						      fcontext_matches,
						      &hand) == STATUS_ERR)
				goto fail;

			/* NOTE: old genhomedircon printed a warning on match */
			if (hand.matched) {
				WARN(s->h_semanage,
				     "%s homedir %s or its parent directory conflicts with a file context already specified in the policy.  This usually indicates an incorrectly defined system account.  If it is a system account please make sure its uid is less than %u or greater than %u or its login shell is /sbin/nologin.",
				     MSG_STR(pwbuf->pw_name),
				     MSG_STR(pwbuf->pw_dir), minuid, maxuid);
			} else {
				if (semanage_list_push(&passwd_roots, path))
					goto fail;
			}
		}

		/*
		 * A home that is directly in its root is labeled as a home
		 * directory once that root is used.
		 */
		if (strlen(path) == (size_t)(strrchr(home, '/') - home) &&
		    !strncmp(path, home, strlen(path)) &&
		    semanage_list_push(&user_homes, home))
			goto fail;

		free(path);
		path = NULL;
	}

	if (errno) {
		WARN(s->h_semanage, "Error while fetching users.  "
				    "Returning list so far.");
	}

	/*
	 * The home of one user may be inside of the home of another.  The
	 * parent of the inner home is no home root then: as one it would
	 * give what the outer user has there the labels of home directories
	 * of its own, or the outer home itself the label of a home root.
	 * The inner home is labeled as a part of the outer one.  A root
	 * sorts before the directories below it, so a home is known to be
	 * labeled as one, or not, before the roots inside of it are seen.
	 */
	if (semanage_list_sort(&passwd_roots))
		goto fail;
	for (r = passwd_roots; r; r = r->next) {
		const char *outer =
			home_around(homedir_list, user_homes, r->data);

		if (outer) {
			WARN(s->h_semanage,
			     "%s is not used as a home root: the home directory %s of a user holds it",
			     MSG_STR(r->data), MSG_STR(outer));
			continue;
		}
		if (semanage_list_push(&homedir_list, r->data))
			goto fail;
	}

	if (semanage_list_sort(&homedir_list))
		goto fail;

	endpwent();
	free(home);
	semanage_list_destroy(&passwd_roots);
	semanage_list_destroy(&user_homes);
	semanage_list_destroy(&shells);

	*out = homedir_list;
	return STATUS_SUCCESS;

fail:
	endpwent();
	free(path);
	free(home);
	semanage_list_destroy(&homedir_list);
	semanage_list_destroy(&passwd_roots);
	semanage_list_destroy(&user_homes);
	semanage_list_destroy(&shells);
	return STATUS_ERR;
}

/**
 * @param	out	the FILE to put all the output in.
 * @return	0 on success
 */
static int write_file_context_header(FILE *out)
{
	if (fprintf(out, COMMENT_FILE_CONTEXT_HEADER) < 0) {
		return STATUS_ERR;
	}

	return STATUS_SUCCESS;
}

/* Predicates for use with semanage_slurp_file_filter() the homedir_template
 * file currently contains lines that serve as the template for a user's
 * homedir.
 *
 * It also contains lines that are the template for the parent of a
 * user's home directory.
 *
 * Currently, the only lines that apply to the the root of a user's home
 * directory are all prefixed with the string "HOME_ROOT".  All other
 * lines apply to a user's home directory.  If this changes the
 * following predicates need to change to reflect that.
 */
static int HOME_ROOT_PRED(const char *string)
{
	return semanage_is_prefix(string, TEMPLATE_HOME_ROOT);
}

static int HOME_DIR_PRED(const char *string)
{
	return semanage_is_prefix(string, TEMPLATE_HOME_DIR);
}

/* new names */
static int USERNAME_CONTEXT_PRED(const char *string)
{
	return strstr(string, TEMPLATE_USERNAME) != NULL ||
	       strstr(string, TEMPLATE_USERID) != NULL;
}

/* This will never match USER if USERNAME or USERID are found. */
static int USER_CONTEXT_PRED(const char *string)
{
	if (USERNAME_CONTEXT_PRED(string))
		return 0;

	return strstr(string, TEMPLATE_USER) != NULL;
}

static int STR_COMPARATOR(const void *a, const void *b)
{
	return strcmp((const char *)a, *(const char *const *)b);
}

/* make_template
 * @param	s	  the settings holding the paths to various files
 * @param	pred	function pointer to function to use as filter for slurp
 * 					file filter
 * @return   a list of lines from the template file with inappropriate
 *	    lines filtered out.
 */
static semanage_list_t *make_template(genhomedircon_settings_t *s,
				      int (*pred)(const char *))
{
	FILE *template_file = NULL;
	semanage_list_t *template_data = NULL;

	template_file = fopen(s->homedir_template_path, "re");
	if (!template_file)
		return NULL;
	template_data = semanage_slurp_file_filter(template_file, pred);
	fclose(template_file);

	return template_data;
}

static char *replace_all(const char *str, const replacement_pair_t *repl)
{
	char *retval = NULL;
	size_t size = 0, len = 0;
	FILE *out;
	int i, rc = 0;

	if (!str || !repl)
		return NULL;

	out = open_memstream(&retval, &size);
	if (!out)
		return NULL;

	/*
	 * Scan the template only once: the text inserted for one pair (e.g. a
	 * home directory or a login name) must not be searched for the
	 * remaining pairs.
	 */
	while (*str && rc != EOF) {
		for (i = 0; repl[i].search_for; i++) {
			len = strlen(repl[i].search_for);
			if (len && strncmp(str, repl[i].search_for, len) == 0)
				break;
		}
		if (repl[i].search_for) {
			rc = fputs(repl[i].replace_with, out);
			str += len;
		} else {
			rc = fputc(*str++, out);
		}
	}

	if (fclose(out) != 0 || rc == EOF) {
		free(retval);
		return NULL;
	}
	return retval;
}

static const char *extract_context(const char *line)
{
	const char *p = line;
	size_t off;

	off = strlen(p);
	p += off;
	/* consider trailing whitespaces */
	while (off > 0) {
		p--;
		off--;
		if (!isspace((unsigned char)*p))
			break;
	}
	if (off == 0)
		return NULL;

	/* find the last field in line */
	while (off > 0 && !isspace((unsigned char)*(p - 1))) {
		p--;
		off--;
	}
	return p;
}

static int check_line(genhomedircon_settings_t *s, const char *line)
{
	sepol_context_t *ctx_record = NULL;
	const char *ctx_str;
	int result;

	ctx_str = extract_context(line);
	if (!ctx_str)
		return STATUS_ERR;

	result = sepol_context_from_string(s->h_semanage->sepolh, ctx_str,
					   &ctx_record);
	if (result == STATUS_SUCCESS && ctx_record != NULL) {
		result = sepol_context_check(s->h_semanage->sepolh, s->policydb,
					     ctx_record);
		sepol_context_free(ctx_record);
	}
	return result;
}

static int write_replacements(genhomedircon_settings_t *s, FILE *out,
			      const semanage_list_t *tpl,
			      const replacement_pair_t *repl)
{
	char *line;

	for (; tpl; tpl = tpl->next) {
		line = replace_all(tpl->data, repl);
		if (!line)
			goto fail;
		if (check_line(s, line) == STATUS_SUCCESS) {
			if (fprintf(out, "%s\n", line) < 0)
				goto fail;
		}
		free(line);
	}
	return STATUS_SUCCESS;

fail:
	free(line);
	return STATUS_ERR;
}

/* Lines of the template that contain skip, if it is given, are left out. */
static int write_contexts(genhomedircon_settings_t *s, FILE *out,
			  semanage_list_t *tpl, const replacement_pair_t *repl,
			  const genhomedircon_user_entry_t *user,
			  const char *skip)
{
	char *line, *temp;
	sepol_context_t *context;
	char *new_context_str;

	for (; tpl; tpl = tpl->next) {
		if (skip && strstr(tpl->data, skip)) {
			continue;
		}
		context = NULL;
		new_context_str = NULL;
		line = replace_all(tpl->data, repl);
		if (!line) {
			goto fail;
		}

		const char *old_context_str = extract_context(line);
		if (!old_context_str) {
			goto fail;
		}

		if (strcmp(old_context_str, CONTEXT_NONE) == 0) {
			if (check_line(s, line) == STATUS_SUCCESS &&
			    fprintf(out, "%s\n", line) < 0) {
				goto fail;
			}
			free(line);
			continue;
		}

		sepol_handle_t *sepolh = s->h_semanage->sepolh;

		if (sepol_context_from_string(sepolh, old_context_str,
					      &context) < 0) {
			goto fail;
		}

		if (sepol_context_set_user(sepolh, context, user->sename) < 0) {
			goto fail;
		}

		if (sepol_policydb_mls_enabled(s->policydb) &&
		    sepol_context_set_mls(sepolh, context, user->level) < 0) {
			goto fail;
		}

		if (user->homedir_role &&
		    sepol_context_set_role(sepolh, context,
					   user->homedir_role) < 0) {
			goto fail;
		}

		if (sepol_context_to_string(sepolh, context, &new_context_str) <
		    0) {
			goto fail;
		}

		/*
		 * Put the new context where the last field starts: its text
		 * may be in the home directory or the user name as well.
		 */
		if (asprintf(&temp, "%.*s%s", (int)(old_context_str - line),
			     line, new_context_str) < 0) {
			goto fail;
		}
		free(line);
		line = temp;

		if (check_line(s, line) == STATUS_SUCCESS) {
			if (fprintf(out, "%s\n", line) < 0)
				goto fail;
		}

		free(line);
		sepol_context_free(context);
		free(new_context_str);
	}

	return STATUS_SUCCESS;
fail:
	free(line);
	sepol_context_free(context);
	free(new_context_str);
	return STATUS_ERR;
}

static int write_home_dir_context(genhomedircon_settings_t *s, FILE *out,
				  semanage_list_t *tpl,
				  const genhomedircon_user_entry_t *user)
{
	const replacement_pair_t repl[] = {
		{ .search_for = TEMPLATE_HOME_DIR, .replace_with = user->home },
		{ .search_for = TEMPLATE_ROLE, .replace_with = user->prefix },
		{ NULL, NULL }
	};

	if (strcmp(user->name, FALLBACK_NAME) == 0) {
		if (fprintf(out, COMMENT_USER_HOME_CONTEXT, FALLBACK_SENAME) <
		    0)
			return STATUS_ERR;
	} else {
		/* a line feed in the name would end the comment */
		if (fprintf(out, COMMENT_USER_HOME_CONTEXT,
			    is_fc_safe(user->name) ? user->name :
						     user->name_re) < 0)
			return STATUS_ERR;
	}

	return write_contexts(s, out, tpl, repl, user, NULL);
}

static int write_home_root_context(genhomedircon_settings_t *s, FILE *out,
				   semanage_list_t *tpl, const char *homedir)
{
	const replacement_pair_t repl[] = { { .search_for = TEMPLATE_HOME_ROOT,
					      .replace_with = homedir },
					    { NULL, NULL } };

	return write_replacements(s, out, tpl, repl);
}

/*
 * USER and %{USERNAME} stand for one component of a path, as in the entries
 * of the fallback user.  The members of a group are named by the name
 * service, which may serve a name with a "/" in it: a path, which can lead
 * into the directory of another user.
 */
static bool name_is_path(const genhomedircon_user_entry_t *user)
{
	return user->login && user->login[0] == '%' &&
	       strchr(user->name, '/') != NULL;
}

static bool template_has(const semanage_list_t *tpl, const char *str)
{
	for (; tpl; tpl = tpl->next) {
		if (strstr(tpl->data, str)) {
			return true;
		}
	}
	return false;
}

static int write_username_context(genhomedircon_settings_t *s, FILE *out,
				  semanage_list_t *tpl,
				  const genhomedircon_user_entry_t *user)
{
	const replacement_pair_t repl[] = {
		{ .search_for = TEMPLATE_USERNAME,
		  .replace_with = user->name_re },
		{ .search_for = TEMPLATE_USERID, .replace_with = user->uid },
		{ .search_for = TEMPLATE_ROLE, .replace_with = user->prefix },
		{ NULL, NULL }
	};

	/* the lines with %{USERID} alone are not about the name */
	return write_contexts(s, out, tpl, repl, user,
			      name_is_path(user) ? TEMPLATE_USERNAME : NULL);
}

static int write_user_context(genhomedircon_settings_t *s, FILE *out,
			      semanage_list_t *tpl,
			      const genhomedircon_user_entry_t *user)
{
	const replacement_pair_t repl[] = {
		{ .search_for = TEMPLATE_USER, .replace_with = user->name_re },
		{ .search_for = TEMPLATE_ROLE, .replace_with = user->prefix },
		{ NULL, NULL }
	};

	return write_contexts(s, out, tpl, repl, user,
			      name_is_path(user) ? TEMPLATE_USER : NULL);
}

static int seuser_sort_func(const void *arg1, const void *arg2)
{
	const semanage_seuser_t *const *u1 =
		(const semanage_seuser_t *const *)arg1;
	const semanage_seuser_t *const *u2 =
		(const semanage_seuser_t *const *)arg2;
	const char *name1 = semanage_seuser_get_name(*u1);
	const char *name2 = semanage_seuser_get_name(*u2);

	if (name1[0] == '%' && name2[0] == '%') {
		return 0;
	} else if (name1[0] == '%') {
		return 1;
	} else if (name2[0] == '%') {
		return -1;
	}

	return strcmp(name1, name2);
}

static int user_sort_func(const void *arg1, const void *arg2)
{
	const semanage_user_t *const *user1 = arg1;
	const semanage_user_t *const *user2 = arg2;

	return strcmp(semanage_user_get_name(*user1),
		      semanage_user_get_name(*user2));
}

static int name_user_cmp(const void *arg1, const void *arg2)
{
	const char *key = arg1;
	const semanage_user_t *const *val = arg2;

	return strcmp(key, semanage_user_get_name(*val));
}

static int push_user_entry(genhomedircon_user_entry_t **list, bool escape,
			   const char *n, const char *u, const char *g,
			   const char *sen, const char *pre, const char *h,
			   const char *l, const char *ln, const char *hd_role)
{
	genhomedircon_user_entry_t *temp = NULL;
	char *name = NULL;
	char *name_re = NULL;
	char *uid = NULL;
	char *gid = NULL;
	char *sename = NULL;
	char *prefix = NULL;
	char *home = NULL;
	char *level = NULL;
	char *lname = NULL;
	char *homedir_role = NULL;

	temp = malloc(sizeof(genhomedircon_user_entry_t));
	if (!temp)
		goto cleanup;
	name = strdup(n);
	if (!name)
		goto cleanup;
	name_re = escape ? fc_regex_escape(n) : strdup(n);
	if (!name_re)
		goto cleanup;
	uid = strdup(u);
	if (!uid)
		goto cleanup;
	gid = strdup(g);
	if (!gid)
		goto cleanup;
	sename = strdup(sen);
	if (!sename)
		goto cleanup;
	prefix = strdup(pre);
	if (!prefix)
		goto cleanup;
	home = escape ? fc_regex_escape(h) : strdup(h);
	if (!home)
		goto cleanup;
	level = strdup(l);
	if (!level)
		goto cleanup;
	lname = strdup(ln);
	if (!lname)
		goto cleanup;
	if (hd_role) {
		homedir_role = strdup(hd_role);
		if (!homedir_role)
			goto cleanup;
	}

	temp->name = name;
	temp->name_re = name_re;
	temp->uid = uid;
	temp->gid = gid;
	temp->sename = sename;
	temp->prefix = prefix;
	temp->home = home;
	temp->level = level;
	temp->login = lname;
	temp->homedir_role = homedir_role;
	temp->next = (*list);
	(*list) = temp;

	return STATUS_SUCCESS;

cleanup:
	free(name);
	free(name_re);
	free(uid);
	free(gid);
	free(sename);
	free(prefix);
	free(home);
	free(level);
	free(lname);
	free(homedir_role);
	free(temp);
	return STATUS_ERR;
}

static void pop_user_entry(genhomedircon_user_entry_t **list)
{
	genhomedircon_user_entry_t *temp;

	if (!list || !(*list))
		return;

	temp = *list;
	*list = temp->next;
	free(temp->name);
	free(temp->name_re);
	free(temp->uid);
	free(temp->gid);
	free(temp->sename);
	free(temp->prefix);
	free(temp->home);
	free(temp->level);
	free(temp->login);
	free(temp->homedir_role);
	free(temp);
}

static int setup_fallback_user(genhomedircon_settings_t *s)
{
	semanage_seuser_t **seuser_list = NULL;
	unsigned int nseusers = 0;
	semanage_user_key_t *key = NULL;
	semanage_user_t *u = NULL;
	const char *name = NULL;
	const char *seuname = NULL;
	const char *prefix = NULL;
	const char *level = NULL;
	const char *homedir_role = NULL;
	unsigned int i;
	int retval;
	int errors = 0;

	retval = semanage_seuser_list(s->h_semanage, &seuser_list, &nseusers);
	if (retval < 0 || (nseusers < 1)) {
		/* if there are no users, this function can't do any other work */
		return errors;
	}

	for (i = 0; i < nseusers; i++) {
		name = semanage_seuser_get_name(seuser_list[i]);
		if (strcmp(name, DEFAULT_LOGIN) == 0) {
			seuname = semanage_seuser_get_sename(seuser_list[i]);

			/* find the user structure given the name */
			if (semanage_user_key_create(s->h_semanage, seuname,
						     &key) < 0) {
				errors = STATUS_ERR;
				break;
			}
			if (semanage_user_query(s->h_semanage, key, &u) < 0) {
				prefix = name;
				level = FALLBACK_LEVEL;
			} else {
				prefix = semanage_user_get_prefix(u);
				level = semanage_user_get_mlslevel(u);
				if (!level)
					level = FALLBACK_LEVEL;
			}

			if (prefix_is_homedir_role(u, prefix)) {
				homedir_role = prefix;
			}

			if (push_user_entry(&(s->fallback), false,
					    FALLBACK_NAME, FALLBACK_UIDGID,
					    FALLBACK_UIDGID, seuname, prefix,
					    "", level, FALLBACK_NAME,
					    homedir_role) != 0)
				errors = STATUS_ERR;
			semanage_user_key_free(key);
			if (u)
				semanage_user_free(u);
			break;
		}
	}

	for (i = 0; i < nseusers; i++)
		semanage_seuser_free(seuser_list[i]);
	free(seuser_list);

	return errors;
}

static genhomedircon_user_entry_t *find_user(genhomedircon_user_entry_t *head,
					     const char *name)
{
	for (; head; head = head->next) {
		if (strcmp(head->name, name) == 0) {
			return head;
		}
	}

	return NULL;
}

/*
 * Return the home root that is the directory dir or lies below it, or NULL
 * if there is none.  A directory inside of a home root is the home of a
 * user whatever lies below it, so NULL is returned for it as well.
 */
static const char *home_root_within(const semanage_list_t *roots,
				    const char *dir)
{
	const char *found = NULL;
	size_t len = strlen(dir);

	for (; roots; roots = roots->next) {
		const char *root = roots->data;
		size_t rlen = strlen(root);

		while (rlen > 1 && root[rlen - 1] == '/')
			rlen--;
		if (rlen < len && !strncmp(dir, root, rlen) &&
		    (rlen == 1 || dir[rlen] == '/'))
			return NULL;
		if (rlen >= len && !strncmp(root, dir, len) &&
		    (rlen == len || root[len] == '/'))
			found = root;
	}
	return found;
}

/* Return the home root that the directory dir is below, the one with the
 * longest name if there are several, or NULL if there is none. */
static const char *home_root_above(const semanage_list_t *roots,
				   const char *dir)
{
	const char *found = NULL;
	size_t flen = 0;

	for (; roots; roots = roots->next) {
		const char *root = roots->data;
		size_t rlen = strlen(root);

		while (rlen > 1 && root[rlen - 1] == '/')
			rlen--;
		if (rlen > 1 && rlen > flen && !strncmp(dir, root, rlen) &&
		    dir[rlen] == '/') {
			found = root;
			flen = rlen;
		}
	}
	return found;
}

/* Return whether the directory dir lies in a home root, not deeper. */
static bool in_home_root(const semanage_list_t *roots, const char *dir)
{
	const size_t len = parent_len(dir);

	for (; roots; roots = roots->next) {
		const char *root = roots->data;
		size_t rlen = strlen(root);

		while (rlen > 1 && root[rlen - 1] == '/')
			rlen--;
		if (rlen == len && !strncmp(dir, root, len))
			return true;
	}
	return false;
}

/*
 * Whether an error of getpwnam_r() or getgrnam_r() is a real failure.  Any
 * other one can mean that there is no such entry, or that an NSS service is
 * unavailable, see getpwnam(3).
 */
static bool lookup_failed(int error)
{
	switch (error) {
	case EINTR:
	case EIO:
	case EMFILE:
	case ENFILE:
	case ENOMEM:
	case ERANGE:
		return true;
	default:
		return false;
	}
}

static int add_user(genhomedircon_settings_t *s,
		    genhomedircon_user_entry_t **head, semanage_user_t *user,
		    const char *name, const char *sename, const char *selogin)
{
	if (selogin[0] == '%') {
		genhomedircon_user_entry_t *orig = find_user(*head, name);
		if (orig != NULL && strcmp(orig->login, selogin) == 0) {
			// listed more than once in the same group
			return STATUS_SUCCESS;
		} else if (orig != NULL && orig->login[0] == '%') {
			/*
			 * Only this user is left as it is: the other
			 * members of the group still get their entries.
			 */
			WARN(s->h_semanage,
			     "User %s is already mapped to"
			     " group %s, but also belongs to group %s:"
			     " the mapping of group %s is not used for the"
			     " home directory of this user. Add an"
			     " explicit mapping for this user to"
			     " override group mappings.",
			     MSG_STR(name), orig->login + 1, selogin + 1,
			     selogin + 1);
			return STATUS_SUCCESS;
		} else if (orig != NULL) {
			// user mappings take precedence
			return STATUS_SUCCESS;
		}
	}

	if (!is_fc_usable(name)) {
		/*
		 * On the %group path this is gr_mem[i] or pw_name from NSS
		 * and reaches a comment line and the USER / %{USERNAME}
		 * substitutions. White space and control characters, which
		 * would let it add lines to the file, are written as \xHH
		 * there, so that the user keeps the entries of the mapping;
		 * a name that libselinux does not load even so is skipped.
		 */
		WARN(s->h_semanage, "invalid user name \"%s\", ignoring",
		     MSG_STR(name));
		return STATUS_SUCCESS;
	}

	int retval = STATUS_ERR;

	char *rbuf = NULL;
	long rbuflen;
	struct passwd pwstorage, *pwent = NULL;
	const char *prefix = NULL;
	const char *level = NULL;
	const char *homedir_role = NULL;
	char uid[11];
	char gid[11];

	errno = 0;
	/* Allocate space for the getpwnam_r buffer */
	rbuflen = sysconf(_SC_GETPW_R_SIZE_MAX);
	if (rbuflen == -1 && errno == 0)
		/* sysconf returning -1 with no errno means indeterminate size */
		rbuflen = 1024;
	else if (rbuflen <= 0)
		goto cleanup;

	if (user) {
		prefix = semanage_user_get_prefix(user);
		level = semanage_user_get_mlslevel(user);

		if (!level) {
			level = FALLBACK_LEVEL;
		}
	} else {
		/* the prefix becomes a part of the context */
		prefix = is_fc_safe(name) ? name : FALLBACK_PREFIX;
		level = FALLBACK_LEVEL;
	}

	if (prefix_is_homedir_role(user, prefix)) {
		homedir_role = prefix;
	}

retry:
	rbuf = malloc(rbuflen);
	if (rbuf == NULL) {
		/* not what an earlier try of the lookup has returned, which
		 * get_group_users() does not take for an error */
		retval = STATUS_ERR;
		goto cleanup;
	}

	retval = getpwnam_r(name, &pwstorage, rbuf, rbuflen, &pwent);
	if (retval == ERANGE &&
	    !__builtin_smull_overflow(rbuflen, 2, &rbuflen)) {
		free(rbuf);
		goto retry;
	}
	if (retval != 0 || pwent == NULL) {
		if (lookup_failed(retval)) {
			ERR(s->h_semanage, "could not look up user %s: %s",
			    MSG_STR(name), strerror(retval));
			/* get_group_users() takes only this for an error */
			retval = STATUS_ERR;
			goto cleanup;
		}
		if (retval == 0 || retval == ENOENT)
			WARN(s->h_semanage, "user %s not in password file",
			     MSG_STR(name));
		else
			WARN(s->h_semanage,
			     "could not look up user %s, ignoring: %s",
			     MSG_STR(name), strerror(retval));

		retval = STATUS_SUCCESS;
		goto cleanup;
	}

	normalize_homedir(pwent->pw_dir);

	if (pwent->pw_dir[0] != '/' || !is_fc_usable(pwent->pw_dir)) {
		/* an empty (or otherwise relative) home directory would
		 * turn the HOME_DIR template into a regex that matches
		 * everything, e.g. "/.+", so refuse to use it, as one that
		 * libselinux does not load; whitespace or control
		 * characters, which would let the passwd entry inject
		 * additional file-context lines, are written as \xHH */
		WARN(s->h_semanage,
		     "user %s has an invalid home directory \"%s\", ignoring",
		     MSG_STR(name), MSG_STR(pwent->pw_dir));
		retval = STATUS_SUCCESS;
		goto cleanup;
	}

	if (strcmp(pwent->pw_dir, "/") == 0) {
		/* don't relabel / genhomdircon checked to see if root
		 * was the user and if so, set his home directory to
		 * /root */
		retval = STATUS_SUCCESS;
		goto cleanup;
	}

	if (ignore(pwent->pw_dir)) {
		retval = STATUS_SUCCESS;
		goto cleanup;
	}

	int len = snprintf(uid, sizeof(uid), "%u", pwent->pw_uid);
	if (len < 0 || len >= (int)sizeof(uid)) {
		goto cleanup;
	}

	len = snprintf(gid, sizeof(gid), "%u", pwent->pw_gid);
	if (len < 0 || len >= (int)sizeof(gid)) {
		goto cleanup;
	}

	char *canonical_home = NULL;

	if (semanage_path_subs_canonicalize(s->local_subs, s->dist_subs,
					    pwent->pw_dir,
					    &canonical_home) < 0) {
		retval = STATUS_ERR;
		goto cleanup;
	}

	if (canonical_home) {
		/* the substituted path is the one that gets labeled, so it
		 * has to pass the same checks as the passwd entry above */
		len = strlen(canonical_home) - 1;
		for (; len > 0 && canonical_home[len] == '/'; len--) {
			canonical_home[len] = '\0';
		}

		if (canonical_home[0] != '/' ||
		    strcmp(canonical_home, "/") == 0 ||
		    ignore(canonical_home)) {
			free(canonical_home);
			retval = STATUS_SUCCESS;
			goto cleanup;
		}
	}

	const char *home = canonical_home ? canonical_home : pwent->pw_dir;
	const char *root = home_root_within(s->home_roots, home);

	if (root) {
		/*
		 * The entries for this home would cover the homes of the
		 * users in that home root, and they come after the entries
		 * for the home root, so they would be the ones that apply.
		 */
		WARN(s->h_semanage,
		     "user %s has the home directory \"%s\", which is or holds the home root %s, ignoring",
		     MSG_STR(name), MSG_STR(home), MSG_STR(root));
		free(canonical_home);
		retval = STATUS_SUCCESS;
		goto cleanup;
	}

	if (canonical_home) {
		int moved = home_moved(s, pwent->pw_dir, canonical_home);

		if (moved < 0) {
			free(canonical_home);
			retval = STATUS_ERR;
			goto cleanup;
		}
		if (moved && !in_home_root(s->home_roots, canonical_home)) {
			/*
			 * A rule for this one home makes it equivalent to a
			 * directory elsewhere that is no home, and whose
			 * parent get_home_dirs() does not take for a home
			 * root.  That directory is labeled by the entries
			 * for it, and so is this home: entries for the home
			 * of the user would take their place, also for the
			 * directory itself.
			 */
			WARN(s->h_semanage,
			     "user %s has the home directory \"%s\", which is equivalent to %s outside of the home roots and is labeled as that directory is, ignoring",
			     MSG_STR(name), MSG_STR(pwent->pw_dir),
			     MSG_STR(canonical_home));
			free(canonical_home);
			retval = STATUS_SUCCESS;
			goto cleanup;
		}
	}

	if (selogin[0] == '%') {
		/*
		 * A group can hold accounts that are no users, such as the
		 * one of a service that has the group as its primary group.
		 * A directory that the policy labels does not become the
		 * home directory of a user on account of a group.  A file
		 * context for a tree that the home root is in, such as one
		 * for /export where /export/home is a home root, labels no
		 * home in that root once the home root has its entries: it
		 * is one for the directory only if it is not one for the
		 * home root as well.
		 */
		fc_match_handle_t hand = {
			.h_semanage = s->h_semanage,
			.dir = home,
			.matched = 0,
			.within = home_root_above(s->home_roots, home),
		};

		if (semanage_fcontext_iterate(s->h_semanage, fcontext_matches,
					      &hand) == STATUS_ERR) {
			free(canonical_home);
			retval = STATUS_ERR;
			goto cleanup;
		}
		if (hand.matched) {
			WARN(s->h_semanage,
			     "The home directory %s of user %s, a member of"
			     " group %s, has a file context in the policy:"
			     " it is not labeled as a home directory."
			     " Add an explicit mapping for this user to"
			     " label it as one.",
			     MSG_STR(hand.dir), MSG_STR(name), selogin + 1);
			free(canonical_home);
			retval = STATUS_SUCCESS;
			goto cleanup;
		}
	}

	retval = push_user_entry(head, true, name, uid, gid, sename, prefix,
				 home, level, selogin, homedir_role);
	free(canonical_home);

cleanup:
	free(rbuf);
	return retval;
}

static int get_group_users(genhomedircon_settings_t *s,
			   genhomedircon_user_entry_t **head,
			   semanage_user_t *user, const char *sename,
			   const char *selogin)
{
	int retval = STATUS_ERR;
	unsigned int i;

	long grbuflen;
	char *grbuf = NULL;
	struct group grstorage, *group = NULL;
	struct passwd *pw = NULL;

	errno = 0;
	grbuflen = sysconf(_SC_GETGR_R_SIZE_MAX);
	if (grbuflen == -1 && errno == 0)
		/* sysconf returning -1 with no errno means indeterminate size */
		grbuflen = 1024;
	else if (grbuflen <= 0)
		goto cleanup;
	grbuf = malloc(grbuflen);
	if (grbuf == NULL)
		goto cleanup;

	const char *grname = selogin + 1;

	errno = 0;
	while ((retval = getgrnam_r(grname, &grstorage, grbuf, (size_t)grbuflen,
				    &group)) != 0 &&
	       errno == ERANGE) {
		char *new_grbuf;
		if (__builtin_smull_overflow(grbuflen, 2, &grbuflen)) {
			ERR(s->h_semanage, "Overflow");
			goto cleanup;
		}
		new_grbuf = realloc(grbuf, grbuflen);
		if (new_grbuf == NULL)
			goto cleanup;
		grbuf = new_grbuf;
	}
	if (lookup_failed(retval)) {
		ERR(s->h_semanage, "could not look up group %s: %s", grname,
		    strerror(retval));
		goto cleanup;
	}
	if (retval != 0 && retval != ENOENT) {
		WARN(s->h_semanage,
		     "could not look up group %s, ignoring its login mapping: %s",
		     grname, strerror(retval));
		retval = STATUS_SUCCESS;
		goto cleanup;
	}
	retval = STATUS_SUCCESS;

	if (group == NULL) {
		/* Only this mapping is left out. */
		WARN(s->h_semanage,
		     "Can't find group named %s, ignoring its login mapping.",
		     grname);
		goto cleanup;
	}

	/*
	 * The lookup has left 0 in retval: what fails from here on must not
	 * be taken for success, with the rest of the group left out.
	 */
	retval = STATUS_ERR;

	size_t nmembers = 0;
	char **members = group->gr_mem;

	while (*members != NULL) {
		nmembers++;
		members++;
	}

	for (i = 0; i < nmembers; i++) {
		const char *uname = group->gr_mem[i];

		if (add_user(s, head, user, uname, sename, selogin) < 0) {
			goto cleanup;
		}
	}

	setpwent();
	while (1) {
		errno = 0;
		pw = getpwent();
		if (pw == NULL) {
			/* The end of the users, or they cannot all be read:
			 * those that have the group as their primary group
			 * would be left out. */
			if (lookup_failed(errno)) {
				ERR(s->h_semanage,
				    "could not read the users for group %s: %s",
				    grname, strerror(errno));
				goto cleanup;
			}
			break;
		}
		// skip users who also have this group as their
		// primary group
		if (lfind(pw->pw_name, group->gr_mem, &nmembers, sizeof(char *),
			  &STR_COMPARATOR)) {
			continue;
		}

		if (group->gr_gid == pw->pw_gid) {
			if (add_user(s, head, user, pw->pw_name, sename,
				     selogin) < 0) {
				goto cleanup;
			}
		}
	}

	retval = STATUS_SUCCESS;
cleanup:
	endpwent();
	free(grbuf);

	return retval;
}

static genhomedircon_user_entry_t *get_users(genhomedircon_settings_t *s,
					     int *errors)
{
	genhomedircon_user_entry_t *head = NULL;
	semanage_seuser_t **seuser_list = NULL;
	unsigned int nseusers = 0;
	semanage_user_t **user_list = NULL;
	unsigned int nusers = 0;
	semanage_user_t **u = NULL;
	const char *name = NULL;
	const char *seuname = NULL;
	unsigned int i;
	int retval;

	*errors = 0;
	retval = semanage_seuser_list(s->h_semanage, &seuser_list, &nseusers);
	if (retval < 0 || (nseusers < 1)) {
		/* if there are no users, this function can't do any other work */
		return NULL;
	}

	if (semanage_user_list(s->h_semanage, &user_list, &nusers) < 0) {
		nusers = 0;
	}

	qsort(seuser_list, nseusers, sizeof(semanage_seuser_t *),
	      &seuser_sort_func);
	qsort(user_list, nusers, sizeof(semanage_user_t *), user_sort_func);

	for (i = 0; i < nseusers; i++) {
		seuname = semanage_seuser_get_sename(seuser_list[i]);
		name = semanage_seuser_get_name(seuser_list[i]);

		if (strcmp(name, DEFAULT_LOGIN) == 0)
			continue;

		/* find the user structure given the name */
		u = bsearch(seuname, user_list, nusers,
			    sizeof(semanage_user_t *), name_user_cmp);

		/* %groupname syntax */
		if (name[0] == '%') {
			retval = get_group_users(s, &head, u ? *u : NULL,
						 seuname, name);
		} else {
			retval = add_user(s, &head, u ? *u : NULL, name,
					  seuname, name);
		}

		if (retval != 0) {
			*errors = STATUS_ERR;
			goto cleanup;
		}
	}

cleanup:
	if (*errors) {
		for (; head; pop_user_entry(&head)) {
			/* the pop function takes care of all the cleanup
			   so the loop body is just empty */
		}
	}
	for (i = 0; i < nseusers; i++) {
		semanage_seuser_free(seuser_list[i]);
	}
	free(seuser_list);

	for (i = 0; i < nusers; i++) {
		semanage_user_free(user_list[i]);
	}
	free(user_list);

	return head;
}

static int write_gen_home_dir_context(genhomedircon_settings_t *s, FILE *out,
				      semanage_list_t *username_context_tpl,
				      semanage_list_t *user_context_tpl,
				      semanage_list_t *homedir_context_tpl)
{
	genhomedircon_user_entry_t *users;
	int errors = 0;

	users = get_users(s, &errors);
	if (!users && errors) {
		return STATUS_ERR;
	}

	for (; users; pop_user_entry(&users)) {
		if (name_is_path(users) &&
		    (user_context_tpl ||
		     template_has(username_context_tpl, TEMPLATE_USERNAME))) {
			WARN(s->h_semanage,
			     "The name of %s, a member of the group %s, is not a single path component, leaving out the file contexts for its name.",
			     MSG_STR(users->name), users->login + 1);
		}
		if (write_home_dir_context(s, out, homedir_context_tpl, users))
			goto err;
		if (write_username_context(s, out, username_context_tpl, users))
			goto err;
		if (write_user_context(s, out, user_context_tpl, users))
			goto err;
	}

	return STATUS_SUCCESS;
err:
	for (; users; pop_user_entry(&users)) {
		/* the pop function takes care of all the cleanup
	 * so the loop body is just empty */
	}

	return STATUS_ERR;
}

/**
 * @param	s	settings structure, stores various paths etc. Must never be NULL
 * @param	out	the FILE to put all the output in.
 * @return	0 on success
 */
static int write_context_file(genhomedircon_settings_t *s, FILE *out)
{
	semanage_list_t *homedirs = NULL;
	semanage_list_t *h = NULL;
	semanage_list_t *homedir_context_tpl = NULL;
	semanage_list_t *homeroot_context_tpl = NULL;
	semanage_list_t *username_context_tpl = NULL;
	semanage_list_t *user_context_tpl = NULL;
	int retval = STATUS_SUCCESS;

	homedir_context_tpl = make_template(s, &HOME_DIR_PRED);
	homeroot_context_tpl = make_template(s, &HOME_ROOT_PRED);
	username_context_tpl = make_template(s, &USERNAME_CONTEXT_PRED);
	user_context_tpl = make_template(s, &USER_CONTEXT_PRED);

	if (!homedir_context_tpl && !homeroot_context_tpl &&
	    !username_context_tpl && !user_context_tpl)
		goto done;

	if (write_file_context_header(out) != STATUS_SUCCESS) {
		retval = STATUS_ERR;
		goto done;
	}

	if (setup_fallback_user(s) != 0) {
		retval = STATUS_ERR;
		goto done;
	}

	if (homedir_context_tpl || homeroot_context_tpl) {
		if (get_home_dirs(s, &homedirs) != STATUS_SUCCESS) {
			ERR(s->h_semanage,
			    "Could not get the home directories");
			retval = STATUS_ERR;
			goto done;
		}
		if (!homedirs) {
			WARN(s->h_semanage,
			     "no home directories were available, exiting without writing");
			goto done;
		}
		s->home_roots = homedirs;

		for (h = homedirs; h; h = h->next) {
			char *hd_re = fc_regex_escape(h->data);
			char *temp = NULL;

			if (!hd_re || asprintf(&temp, "%s/%s", hd_re,
					       FALLBACK_NAME) < 0) {
				free(hd_re);
				retval = STATUS_ERR;
				goto done;
			}

			free(s->fallback->home);
			s->fallback->home = temp;

			if (write_home_dir_context(s, out, homedir_context_tpl,
						   s->fallback) !=
			    STATUS_SUCCESS) {
				free(temp);
				free(hd_re);
				s->fallback->home = NULL;
				retval = STATUS_ERR;
				goto done;
			}
			if (write_home_root_context(s, out,
						    homeroot_context_tpl,
						    hd_re) != STATUS_SUCCESS) {
				free(temp);
				free(hd_re);
				s->fallback->home = NULL;
				retval = STATUS_ERR;
				goto done;
			}

			free(temp);
			free(hd_re);
			s->fallback->home = NULL;
		}
	}
	if (user_context_tpl || username_context_tpl) {
		if (write_username_context(s, out, username_context_tpl,
					   s->fallback) != STATUS_SUCCESS) {
			retval = STATUS_ERR;
			goto done;
		}

		if (write_user_context(s, out, user_context_tpl, s->fallback) !=
		    STATUS_SUCCESS) {
			retval = STATUS_ERR;
			goto done;
		}
	}

	/* Users with their own login mapping need their HOME_DIR entries
	 * even if the policy has no USER, USERNAME or USERID template. */
	if (homedir_context_tpl || user_context_tpl || username_context_tpl) {
		if (write_gen_home_dir_context(
			    s, out, username_context_tpl, user_context_tpl,
			    homedir_context_tpl) != STATUS_SUCCESS) {
			retval = STATUS_ERR;
		}
	}

done:
	/* Cleanup */
	s->home_roots = NULL;
	semanage_list_destroy(&homedirs);
	semanage_list_destroy(&username_context_tpl);
	semanage_list_destroy(&user_context_tpl);
	semanage_list_destroy(&homedir_context_tpl);
	semanage_list_destroy(&homeroot_context_tpl);

	return retval;
}

int semanage_genhomedircon(semanage_handle_t *sh, sepol_policydb_t *policydb,
			   int usepasswd, char *ignoredirs)
{
	genhomedircon_settings_t s;
	FILE *out = NULL;
	int retval = 0;

	assert(sh);

	s.homedir_template_path =
		semanage_path(SEMANAGE_TMP, SEMANAGE_HOMEDIR_TMPL);
	s.fcfilepath = semanage_path(SEMANAGE_TMP, SEMANAGE_STORE_FC_HOMEDIRS);
	s.local_subs = NULL;
	s.dist_subs = NULL;
	s.home_roots = NULL;

	s.fallback = calloc(1, sizeof(genhomedircon_user_entry_t));
	if (s.fallback == NULL) {
		retval = STATUS_ERR;
		goto done;
	}

	s.fallback->name = strdup(FALLBACK_NAME);
	s.fallback->name_re = strdup(FALLBACK_NAME);
	s.fallback->uid = strdup(FALLBACK_UIDGID);
	s.fallback->gid = strdup(FALLBACK_UIDGID);
	s.fallback->sename = strdup(FALLBACK_SENAME);
	s.fallback->prefix = strdup(FALLBACK_PREFIX);
	s.fallback->level = strdup(FALLBACK_LEVEL);
	if (s.fallback->name == NULL || s.fallback->name_re == NULL ||
	    s.fallback->uid == NULL || s.fallback->gid == NULL ||
	    s.fallback->sename == NULL || s.fallback->prefix == NULL ||
	    s.fallback->level == NULL) {
		retval = STATUS_ERR;
		goto done;
	}

	if (ignoredirs)
		ignore_setup(ignoredirs);

	s.usepasswd = usepasswd;
	s.h_semanage = sh;
	s.policydb = policydb;

	if (load_subs_file(sh, false, &s.local_subs) < 0 ||
	    load_subs_file(sh, true, &s.dist_subs) < 0) {
		ERR(sh, "Could not load the path substitution rules");
		retval = STATUS_ERR;
		goto done;
	}

	if (!(out = fopen(s.fcfilepath, "we"))) {
		/* couldn't open output file */
		ERR(sh, "Could not open the file_context file for writing");
		retval = STATUS_ERR;
		goto done;
	}

	retval = write_context_file(&s, out);

done:
	if (out != NULL)
		if (fclose(out) != 0 && errno != EINTR)
			retval = STATUS_ERR;

	while (s.fallback)
		pop_user_entry(&(s.fallback));

	semanage_path_subs_free(&s.local_subs);
	semanage_path_subs_free(&s.dist_subs);

	ignore_free();

	return retval;
}
