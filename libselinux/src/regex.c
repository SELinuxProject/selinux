#include <assert.h>
#include <endian.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "regex.h"
#include "label_file.h"
#include "selinux_internal.h"

#ifdef USE_PCRE2
#define REGEX_ARCH_SIZE_T PCRE2_SIZE
#else
#define REGEX_ARCH_SIZE_T size_t
#endif

#ifndef __BYTE_ORDER__

/* If the compiler doesn't define __BYTE_ORDER__, try to use the C
 * library <endian.h> header definitions. */
#ifndef __BYTE_ORDER
#error Neither __BYTE_ORDER__ nor __BYTE_ORDER defined. Unable to determine endianness.
#endif

#define __ORDER_LITTLE_ENDIAN __LITTLE_ENDIAN
#define __ORDER_BIG_ENDIAN __BIG_ENDIAN
#define __BYTE_ORDER__ __BYTE_ORDER

#endif

/**
 * This constructor function allocates a buffer for a regex_data structure.
 * The buffer is being initialized with zeroes.
 */
static struct regex_data *regex_data_create(void);

#ifdef USE_PCRE2
static pthread_key_t match_data_key;
static pthread_once_t match_data_key_once = PTHREAD_ONCE_INIT;
static int match_data_key_alloc_failed = 0;
static int match_data_key_created = 0;
static pthread_once_t once = PTHREAD_ONCE_INIT;
/*
 * Owned by the thread and freed together with its match data. The library
 * destructor also runs from exit(), while other threads may still be matching,
 * so it must not free a context that other threads use.
 */
static __thread pcre2_match_context *match_context;
static char arch_string_buffer[32];

/*
 * Limit the number of backtrack steps to prevent catastrophic backtracking
 * (ReDoS) from crafted file context patterns or lookup keys. 10 million steps
 * is generous for legitimate file context patterns while bounding worst-case
 * matching time to milliseconds.
 */
#define REGEX_MATCH_LIMIT 10000000U

static void regex_arch_string_init(void)
{
	char const *endianness;
	int rc;

	if (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
		endianness = "el";
	else if (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
		endianness = "eb";
	else {
		arch_string_buffer[0] = '\0';
		return;
	}

	rc = snprintf(arch_string_buffer, sizeof(arch_string_buffer),
		      "%zu-%zu-%s", sizeof(void *), sizeof(REGEX_ARCH_SIZE_T),
		      endianness);
	if (rc < 0 || (size_t)rc >= sizeof(arch_string_buffer)) {
		arch_string_buffer[0] = '\0';
		return;
	}
}

const char *regex_arch_string(void)
{
	__selinux_once(once, regex_arch_string_init);

	return arch_string_buffer[0] != '\0' ? arch_string_buffer : NULL;
}

struct regex_data {
	pcre2_code *regex; /* compiled regular expression */
};

int regex_prepare_data(struct regex_data **regex, char const *pattern_string,
		       struct regex_error_data *errordata, bool jit)
{
	pcre2_compile_context *cctx;

	memset(errordata, 0, sizeof(struct regex_error_data));
	*regex = NULL;

	/*
	 * The compile context is owned by this call. A shared one could only
	 * be freed by the library destructor, which also runs from exit()
	 * while other threads may still be compiling.
	 */
	cctx = pcre2_compile_context_create(NULL);
	if (!cctx)
		return -1;
	pcre2_set_compile_extra_options(cctx, PCRE2_EXTRA_MATCH_LINE);

	*regex = regex_data_create();
	if (!(*regex))
		goto err;

	/*
	 * PCRE2_EXTRA_MATCH_LINE anchors the pattern as ^(?:pattern)$
	 * inside pcre2 after parsing, so a top-level | is grouped, an
	 * unmatched parenthesis in the pattern is still rejected, and
	 * (?x)/\Q inside the pattern cannot swallow the anchoring.
	 * PCRE2_DOLLAR_ENDONLY makes the injected $ match only at the end
	 * of the subject.
	 */
	(*regex)->regex = pcre2_compile((PCRE2_SPTR)pattern_string,
					PCRE2_ZERO_TERMINATED,
					PCRE2_DOTALL | PCRE2_DOLLAR_ENDONLY,
					&errordata->error_code,
					&errordata->error_offset, cctx);
	if (!(*regex)->regex) {
		goto err;
	}

	/* JIT-compile for complete matching only. pcre2_match() uses the JIT
	 * automatically when available, avoiding the interpreter's
	 * susceptibility to catastrophic backtracking. Partial matches fall
	 * back to the interpreter, protected by the match limit. Failures
	 * are non-fatal. */
	if (jit)
		(void)pcre2_jit_compile((*regex)->regex, PCRE2_JIT_COMPLETE);

	pcre2_compile_context_free(cctx);
	return 0;

err:
	pcre2_compile_context_free(cctx);
	regex_data_free(*regex);
	*regex = NULL;
	return -1;
}

char const *regex_version(void)
{
	static char version_buf[256];
	size_t len = pcre2_config(PCRE2_CONFIG_VERSION, NULL);
	if (len <= 0 || len > sizeof(version_buf))
		return NULL;

	pcre2_config(PCRE2_CONFIG_VERSION, version_buf);
	return version_buf;
}

int regex_load_mmap(struct mmap_area *mmap_area, struct regex_data **regex,
		    int do_load_precompregex, bool jit, bool *regex_compiled)
{
	int rc;
	uint32_t data_u32, entry_len, options;

	*regex_compiled = false;
	rc = next_entry(&data_u32, mmap_area, sizeof(uint32_t));
	if (rc < 0)
		return -1;

	entry_len = be32toh(data_u32);

	if (entry_len > mmap_area->next_len)
		return -1;

	if (entry_len && do_load_precompregex) {
		/*
		 * this should yield exactly one because we store one pattern at
		 * a time
		 */
		rc = pcre2_serialize_get_number_of_codes(mmap_area->next_addr);
		if (rc != 1)
			return -1;

		*regex = regex_data_create();
		if (!*regex)
			return -1;

		rc = pcre2_serialize_decode(&(*regex)->regex, 1,
					    (PCRE2_SPTR)mmap_area->next_addr,
					    NULL);
		if (rc != 1)
			goto err;

		/*
		 * regex_prepare_data() anchors through the compile options.
		 * Code serialized by a libselinux that still anchored as
		 * ^pattern$ lacks PCRE2_DOLLAR_ENDONLY and matches
		 * differently, but is stored in the same file format. Do
		 * not use it; the regex is then compiled from its string
		 * on first use.
		 */
		rc = pcre2_pattern_info((*regex)->regex, PCRE2_INFO_ARGOPTIONS,
					&options);
		if (rc < 0)
			goto err;

		if (options & PCRE2_DOLLAR_ENDONLY) {
			if (jit)
				(void)pcre2_jit_compile((*regex)->regex,
							PCRE2_JIT_COMPLETE);

			*regex_compiled = true;
		} else {
			regex_data_free(*regex);
			*regex = NULL;
		}
	}

	/* and skip the decoded bit */
	rc = next_entry(NULL, mmap_area, entry_len);
	if (rc < 0)
		goto err;

	return 0;
err:
	regex_data_free(*regex);
	*regex = NULL;
	return -1;
}

int regex_writef(const struct regex_data *regex, FILE *fp,
		 int do_write_precompregex)
{
	int rc = 0;
	size_t len;
	PCRE2_SIZE serialized_size;
	uint32_t to_write = 0, data_u32;
	PCRE2_UCHAR *bytes = NULL;

	if (do_write_precompregex) {
		/* encode the pattern for serialization */
		rc = pcre2_serialize_encode((const pcre2_code **)&regex->regex,
					    1, &bytes, &serialized_size, NULL);
		if (rc != 1 || serialized_size >= UINT32_MAX) {
			rc = -3;
			goto out;
		}
		to_write = serialized_size;
	}

	/* write serialized pattern's size */
	data_u32 = htobe32(to_write);
	len = fwrite(&data_u32, sizeof(uint32_t), 1, fp);
	if (len != 1) {
		rc = -1;
		goto out;
	}

	if (do_write_precompregex) {
		/* write serialized pattern */
		len = fwrite(bytes, 1, to_write, fp);
		if (len != to_write)
			rc = -1;
	}

out:
	if (bytes)
		pcre2_serialize_free(bytes);

	return rc;
}

static void match_data_thread_free(void *ptr)
{
	pcre2_match_data_free(ptr);
	pcre2_match_context_free(match_context);
	match_context = NULL;
}

static void match_data_key_init(void)
{
	if (__selinux_key_create(&match_data_key, match_data_thread_free) == 0)
		match_data_key_created = 1;
	else
		match_data_key_alloc_failed = 1;
}

static void __attribute__((destructor)) match_data_key_destroy(void)
{
	void *match_data;

	if (match_data_key_created) {
		/*
		 * Deleting the key does not run its destructor. Release what
		 * the calling thread owns, so that a thread which unloads the
		 * library after its own lookups leaks nothing; what any other
		 * thread owns may still be in use and is left alone.
		 */
		match_data = __selinux_getspecific(match_data_key);
		if (match_data) {
			match_data_thread_free(match_data);
			(void)__selinux_setspecific(match_data_key, NULL);
		}
		__selinux_key_delete(match_data_key);
		match_data_key_created = 0;
	}
}

void regex_data_free(struct regex_data *regex)
{
	if (regex) {
		if (regex->regex)
			pcre2_code_free(regex->regex);
		free(regex);
	}
}

int regex_match(struct regex_data *regex, char const *subject, int partial)
{
	int rc;
	bool temporary = false;
	pcre2_match_data *match_data = NULL;
	pcre2_match_context *mctx;

	__selinux_once(match_data_key_once, match_data_key_init);

	if (!match_data_key_alloc_failed) {
		match_data = __selinux_getspecific(match_data_key);
		if (!match_data) {
			match_data = pcre2_match_data_create(1, NULL);
			if (match_data) {
				temporary =
					__selinux_setspecific(match_data_key,
							      match_data) != 0;
			}
		}
	}

	if (!match_data) {
		match_data = pcre2_match_data_create_from_pattern(regex->regex,
								  NULL);
		if (!match_data)
			return REGEX_ERROR;
		temporary = true;
	}

	/*
	 * Keep the match context for the thread only if the thread-specific
	 * match data will have it freed at thread exit. Without a context the
	 * match proceeds with the default limits.
	 */
	mctx = match_context;
	if (!mctx) {
		mctx = pcre2_match_context_create(NULL);
		if (mctx) {
			pcre2_set_match_limit(mctx, REGEX_MATCH_LIMIT);
			if (!temporary)
				match_context = mctx;
		}
	}

	/* Use pcre2_match() rather than pcre2_jit_match(): pcre2_match()
	 * automatically uses the JIT when the code has been compiled with
	 * pcre2_jit_compile(), while pcre2_jit_match() is known to produce
	 * incorrect results on some platforms (e.g. aarch64). */
	rc = pcre2_match(regex->regex, (PCRE2_SPTR)subject,
			 PCRE2_ZERO_TERMINATED, 0,
			 partial ? PCRE2_PARTIAL_SOFT : 0, match_data, mctx);

	if (temporary)
		pcre2_match_data_free(match_data);
	if (mctx != match_context)
		pcre2_match_context_free(mctx);

	if (rc >= 0)
		return REGEX_MATCH;
	switch (rc) {
	case PCRE2_ERROR_PARTIAL:
		return REGEX_MATCH_PARTIAL;
	case PCRE2_ERROR_NOMATCH:
		return REGEX_NO_MATCH;
	default:
		return REGEX_ERROR;
	}
}

/*
 * TODO Replace this compare function with something that actually compares the
 * regular expressions.
 * This compare function basically just compares the binary representations of
 * the automatons, and because this representation contains pointers and
 * metadata, it can only return a match if regex1 == regex2.
 * Preferably, this function would be replaced with an algorithm that computes
 * the equivalence of the automatons systematically.
 */
int regex_cmp(const struct regex_data *regex1, const struct regex_data *regex2)
{
	int rc;
	size_t len1, len2;
	rc = pcre2_pattern_info(regex1->regex, PCRE2_INFO_SIZE, &len1);
	assert(rc == 0);
	rc = pcre2_pattern_info(regex2->regex, PCRE2_INFO_SIZE, &len2);
	assert(rc == 0);
	if (len1 != len2 || memcmp(regex1->regex, regex2->regex, len1))
		return SELABEL_INCOMPARABLE;

	return SELABEL_EQUAL;
}

static struct regex_data *regex_data_create(void)
{
	struct regex_data *regex_data =
		(struct regex_data *)calloc(1, sizeof(struct regex_data));
	return regex_data;
}

#else // !USE_PCRE2
char const *regex_arch_string(void)
{
	return "N/A";
}

/* Prior to version 8.20, libpcre did not have pcre_free_study() */
#if (PCRE_MAJOR < 8 || (PCRE_MAJOR == 8 && PCRE_MINOR < 20))
#define pcre_free_study pcre_free
#endif

struct regex_data {
	int owned; /*
		      * non zero if regex and pcre_extra is owned by this
		      * structure and thus must be freed on destruction.
		      */
	pcre *regex; /* compiled regular expression */
	union {
		pcre_extra *sd; /* pointer to extra compiled stuff */
		pcre_extra lsd; /* used to hold the mmap'd version */
	};
};

int regex_prepare_data(struct regex_data **regex, char const *pattern_string,
		       struct regex_error_data *errordata,
		       bool jit __attribute__((unused)))
{
	char *anchored, *cp;
	size_t len;

	memset(errordata, 0, sizeof(struct regex_error_data));

	*regex = regex_data_create();
	if (!(*regex))
		return -1;

	/*
	 * Anchor as \A(?:...\E)\z so a top-level | stays inside the anchors,
	 * a trailing newline in the subject is not matched, and a pattern
	 * ending inside \Q does not swallow the closing group and anchor.
	 * PCRE1 has no equivalent of PCRE2_EXTRA_MATCH_LINE, so an (?x)#...
	 * comment at the end of the pattern will still consume the suffix;
	 * that case is left unhandled on this legacy path.
	 */
	len = strlen(pattern_string);
#define REPREFIX "\\A(?:"
#define RESUFFIX "\\E)\\z"
	cp = anchored = malloc(len + strlen(REPREFIX) + strlen(RESUFFIX) + 1);
	if (!anchored)
		goto err;

	cp = mempcpy(cp, REPREFIX, strlen(REPREFIX));
	cp = mempcpy(cp, pattern_string, len);
	cp = mempcpy(cp, RESUFFIX, strlen(RESUFFIX));
	*cp = '\0';
#undef REPREFIX
#undef RESUFFIX

	(*regex)->regex = pcre_compile(anchored,
				       PCRE_DOTALL | PCRE_DOLLAR_ENDONLY,
				       &errordata->error_buffer,
				       &errordata->error_offset, NULL);
	free(anchored);
	if (!(*regex)->regex)
		goto err;

	(*regex)->owned = 1;

	(*regex)->sd = pcre_study((*regex)->regex, 0, &errordata->error_buffer);
	if (!(*regex)->sd && errordata->error_buffer)
		goto err;

	return 0;

err:
	regex_data_free(*regex);
	*regex = NULL;
	return -1;
}

char const *regex_version(void)
{
	return pcre_version();
}

int regex_load_mmap(struct mmap_area *mmap_area, struct regex_data **regex,
		    int do_load_precompregex __attribute__((unused)),
		    bool jit __attribute__((unused)), bool *regex_compiled)
{
	int rc;
	uint32_t data_u32, entry_len;
	size_t info_len;
	unsigned long options;

	rc = next_entry(&data_u32, mmap_area, sizeof(uint32_t));
	if (rc < 0)
		return -1;

	entry_len = be32toh(data_u32);
	if (!entry_len)
		return -1;

	*regex = regex_data_create();
	if (!(*regex))
		return -1;

	(*regex)->owned = 0;
	(*regex)->regex = (pcre *)mmap_area->next_addr;
	rc = next_entry(NULL, mmap_area, entry_len);
	if (rc < 0)
		goto err;

	/*
	 * Check that regex lengths match. pcre_fullinfo()
	 * also validates its magic number.
	 */
	rc = pcre_fullinfo((*regex)->regex, NULL, PCRE_INFO_SIZE, &info_len);
	if (rc < 0 || info_len != entry_len)
		goto err;

	rc = next_entry(&data_u32, mmap_area, sizeof(uint32_t));
	if (rc < 0)
		goto err;

	entry_len = be32toh(data_u32);

	if (entry_len) {
		(*regex)->lsd.study_data = (void *)mmap_area->next_addr;
		(*regex)->lsd.flags |= PCRE_EXTRA_STUDY_DATA;
		rc = next_entry(NULL, mmap_area, entry_len);
		if (rc < 0)
			goto err;

		/* Check that study data lengths match. */
		rc = pcre_fullinfo((*regex)->regex, &(*regex)->lsd,
				   PCRE_INFO_STUDYSIZE, &info_len);
		if (rc < 0 || info_len != entry_len)
			goto err;
	}

	/*
	 * regex_prepare_data() sets PCRE_DOLLAR_ENDONLY since it anchors as
	 * \A(?:pattern)\z. Code written by a libselinux that still anchored
	 * as ^pattern$ lacks it and matches differently, but is stored in
	 * the same file format. Do not use it; the regex is then compiled
	 * from its string on first use.
	 */
	rc = pcre_fullinfo((*regex)->regex, NULL, PCRE_INFO_OPTIONS, &options);
	if (rc < 0)
		goto err;

	if (!(options & PCRE_DOLLAR_ENDONLY)) {
		regex_data_free(*regex);
		*regex = NULL;
		return 0;
	}

	*regex_compiled = true;
	return 0;

err:
	regex_data_free(*regex);
	*regex = NULL;
	return -1;
}

static inline const pcre_extra *get_pcre_extra(const struct regex_data *regex)
{
	if (!regex)
		return NULL;
	if (regex->owned) {
		return regex->sd;
	} else if (regex->lsd.study_data) {
		return &regex->lsd;
	} else {
		return NULL;
	}
}

int regex_writef(const struct regex_data *regex, FILE *fp,
		 int do_write_precompregex __attribute__((unused)))
{
	int rc;
	size_t len;
	uint32_t data_u32;
	size_t size;
	const pcre_extra *sd = get_pcre_extra(regex);

	/* determine the size of the pcre data in bytes */
	rc = pcre_fullinfo(regex->regex, NULL, PCRE_INFO_SIZE, &size);
	if (rc < 0 || size >= UINT32_MAX)
		return -3;

	/* write the number of bytes in the pcre data */
	data_u32 = htobe32(size);
	len = fwrite(&data_u32, sizeof(uint32_t), 1, fp);
	if (len != 1)
		return -1;

	/* write the actual pcre data as a char array */
	len = fwrite(regex->regex, 1, size, fp);
	if (len != size)
		return -1;

	if (sd) {
		/* determine the size of the pcre study info */
		rc = pcre_fullinfo(regex->regex, sd, PCRE_INFO_STUDYSIZE,
				   &size);
		if (rc < 0 || size >= UINT32_MAX)
			return -3;
	} else
		size = 0;

	/* write the number of bytes in the pcre study data */
	data_u32 = htobe32(size);
	len = fwrite(&data_u32, sizeof(uint32_t), 1, fp);
	if (len != 1)
		return -1;

	if (sd) {
		/* write the actual pcre study data as a char array */
		len = fwrite(sd->study_data, 1, size, fp);
		if (len != size)
			return -1;
	}

	return 0;
}

void regex_data_free(struct regex_data *regex)
{
	if (regex) {
		if (regex->owned) {
			if (regex->regex)
				pcre_free(regex->regex);
			if (regex->sd)
				pcre_free_study(regex->sd);
		}
		free(regex);
	}
}

int regex_match(struct regex_data *regex, char const *subject, int partial)
{
	int rc;

	rc = pcre_exec(regex->regex, get_pcre_extra(regex), subject,
		       strlen(subject), 0, partial ? PCRE_PARTIAL_SOFT : 0,
		       NULL, 0);
	switch (rc) {
	case 0:
		return REGEX_MATCH;
	case PCRE_ERROR_PARTIAL:
		return REGEX_MATCH_PARTIAL;
	case PCRE_ERROR_NOMATCH:
		return REGEX_NO_MATCH;
	default:
		return REGEX_ERROR;
	}
}

/*
 * TODO Replace this compare function with something that actually compares the
 * regular expressions.
 * This compare function basically just compares the binary representations of
 * the automatons, and because this representation contains pointers and
 * metadata, it can only return a match if regex1 == regex2.
 * Preferably, this function would be replaced with an algorithm that computes
 * the equivalence of the automatons systematically.
 */
int regex_cmp(const struct regex_data *regex1, const struct regex_data *regex2)
{
	int rc;
	size_t len1, len2;
	rc = pcre_fullinfo(regex1->regex, NULL, PCRE_INFO_SIZE, &len1);
	assert(rc == 0);
	rc = pcre_fullinfo(regex2->regex, NULL, PCRE_INFO_SIZE, &len2);
	assert(rc == 0);
	if (len1 != len2 || memcmp(regex1->regex, regex2->regex, len1))
		return SELABEL_INCOMPARABLE;

	return SELABEL_EQUAL;
}

static struct regex_data *regex_data_create(void)
{
	return (struct regex_data *)calloc(1, sizeof(struct regex_data));
}

#endif

void regex_format_error(struct regex_error_data const *error_data, char *buffer,
			size_t buf_size)
{
	unsigned the_end_length;
	char *ptr;
	int rc = 0;
	size_t pos = 0;

	if (!buffer || !buf_size)
		return;

	the_end_length = buf_size > 4 ? 4 : buf_size;
	ptr = &buffer[buf_size - the_end_length];
	rc = snprintf(buffer, buf_size, "REGEX back-end error: ");
	if (rc < 0)
		/*
		 * If snprintf fails it constitutes a logical error that needs
		 * fixing.
		 */
		abort();

	pos += rc;
	if (pos >= buf_size)
		goto truncated;

	/* Return early if there is no error to format */
#ifdef USE_PCRE2
	if (!error_data->error_code) {
		rc = snprintf(buffer + pos, buf_size - pos, "no error code");
		if (rc < 0)
			abort();
		pos += rc;
		if (pos >= buf_size)
			goto truncated;
		return;
	}
#else
	if (!error_data->error_buffer) {
		rc = snprintf(buffer + pos, buf_size - pos, "empty error");
		if (rc < 0)
			abort();
		pos += rc;
		if (pos >= buf_size)
			goto truncated;
		return;
	}
#endif

	if (error_data->error_offset > 0) {
#ifdef USE_PCRE2
		rc = snprintf(buffer + pos, buf_size - pos,
			      "At offset %zu: ", error_data->error_offset);
#else
		rc = snprintf(buffer + pos, buf_size - pos,
			      "At offset %d: ", error_data->error_offset);
#endif
		if (rc < 0)
			abort();
		pos += rc;
		if (pos >= buf_size)
			goto truncated;
	}

#ifdef USE_PCRE2
	rc = pcre2_get_error_message(error_data->error_code,
				     (PCRE2_UCHAR *)(buffer + pos),
				     buf_size - pos);
	if (rc == PCRE2_ERROR_NOMEMORY)
		goto truncated;
#else
	rc = snprintf(buffer + pos, buf_size - pos, "%s",
		      error_data->error_buffer);
	if (rc < 0)
		abort();

	if ((size_t)rc < strlen(error_data->error_buffer))
		goto truncated;
#endif

	return;

truncated:
	/* replace end of string with "..." to indicate that it was truncated */
	switch (the_end_length) {
	/* no break statements, fall-through is intended */
	case 4:
		*ptr++ = '.';
		/* FALLTHRU */
	case 3:
		*ptr++ = '.';
		/* FALLTHRU */
	case 2:
		*ptr++ = '.';
		/* FALLTHRU */
	case 1:
		*ptr++ = '\0';
		/* FALLTHRU */
	default:
		break;
	}
}
