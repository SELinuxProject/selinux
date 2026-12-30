
/* Copyright (c) 2008-2009 Nall Design Works
   Copyright 2006 Trusted Computer Solutions, Inc. */

/*
 Exported Interface

 int init_translations(void);
 void finish_context_translations(void);
 int trans_context(const char *, char **);
 int untrans_context(const char *, char **);

*/

#include <math.h>
#include <glob.h>
#include <values.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <stdint.h>
#include <ctype.h>
#include <selinux/selinux.h>
#include <selinux/context.h>
#include <syslog.h>
#include <errno.h>
#include <pcre2.h>
#include <ctype.h>
#include <time.h>
#include <sys/time.h>

#include "mls_level.h"
#include "mcstrans.h"

#define N_BUCKETS 1453
#define CACHE_MAX_ENTRIES 65536

#define log_error(fmt, ...) fprintf(stderr, fmt, __VA_ARGS__)

#ifdef DEBUG
#define log_debug(fmt, ...) fprintf(stderr, fmt, __VA_ARGS__)
#else
#define log_debug(fmt, ...) \
	do {                \
	} while (0)
#endif

#ifndef MAX_CATS
#define MAX_CATS 1024
#endif
static unsigned int maxbit = 0;

/* Define data structures */
typedef struct context_map_node {
	char *key;
	char *value;
	struct context_map_node *next;
} context_map_node_t;

typedef struct affix {
	char *text;
	struct affix *next;
} affix_t;

typedef struct word {
	char *text;
	ebitmap_t cat;
	ebitmap_t normal;
	ebitmap_t inverse;
	struct word *next;
} word_t;

typedef struct word_group {
	char *name;
	char *whitespace;
	char *join;

	affix_t *prefixes;
	affix_t *suffixes;
	word_t *words;

	pcre2_code *prefix_regexp;
	pcre2_code *word_regexp;
	pcre2_code *suffix_regexp;

	ebitmap_t def;

	word_t **sword;
	unsigned int sword_len;

	struct word_group *next;
} word_group_t;

typedef struct base_classification {
	char *trans;
	mls_level_t *level;
	struct base_classification *next;
} base_classification_t;

typedef struct domain {
	char *name;

	unsigned int cache_entries;
	context_map_node_t *raw_to_trans[N_BUCKETS];
	context_map_node_t *trans_to_raw[N_BUCKETS];

	base_classification_t *base_classifications;
	word_group_t *groups;

	pcre2_code *base_classification_regexp;
	struct domain *next;
} domain_t;

static domain_t *domains;

typedef struct sens_constraint {
	char op;
	char *text;
	unsigned int sens;
	ebitmap_t cat;
	struct sens_constraint *next;
} sens_constraint_t;

static sens_constraint_t *sens_constraints;

typedef struct cat_constraint {
	char op;
	char *text;
	int nbits;
	ebitmap_t mask;
	ebitmap_t cat;
	struct cat_constraint *next;
} cat_constraint_t;

static cat_constraint_t *cat_constraints;

static unsigned int hash(const char *str)
{
	unsigned int hash = 5381;
	int c;

	while ((c = *(unsigned const char *)str++))
		hash = ((hash << 5) + hash) + c;

	return hash;
}

static context_map_node_t *new_cache_node(const char *key, const char *value)
{
	context_map_node_t *node = calloc(1, sizeof(*node));
	if (!node)
		return NULL;
	node->key = strdup(key);
	node->value = strdup(value);
	if (!node->key || !node->value) {
		free(node->key);
		free(node->value);
		free(node);
		return NULL;
	}
	return node;
}

static void free_cache_node(context_map_node_t *node)
{
	if (node) {
		free(node->key);
		free(node->value);
		free(node);
	}
}

static void append_cache_node(context_map_node_t **table,
			      context_map_node_t *node)
{
	context_map_node_t **p = &table[hash(node->key) % N_BUCKETS];
	while (*p)
		p = &(*p)->next;
	*p = node;
}

static int parse_category(ebitmap_t *e, const char *raw, bool allowinverse,
			  bool fromconfig)
{
	int inverse = 0;
	unsigned int low, high;
	while (*raw) {
		int n = 0;
		if (allowinverse && *raw == '~') {
			inverse = !inverse;
			raw++;
			continue;
		}
		if (sscanf(raw, "c%u%n", &low, &n) != 1)
			return -1;
		if (low >= MAX_CATS)
			return -1;
		if (!fromconfig && low >= maxbit)
			return -1;
		raw += n;
		if (*raw == '.') {
			raw++;
			n = 0;
			if (sscanf(raw, "c%u%n", &high, &n) != 1)
				return -1;
			if (high >= MAX_CATS)
				return -1;
			if (!fromconfig && high >= maxbit)
				return -1;
			raw += n;
		} else {
			high = low;
		}
		while (low <= high) {
			if (ebitmap_set_bit(e, low, inverse ? 0 : 1) < 0)
				return -1;
			if (fromconfig && low >= maxbit)
				maxbit = low + 1;
			low++;
		}
		if (*raw == ',') {
			raw++;
			inverse = 0;
		} else if (*raw != '\0') {
			return -1;
		}
	}
	return 0;
}

static int parse_ebitmap(ebitmap_t *e, ebitmap_t *def, const char *raw)
{
	int rc = ebitmap_cpy(e, def);
	if (rc < 0)
		return rc;
	rc = parse_category(e, raw, true, true);
	if (rc < 0)
		return rc;
	return 0;
}

static mls_level_t *parse_raw(const char *raw, bool fromconfig)
{
	mls_level_t *mls = calloc(1, sizeof(mls_level_t));
	int n = 0;
	if (!mls)
		return NULL;
	if (sscanf(raw, "s%u%n", &mls->sens, &n) != 1)
		goto err;
	raw += n;
	if (*raw == ':') {
		raw++;
		if (parse_category(&mls->cat, raw, false, fromconfig) < 0)
			goto err;
	} else if (*raw != '\0') {
		goto err;
	}

	return mls;

err:
	ebitmap_destroy(&mls->cat);
	free(mls);
	return NULL;
}

static void destroy_word(word_t **list, word_t *word)
{
	if (!word) {
		return;
	}
	for (; list && *list; list = &(*list)->next) {
		if (*list == word) {
			*list = word->next;
			break;
		}
	}
	free(word->text);
	ebitmap_destroy(&word->cat);
	ebitmap_destroy(&word->normal);
	ebitmap_destroy(&word->inverse);
	memset(word, 0, sizeof(word_t));
	free(word);
}

static word_t *create_word(word_t **list, const char *text)
{
	word_t *w = calloc(1, sizeof(word_t));
	if (!w) {
		goto err;
	}
	w->text = strdup(text);
	if (!w->text) {
		goto err;
	}
	if (list) {
		for (; *list; list = &(*list)->next)
			;
		*list = w;
	}

	return w;

err:
	log_error("create_word: allocation error %s", strerror(errno));
	destroy_word(NULL, w);
	return NULL;
}

static void destroy_group(word_group_t **list, word_group_t *group)
{
	for (; list && *list; list = &(*list)->next) {
		if (*list == group) {
			*list = group->next;
			break;
		}
	}
	while (group->prefixes) {
		affix_t *next = group->prefixes->next;
		free(group->prefixes->text);
		free(group->prefixes);
		group->prefixes = next;
	}
	while (group->suffixes) {
		affix_t *next = group->suffixes->next;
		free(group->suffixes->text);
		free(group->suffixes);
		group->suffixes = next;
	}
	while (group->words)
		destroy_word(&group->words, group->words);
	free(group->whitespace);
	free(group->name);
	free(group->sword);
	free(group->join);
	pcre2_code_free(group->prefix_regexp);
	pcre2_code_free(group->word_regexp);
	pcre2_code_free(group->suffix_regexp);
	ebitmap_destroy(&group->def);
	free(group);
}

static word_group_t *create_group(word_group_t **list, const char *name)
{
	word_group_t *group = calloc(1, sizeof(word_group_t));
	if (!group)
		return NULL;
	group->name = strdup(name);
	if (!group->name) {
		goto err;
	}
	group->join = strdup(" ");
	if (!group->join) {
		goto err;
	}
	group->whitespace = strdup(" ");
	if (!group->whitespace) {
		goto err;
	}
	group->sword = NULL;

	if (list) {
		for (; *list; list = &(*list)->next)
			;
		*list = group;
	}

	return group;

err:
	log_error("allocation error %s", strerror(errno));
	destroy_group(NULL, group);
	return NULL;
}

static void destroy_domain(domain_t *domain)
{
	int i;
	unsigned int rt = 0, tr = 0;

	if (!domain)
		return;

	for (i = 0; i < N_BUCKETS; i++) {
		context_map_node_t *ptr;
		for (ptr = domain->trans_to_raw[i]; ptr;) {
			context_map_node_t *t = ptr->next;
			free_cache_node(ptr);
			ptr = t;
			tr++;
		}
		domain->trans_to_raw[i] = NULL;
	}
	for (i = 0; i < N_BUCKETS; i++) {
		context_map_node_t *ptr;
		for (ptr = domain->raw_to_trans[i]; ptr;) {
			context_map_node_t *t = ptr->next;
			free_cache_node(ptr);
			ptr = t;
			rt++;
		}
		domain->raw_to_trans[i] = NULL;
	}
	while (domain->base_classifications) {
		base_classification_t *next =
			domain->base_classifications->next;
		free(domain->base_classifications->trans);
		ebitmap_destroy(&domain->base_classifications->level->cat);
		free(domain->base_classifications->level);
		free(domain->base_classifications);
		domain->base_classifications = next;
	}
	pcre2_code_free(domain->base_classification_regexp);
	while (domain->groups)
		destroy_group(&domain->groups, domain->groups);
	free(domain->name);
	free(domain);

	syslog(LOG_INFO, "cache sizes: tr = %u, rt = %u", tr, rt);
}

static domain_t *create_domain(const char *name)
{
	domain_t *domain = calloc(1, sizeof(domain_t));
	if (!domain) {
		goto err;
	}
	domain->name = strdup(name);
	if (!domain->name) {
		goto err;
	}

	domain_t **d = &domains;
	for (; *d; d = &(*d)->next)
		;
	*d = domain;

	return domain;

err:
	log_error("allocation error %s", strerror(errno));
	destroy_domain(domain);
	return NULL;
}

static int add_word(word_group_t *group, char *raw, char *trans)
{
	if (strchr(trans, '-')) {
		log_error(
			"'%s'is invalid because '-' is illegal in modifiers.\n",
			trans);
		return -1;
	}
	word_t *word = create_word(&group->words, trans);
	if (!word)
		return -1;
	int rc = parse_ebitmap(&word->cat, &group->def, raw);
	if (rc < 0) {
		log_error(" syntax error in %s\n", raw);
		destroy_word(&group->words, word);
		return -1;
	}
	if (ebitmap_andnot(&word->normal, &word->cat, &group->def, maxbit) < 0)
		return -1;

	ebitmap_t temp;
	if (ebitmap_xor(&temp, &word->cat, &group->def) < 0)
		return -1;
	if (ebitmap_and(&word->inverse, &temp, &group->def) < 0)
		return -1;
	ebitmap_destroy(&temp);

	return 0;
}

static int add_constraint(char op, char *raw, char *tok)
{
	log_debug("%s\n", "add_constraint");
	ebitmap_t empty;
	ebitmap_init(&empty);
	if (!raw || !*raw) {
		syslog(LOG_ERR, "unable to parse line");
		return -1;
	}
	if (*raw == 's') {
		sens_constraint_t *constraint =
			calloc(1, sizeof(sens_constraint_t));
		if (!constraint) {
			log_error("allocation error %s", strerror(errno));
			return -1;
		}
		if (sscanf(raw, "s%u", &constraint->sens) != 1) {
			syslog(LOG_ERR, "unable to parse level");
			free(constraint);
			return -1;
		}
		if (parse_ebitmap(&constraint->cat, &empty, tok) < 0) {
			syslog(LOG_ERR, "unable to parse cat");
			free(constraint);
			return -1;
		}
		if (asprintf(&constraint->text, "%s%c%s", raw, op, tok) < 0) {
			log_error("asprintf failed %s", strerror(errno));
			ebitmap_destroy(&constraint->cat);
			free(constraint);
			return -1;
		}
		constraint->op = op;
		sens_constraint_t **p;
		for (p = &sens_constraints; *p; p = &(*p)->next)
			;
		*p = constraint;
		return 0;
	} else if (*raw == 'c') {
		cat_constraint_t *constraint =
			calloc(1, sizeof(cat_constraint_t));
		if (!constraint) {
			log_error("allocation error %s", strerror(errno));
			return -1;
		}
		if (parse_ebitmap(&constraint->mask, &empty, raw) < 0) {
			syslog(LOG_ERR, "unable to parse mask");
			free(constraint);
			return -1;
		}
		if (parse_ebitmap(&constraint->cat, &empty, tok) < 0) {
			syslog(LOG_ERR, "unable to parse cat");
			ebitmap_destroy(&constraint->mask);
			free(constraint);
			return -1;
		}
		if (asprintf(&constraint->text, "%s%c%s", raw, op, tok) < 0) {
			log_error("asprintf failed %s", strerror(errno));
			ebitmap_destroy(&constraint->mask);
			ebitmap_destroy(&constraint->cat);
			free(constraint);
			return -1;
		}
		constraint->nbits = ebitmap_cardinality(&constraint->cat);
		constraint->op = op;
		cat_constraint_t **p;
		for (p = &cat_constraints; *p; p = &(*p)->next)
			;
		*p = constraint;
		return 0;
	} else {
		return -1;
	}

	return 0;
}

static int violates_constraints(mls_level_t *l)
{
	int nbits;
	sens_constraint_t *s;
	ebitmap_t common;
	for (s = sens_constraints; s; s = s->next) {
		if (s->sens == l->sens) {
			if (ebitmap_and(&common, &s->cat, &l->cat) < 0)
				return 1;
			nbits = ebitmap_cardinality(&common);
			ebitmap_destroy(&common);
			if (nbits) {
				char *text = mls_level_to_string(l);
				syslog(LOG_WARNING, "%s violates %s", text,
				       s->text);
				free(text);
				return 1;
			}
		}
	}
	cat_constraint_t *c;
	for (c = cat_constraints; c; c = c->next) {
		if (ebitmap_and(&common, &c->mask, &l->cat) < 0)
			return 1;
		nbits = ebitmap_cardinality(&common);
		ebitmap_destroy(&common);
		if (nbits > 0) {
			if (ebitmap_and(&common, &c->cat, &l->cat) < 0)
				return 1;
			nbits = ebitmap_cardinality(&common);
			ebitmap_destroy(&common);
			if ((c->op == '!' && nbits) ||
			    (c->op == '>' && nbits != c->nbits)) {
				char *text = mls_level_to_string(l);
				syslog(LOG_WARNING, "%s violates %s (%d,%d)",
				       text, c->text, nbits, c->nbits);
				free(text);
				return 1;
			}
		}
	}
	return 0;
}

static void destroy_sens_constraint(sens_constraint_t **list,
				    sens_constraint_t *constraint)
{
	if (!constraint) {
		return;
	}
	for (; list && *list; list = &(*list)->next) {
		if (*list == constraint) {
			*list = constraint->next;
			break;
		}
	}
	ebitmap_destroy(&constraint->cat);
	free(constraint->text);
	memset(constraint, 0, sizeof(sens_constraint_t));
	free(constraint);
}

static void destroy_cat_constraint(cat_constraint_t **list,
				   cat_constraint_t *constraint)
{
	if (!constraint) {
		return;
	}
	for (; list && *list; list = &(*list)->next) {
		if (*list == constraint) {
			*list = constraint->next;
			break;
		}
	}
	ebitmap_destroy(&constraint->mask);
	ebitmap_destroy(&constraint->cat);
	free(constraint->text);
	memset(constraint, 0, sizeof(cat_constraint_t));
	free(constraint);
}

static int add_base_classification(domain_t *domain, char *raw, char *trans)
{
	mls_level_t *level = parse_raw(raw, true);
	if (level) {
		base_classification_t **i;
		base_classification_t *base_classification =
			calloc(1, sizeof(base_classification_t));
		if (!base_classification) {
			log_error("allocation error %s", strerror(errno));
			return -1;
		}
		base_classification->trans = strdup(trans);
		if (!base_classification->trans) {
			log_error("allocation error %s", strerror(errno));
			free(base_classification);
			return -1;
		}
		base_classification->level = level;

		for (i = &domain->base_classifications; *i; i = &(*i)->next)
			;
		*i = base_classification;
		return 0;
	}
	log_error(" add_base_classification error %s %s\n", raw, trans);
	return -1;
}

enum cache_direction { RAW_TO_TRANS, TRANS_TO_RAW, BOTH_DIRECTIONS };

static int add_cache(domain_t *domain, const char *raw, const char *trans,
		     enum cache_direction direction)
{
	context_map_node_t *forward = NULL, *reverse = NULL;

	if (domain->cache_entries >= CACHE_MAX_ENTRIES)
		return 0;

	/* Publish configured pairs only after both directions are allocated. */
	if (direction != TRANS_TO_RAW &&
	    !(forward = new_cache_node(raw, trans)))
		goto err;
	if (direction != RAW_TO_TRANS &&
	    !(reverse = new_cache_node(trans, raw)))
		goto err;
	if (forward)
		append_cache_node(domain->raw_to_trans, forward);
	if (reverse)
		append_cache_node(domain->trans_to_raw, reverse);
	domain->cache_entries++;
	return 0;
err:
	free_cache_node(forward);
	free_cache_node(reverse);
	log_error("%s: allocation error", "add_cache");
	return -1;
}

static const char *find_in_table(context_map_node_t **table, const char *key)
{
	unsigned int bucket = hash(key) % N_BUCKETS;
	context_map_node_t **n;
	for (n = &table[bucket]; *n; n = &(*n)->next)
		if (!strcmp((*n)->key, key))
			return (*n)->value;
	return NULL;
}

static char *trim(char *str, const char *whitespace)
{
	char *p = str + strlen(str);

	while (p > str && strchr(whitespace, *(p - 1)) != NULL)
		*--p = '\0';
	return str;
}

static char *triml(char *str, const char *whitespace)
{
	char *p = str;

	while (*p && (strchr(whitespace, *p) != NULL))
		p++;
	return p;
}

static int update(char **p, char *const val)
{
	free(*p);
	*p = strdup(val);
	if (!*p) {
		log_error("allocation error %s", strerror(errno));
		return -1;
	}
	return 0;
}

static int append(affix_t **affixes, const char *val)
{
	affix_t *affix = calloc(1, sizeof(affix_t));
	if (!affix) {
		goto err;
	}
	affix->text = strdup(val);
	if (!affix->text)
		goto err;
	for (; *affixes; affixes = &(*affixes)->next)
		;
	*affixes = affix;
	return 0;

err:
	log_error("allocation error %s", strerror(errno));
	free(affix);
	return -1;
}

static domain_t *parser_domain;
static word_group_t *group;
static int base_classification;
static int lineno = 0;

static int read_translations(const char *filename);

/* glob() error hook: a directory that does not exist just has no matches. */
static int include_glob_error(const char *path __attribute__((unused)),
			      int error)
{
	return error != ENOENT;
}

/* Process line from translation file.
   Remove white space and set raw do data before the "=" and tok to data after it
   Modifies the data pointed to by the buffer parameter
 */
static int process_trans(char *buffer)
{
	char op = '\0';

	lineno++;
	log_debug("%d: %s", lineno, buffer);

	/* zap leading whitespace */
	buffer = triml(buffer, "\t ");

	/* Ignore comments */
	if (*buffer == '#')
		return 0;
	char *comment = strpbrk(buffer, "#");
	if (comment) {
		*comment = '\0';
	}

	/* zap the end of the line */
	buffer = trim(buffer, "\r\n");

	/* a line of nothing but whitespace */
	if (buffer[strspn(buffer, "\t \r\n")] == '\0')
		return 0;

	char *delim = strpbrk(buffer, "=!>");
	if (!delim) {
		syslog(LOG_ERR, "invalid line (no !, = or >) %d", lineno);
		return -1;
	}

	op = *delim;
	*delim = '\0';
	char *raw = buffer;
	char *tok = delim + 1;

	/*
	 * remove trailing/leading whitespace from the split tokens, but
	 * not from the set of white space characters, which may hold them
	 */
	trim(raw, "\t ");
	if (op != '=' || strcmp(raw, "Whitespace") != 0) {
		trim(tok, "\t \r\n");
		tok = triml(tok, "\t ");
	}

	if (!*raw) {
		syslog(LOG_ERR, "invalid line %d", lineno);
		return -1;
	}

	if (!*tok) {
		syslog(LOG_ERR, "invalid line %d", lineno);
		return -1;
	}

	/* constraints have different syntax */
	if (op == '!' || op == '>') {
		return add_constraint(op, raw, tok);
	}

	if (!strcmp(raw, "Domain")) {
		parser_domain = create_domain(tok);
		if (!parser_domain)
			return -1;
		group = NULL;
		return 0;
	}

	if (!parser_domain) {
		parser_domain = create_domain("Default");
		if (!parser_domain)
			return -1;
		group = NULL;
	}

	if (!group && (!strcmp(raw, "Whitespace") || !strcmp(raw, "Join") ||
		       !strcmp(raw, "Prefix") || !strcmp(raw, "Suffix") ||
		       !strcmp(raw, "Default"))) {
		syslog(LOG_ERR,
		       "expected  ModifierGroup declaration on line %d",
		       lineno);
		return -1;
	}

	if (!strcmp(raw, "Include")) {
		unsigned int n;
		glob_t g;
		int rc;
		g.gl_offs = 0;
		rc = glob(tok, 0, include_glob_error, &g);
		if (rc == GLOB_NOMATCH) {
			syslog(LOG_WARNING, "Include %s matches no file", tok);
		} else if (rc != 0) {
			globfree(&g);
			return -1;
		}
		for (n = 0; n < g.gl_pathc; n++) {
			if (read_translations(g.gl_pathv[n]) < 0) {
				globfree(&g);
				return -1;
			}
		}
		globfree(&g);
	} else if (!strcmp(raw, "Base")) {
		base_classification = 1;
	} else if (!strcmp(raw, "ModifierGroup")) {
		group = create_group(&parser_domain->groups, tok);
		if (!group)
			return -1;
		base_classification = 0;
	} else if (!strcmp(raw, "Whitespace")) {
		if (update(&group->whitespace, tok) < 0)
			return -1;
	} else if (!strcmp(raw, "Join")) {
		if (update(&group->join, tok) < 0)
			return -1;
	} else if (!strcmp(raw, "Prefix")) {
		if (append(&group->prefixes, tok) < 0)
			return -1;
	} else if (!strcmp(raw, "Suffix")) {
		if (append(&group->suffixes, tok) < 0)
			return -1;
	} else if (!strcmp(raw, "Default")) {
		ebitmap_t empty;
		ebitmap_init(&empty);
		if (parse_ebitmap(&group->def, &empty, tok) < 0) {
			syslog(LOG_ERR, "unable to parse Default %d", lineno);
			return -1;
		}
	} else if (group) {
		if (add_word(group, raw, tok) < 0) {
			syslog(LOG_ERR,
			       "unable to add base_classification on line %d",
			       lineno);
			return -1;
		}
	} else {
		if (base_classification) {
			if (add_base_classification(parser_domain, raw, tok) <
			    0) {
				syslog(LOG_ERR,
				       "unable to add base_classification on line %d",
				       lineno);
				return -1;
			}
		}
		if (add_cache(parser_domain, raw, tok, BOTH_DIRECTIONS) < 0)
			return -1;
	}
	return 0;
}

int read_translations(const char *filename)
{
	static unsigned int depth;
	size_t size = 0;
	char *buffer = NULL;
	int rval = 0;

	if (depth >= 32) {
		syslog(LOG_ERR, "%s: Include nesting too deep", filename);
		return -1;
	}

	int fd = selinux_policy_open(filename, O_RDONLY);
	if (fd < 0) {
		syslog(LOG_ERR, "%s file open failed", filename);
		return -1;
	}

	FILE *cfg = fdopen(fd, "r");
	if (!cfg) {
		syslog(LOG_ERR, "%s file open failed", filename);
		close(fd);
		return -1;
	}

	depth++;
	__fsetlocking(cfg, FSETLOCKING_BYCALLER);
	while (getline(&buffer, &size, cfg) > 0) {
		if (process_trans(buffer) < 0) {
			syslog(LOG_ERR, "%s file read failed", filename);
			rval = -1;
			break;
		}
	}
	free(buffer);
	fclose(cfg);
	depth--;
	return rval;
}

int init_translations(void)
{
	if (is_selinux_mls_enabled() <= 0)
		return -1;

	return (read_translations(selinux_translations_path()));
}

static char *extract_range(const char *incon)
{
	context_t con = context_new(incon);
	if (!con) {
		syslog(LOG_ERR, "extract_range context_new(%s) failed: %s",
		       incon, strerror(errno));
		return NULL;
	}

	const char *range = context_range_get(con);
	if (!range) {
		syslog(LOG_ERR,
		       "extract_range: context_range_get(%s) failed: %m",
		       incon);
		context_free(con);
		return NULL;
	}
	char *r = strdup(range);
	if (!r) {
		log_error("extract_range: allocation error %s",
			  strerror(errno));
		return NULL;
	}
	context_free(con);
	return r;
}

static char *new_context_str(const char *incon, const char *range)
{
	char *rcon = NULL;
	context_t con = context_new(incon);
	if (!con) {
		goto exit;
	}
	if (context_range_set(con, range) < 0) {
		context_free(con);
		goto exit;
	}
	rcon = context_to_str(con);
	context_free(con);
	if (!rcon) {
		goto exit;
	}

	return rcon;

exit:
	log_error("new_context_str: %s %s", incon, strerror(errno));
	return NULL;
}

static char *find_in_hashtable(const char *range, context_map_node_t **table)
{
	char *trans = NULL;
	const char *value = find_in_table(table, range);
	if (value) {
		trans = strdup(value);
		if (!trans) {
			log_error("find_in_hashtable: allocation error %s",
				  strerror(errno));
			return NULL;
		}
		log_debug(" found %s in hashtable returning %s\n", range,
			  trans);
	}
	return trans;
}

#define spaceship_cmp(a, b) (((a) > (b)) - ((a) < (b)))

static int string_size(const void *p1, const void *p2)
{
	size_t len1 = strlen(*(const char *const *)p2);
	size_t len2 = strlen(*(const char *const *)p1);
	return spaceship_cmp(len1, len2);
}

static int word_size(const void *p1, const void *p2)
{
	word_t *w1 = *(word_t **)p1;
	word_t *w2 = *(word_t **)p2;
	int w1_len = strlen(w1->text);
	int w2_len = strlen(w2->text);
	if (w1_len == w2_len)
		return strcmp(w1->text, w2->text);
	return spaceship_cmp(w2_len, w1_len);
}

static int buf_append(char **buf, size_t *cap, size_t *len, const char *s)
{
	size_t slen = strlen(s);

	if (slen >= SIZE_MAX - 1 - *len) {
		log_error("buf_append: length overflow (%zu + %zu)", *len,
			  slen);
		return -1;
	}

	size_t need = *len + slen + 1;
	if (need > *cap) {
		size_t ncap = *cap ? *cap : 128;
		while (ncap < need) {
			if (ncap > SIZE_MAX / 2) {
				ncap = need;
				break;
			}
			ncap *= 2;
		}
		char *n = realloc(*buf, ncap);
		if (!n) {
			log_error("buf_append: allocation error %s",
				  strerror(errno));
			return -1;
		}
		*buf = n;
		*cap = ncap;
	}
	memcpy(*buf + *len, s, slen + 1);
	*len += slen;
	return 0;
}

/*
 * Append s with PCRE metacharacters backslash-escaped so it matches
 * literally.  Used for config-supplied label/word/affix/whitespace
 * text spliced into the alternation patterns in build_regexps().
 * Works both inside and outside a character class.
 */
static int buf_append_literal(char **buf, size_t *cap, size_t *len,
			      const char *s)
{
	char esc[3] = { '\\', 0, 0 };
	char lit[2] = { 0, 0 };

	for (; *s; s++) {
		if (strchr("\\^$.|?*+()[]{}-", *s)) {
			esc[1] = *s;
			if (buf_append(buf, cap, len, esc))
				return -1;
		} else {
			lit[0] = *s;
			if (buf_append(buf, cap, len, lit))
				return -1;
		}
	}
	return 0;
}

/*
 * Append an affix list as an alternation, longest text first: PCRE settles
 * for the first alternative that matches, so "REL" ahead of "REL TO" would
 * always win.  Only a copy is sorted, the head of the list is what is shown.
 */
static int buf_append_affixes(char **buf, size_t *cap, size_t *len,
			      const affix_t *affixes)
{
	const affix_t *a;
	char **sortable;
	size_t n_el, i;
	int rc = 0;

	for (n_el = 0, a = affixes; a; a = a->next)
		n_el++;

	sortable = calloc(n_el, sizeof(char *));
	if (!sortable) {
		log_error("allocation error %s", strerror(errno));
		return -1;
	}

	for (i = 0, a = affixes; a; a = a->next)
		sortable[i++] = a->text;

	qsort(sortable, n_el, sizeof(char *), string_size);

	for (i = 0; i < n_el; i++) {
		if ((i && buf_append(buf, cap, len, "|")) ||
		    buf_append_literal(buf, cap, len, sortable[i])) {
			rc = -1;
			break;
		}
	}

	free(sortable);
	return rc;
}

static void build_regexp(pcre2_code **r, char *buffer)
{
	int error;
	PCRE2_SIZE error_offset;
	if (*r)
		pcre2_code_free(*r);
	*r = pcre2_compile((PCRE2_SPTR8)buffer, PCRE2_ZERO_TERMINATED,
			   PCRE2_CASELESS, &error, &error_offset, NULL);
	if (!*r) {
		PCRE2_UCHAR errbuf[256];
		pcre2_get_error_message(error, errbuf, sizeof(errbuf));
		log_error("pcre compilation of '%s' failed at offset %zu: %s\n",
			  buffer, error_offset, errbuf);
	}
}

static int build_regexps(domain_t *domain)
{
	char *buffer = NULL;
	char **sortable = NULL;
	size_t cap = 0, len = 0;
	base_classification_t *bc;
	word_group_t *g;
	word_t *w;
	size_t n_el, i;

#define APPEND(s)                                         \
	do {                                              \
		if (buf_append(&buffer, &cap, &len, (s))) \
			goto err;                         \
	} while (0)
#define APPEND_LIT(s)                                             \
	do {                                                      \
		if (buf_append_literal(&buffer, &cap, &len, (s))) \
			goto err;                                 \
	} while (0)
#define RESET()                           \
	do {                              \
		len = 0;                  \
		if (buffer)               \
			buffer[0] = '\0'; \
	} while (0)

	/* initialize buffer and cap to non-NULL/0 values */
	APPEND("");

	for (n_el = 0, bc = domain->base_classifications; bc; bc = bc->next) {
		n_el++;
	}

	sortable = calloc(n_el, sizeof(char *));
	if (!sortable) {
		log_error("allocation error %s", strerror(errno));
		goto err;
	}

	for (i = 0, bc = domain->base_classifications; bc; bc = bc->next) {
		sortable[i++] = bc->trans;
	}

	qsort(sortable, n_el, sizeof(char *), string_size);

	APPEND("(?:");
	for (i = 0; i < n_el; i++) {
		APPEND_LIT(sortable[i]);
		if (i != (n_el - 1))
			APPEND("|");
	}
	/*
	 * A classification must not end in the middle of a word, or "R"
	 * would match the start of "RUS".  Unlike \b this also holds
	 * after a classification that ends in punctuation.
	 */
	APPEND(")(?!(?<=\\w)\\w)");

	free(sortable);
	sortable = NULL;

	log_debug(">>> %s classification regexp=%s\n", domain->name, buffer);
	build_regexp(&domain->base_classification_regexp, buffer);
	RESET();

	for (g = domain->groups; g; g = g->next) {
		if (g->prefixes) {
			APPEND("(?:");
			if (buf_append_affixes(&buffer, &cap, &len,
					       g->prefixes))
				goto err;
			APPEND(")");
			APPEND("[ 	]+");
			log_debug(">>> %s %s prefix regexp=%s\n", domain->name,
				  g->name, buffer);
			build_regexp(&g->prefix_regexp, buffer);
			RESET();
		}

		if (g->prefixes)
			APPEND("^");
		APPEND("(?:");

		g->sword_len = 0;
		for (w = g->words; w; w = w->next)
			g->sword_len++;

		g->sword = calloc(g->sword_len, sizeof(word_t *));
		if (!g->sword) {
			log_error("allocation error %s", strerror(errno));
			goto err;
		}

		i = 0;
		for (w = g->words; w; w = w->next)
			g->sword[i++] = w;

		qsort(g->sword, g->sword_len, sizeof(word_t *), word_size);

		for (i = 0; i < g->sword_len; i++) {
			if (i)
				APPEND("|");
			APPEND("\\b");
			APPEND_LIT(g->sword[i]->text);
			APPEND("\\b");
		}

		if (g->whitespace) {
			APPEND("|[");
			APPEND_LIT(g->whitespace);
			APPEND("]+");
		}

		APPEND(")+");
		/*
		 * The run of words has to end at the suffix.  If it does
		 * not, (*SKIP) makes the search resume behind the run
		 * instead of backtracking into it and starting again from
		 * each offset inside it, which is quadratic in the length
		 * of the text a client sends.
		 */
		if (g->suffixes)
			APPEND("(?:$|(*SKIP)(*FAIL))");

		log_debug(">>> %s %s modifier regexp=%s\n", domain->name,
			  g->name, buffer);
		build_regexp(&g->word_regexp, buffer);
		RESET();

		if (g->suffixes) {
			APPEND("[ 	]+");
			APPEND("(?:");
			if (buf_append_affixes(&buffer, &cap, &len,
					       g->suffixes))
				goto err;
			APPEND(")");
			log_debug(">>> %s %s suffix regexp=%s\n", domain->name,
				  g->name, buffer);
			build_regexp(&g->suffix_regexp, buffer);
			RESET();
		}
	}

	free(buffer);
	return 0;
err:
	free(sortable);
	free(buffer);
	return -1;
#undef APPEND
#undef APPEND_LIT
#undef RESET
}

/*
 * Overwrite the punctuation and blanks that the recognised parts of a label
 * have left between them, or after the last of them.  Returns whether there
 * were any.
 */
static bool drop_stray_separators(char *work)
{
	bool dropped = false;
	char *p = work;

	while (*p) {
		char *start = p;

		while (*p != '#' && (ispunct((unsigned char)*p) ||
				     isblank((unsigned char)*p)))
			p++;
		if (p == start) {
			p++;
			continue;
		}
		if (start > work && start[-1] == '#' &&
		    (*p == '#' || *p == '\0')) {
			memset(start, '#', p - start);
			dropped = true;
		}
	}
	return dropped;
}

static char *compute_raw_from_trans(const char *level, domain_t *domain)
{
#ifdef DEBUG
	struct timeval startTime;
	gettimeofday(&startTime, 0);
#endif

	int rc = 0;
	pcre2_match_data *match_data = NULL;
	word_group_t *g = NULL;
	char *work = NULL;
	char *r = NULL;
	char *match = NULL;
	size_t work_len;
	mls_level_t *mraw = NULL;
	ebitmap_t set, clear, tmp;

	ebitmap_init(&set);
	ebitmap_init(&clear);
	ebitmap_init(&tmp);

	work = strdup(level);
	if (!work) {
		log_error("compute_raw_from_trans: allocation error %s",
			  strerror(errno));
		goto err;
	}
	work_len = strlen(work);

	if (!domain->base_classification_regexp)
		if (build_regexps(domain) < 0)
			goto err;
	if (!domain->base_classification_regexp)
		goto err;
	log_debug(" compute_raw_from_trans work = %s\n", work);
	match_data = pcre2_match_data_create_from_pattern(
		domain->base_classification_regexp, NULL);
	if (!match_data) {
		log_error("allocation error %s", strerror(errno));
		goto err;
	}
	rc = pcre2_match(domain->base_classification_regexp, (PCRE2_SPTR8)work,
			 work_len, 0, PCRE2_ANCHORED, match_data, NULL);
	if (rc > 0) {
		const PCRE2_SIZE *ovector =
			pcre2_get_ovector_pointer(match_data);
		match = strndup(work + ovector[0], ovector[1] - ovector[0]);
		if (!match) {
			log_error("allocation error %s", strerror(errno));
			goto err;
		}
		log_debug(" compute_raw_from_trans match = %s len = %zu\n",
			  match, strlen(match));
		base_classification_t *bc;
		for (bc = domain->base_classifications; bc; bc = bc->next) {
			if (!strcasecmp(bc->trans, match)) {
				log_debug(
					" compute_raw_from_trans base classification %s matched %s\n",
					level, bc->trans);
				mraw = malloc(sizeof(mls_level_t));
				if (!mraw) {
					log_error("allocation error %s",
						  strerror(errno));
					goto err;
				}
				if (mls_level_cpy(mraw, bc->level) < 0)
					goto err;
				break;
			}
		}

		memset(work + ovector[0], '#', ovector[1] - ovector[0]);
		char *p = work + ovector[1];
		while (*p && (strchr(" 	", *p) != NULL))
			*p++ = '#';

		free(match);
		match = NULL;
	} else {
		switch (rc) {
		case PCRE2_ERROR_NOMATCH:
			log_debug(
				" compute_raw_from_trans no base classification matched %s\n",
				level);
			break;
		default:
			log_error(
				"compute_raw_from_trans: base matching error for input '%s': %d\n",
				level, rc);
			break;
		}
	}

	pcre2_match_data_free(match_data);
	match_data = NULL;

	if (mraw == NULL) {
		goto err;
	}

	/*
	 * word_regexp matches every word as \bWORD\b.  Split the text it matched
	 * the same way: a word ends at the end of the match or at a \b, which is
	 * between a word character (\w) and any other one, so that "ATLAS B" is
	 * not taken from "ATLAS BRAVO".
	 */
#define IS_WORD(c) (isalnum((unsigned char)(c)) || (c) == '_')

	int complete = 0;
	int change = 1;
	while (change && !complete) {
		change = 0;
		for (g = domain->groups; g && !change && !complete;
		     g = g->next) {
			int prefix = 0, suffix = 0;
			PCRE2_SIZE prefix_offset = 0, prefix_len = 0;
			PCRE2_SIZE suffix_offset = 0, suffix_len = 0;
			if (g->prefix_regexp) {
				match_data =
					pcre2_match_data_create_from_pattern(
						g->prefix_regexp, NULL);
				if (!match_data) {
					log_error("allocation error %s",
						  strerror(errno));
					goto err;
				}
				rc = pcre2_match(g->prefix_regexp,
						 (PCRE2_SPTR8)work, work_len, 0,
						 0, match_data, NULL);
				if (rc > 0) {
					const PCRE2_SIZE *ovector =
						pcre2_get_ovector_pointer(
							match_data);
					prefix = 1;
					prefix_offset = ovector[0];
					prefix_len = ovector[1] - ovector[0];
				} else if (rc != PCRE2_ERROR_NOMATCH) {
					log_error(
						"compute_raw_from_trans: prefix matching error for input '%s': %d\n",
						level, rc);
				}
				pcre2_match_data_free(match_data);
				match_data = NULL;
			}
			if (g->suffix_regexp) {
				match_data =
					pcre2_match_data_create_from_pattern(
						g->suffix_regexp, NULL);
				if (!match_data) {
					log_error("allocation error %s",
						  strerror(errno));
					goto err;
				}
				rc = pcre2_match(g->suffix_regexp,
						 (PCRE2_SPTR8)work, work_len, 0,
						 0, match_data, NULL);
				if (rc > 0) {
					const PCRE2_SIZE *ovector =
						pcre2_get_ovector_pointer(
							match_data);
					suffix = 1;
					suffix_offset = ovector[0];
					suffix_len = ovector[1] - ovector[0];
				} else if (rc != PCRE2_ERROR_NOMATCH) {
					log_error(
						"compute_raw_from_trans: suffix matching error for input '%s': %d\n",
						level, rc);
				}
				pcre2_match_data_free(match_data);
				match_data = NULL;
			}

			/* anchors prefix ^, suffix $ */
			if (((!g->prefixes && !g->suffixes) ||
			     (g->prefixes && prefix) ||
			     (g->suffixes && suffix)) &&
			    g->word_regexp) {
				PCRE2_SIZE start = prefix_offset + prefix_len;
				PCRE2_SIZE end =
					(suffix_len ? suffix_offset : work_len);
				if (end < start)
					goto no_word_match;
				char *s = work + start;
				PCRE2_SIZE len = end - start;
				match_data =
					pcre2_match_data_create_from_pattern(
						g->word_regexp, NULL);
				if (!match_data) {
					log_error("allocation error %s",
						  strerror(errno));
					goto err;
				}
				rc = pcre2_match(g->word_regexp, (PCRE2_SPTR8)s,
						 len, 0, 0, match_data, NULL);
				if (rc > 0) {
					const PCRE2_SIZE *ovector =
						pcre2_get_ovector_pointer(
							match_data);
					match = strndup(s + ovector[0],
							ovector[1] -
								ovector[0]);
					if (!match) {
						log_error("allocation error %s",
							  strerror(errno));
						goto err;
					}
					trim(match, g->whitespace);
					if (*match) {
						char *p = triml(match,
								g->whitespace);
						while (p && *p) {
							int plen = strlen(p);
							unsigned int i;
							for (i = 0;
							     i < g->sword_len;
							     i++) {
								word_t *w =
									g->sword[i];
								int wlen = strlen(
									w->text);
								if (plen >= wlen &&
								    !strncasecmp(
									    w->text,
									    p,
									    strlen(w->text)) &&
								    (plen == wlen ||
								     IS_WORD(p[wlen -
									       1]) !=
									     IS_WORD(p[wlen]))) {
									if (ebitmap_andnot(
										    &set,
										    &w->cat,
										    &g->def,
										    maxbit) <
									    0)
										goto err;

									if (ebitmap_xor(
										    &tmp,
										    &w->cat,
										    &g->def) <
									    0)
										goto err;
									if (ebitmap_and(
										    &clear,
										    &tmp,
										    &g->def) <
									    0)
										goto err;
									if (ebitmap_union(
										    &mraw->cat,
										    &set) <
									    0)
										goto err;

									ebitmap_destroy(
										&tmp);
									if (ebitmap_cpy(
										    &tmp,
										    &mraw->cat) <
									    0)
										goto err;
									ebitmap_destroy(
										&mraw->cat);
									if (ebitmap_andnot(
										    &mraw->cat,
										    &tmp,
										    &clear,
										    maxbit) <
									    0)
										goto err;

									ebitmap_destroy(
										&tmp);
									ebitmap_destroy(
										&set);
									ebitmap_destroy(
										&clear);
									p += strlen(
										w->text);
									change++;
									break;
								}
							}
							if (i == g->sword_len) {
								syslog(LOG_ERR,
								       "conversion error");
								goto err;
							}
							p = triml(
								p,
								g->whitespace);
						}
						memset(work + prefix_offset,
						       '#', prefix_len);
						memset(work + suffix_offset,
						       '#', suffix_len);
						memset(s + ovector[0], '#',
						       ovector[1] - ovector[0]);
					}
					free(match);
					match = NULL;
				} else if (rc != PCRE2_ERROR_NOMATCH) {
					log_error(
						"compute_raw_from_trans: word matching error for input '%s' for substring '%s': %d\n",
						level, s, rc);
				}
				pcre2_match_data_free(match_data);
				match_data = NULL;
			}
no_word_match:
			/* YYY */
			complete = 1;
			char *p = work;
			while (*p) {
				if (isalnum(*p++)) {
					complete = 0;
					break;
				}
			}
		}
		/*
		 * A group that has neither a Prefix nor a Suffix takes the
		 * leftmost run of its words and separators.  That can be a
		 * separator alone that is not next to its words, like the
		 * blank between the suffix of one group and the prefix of
		 * another, once both are recognised.  When no group finds
		 * anything, take such separators out of the way and try
		 * again.
		 */
		if (!change && !complete && drop_stray_separators(work))
			change = 1;
	}
#undef IS_WORD
	free(work);
	if (violates_constraints(mraw)) {
		complete = 0;
	}
	if (complete)
		r = mls_level_to_string(mraw);
	mls_level_destroy(mraw);
	free(mraw);

#ifdef DEBUG
	struct timeval stopTime;
	gettimeofday(&stopTime, 0);
	long int ms;
	if (startTime.tv_usec > stopTime.tv_usec)
		ms = (stopTime.tv_sec - startTime.tv_sec - 1) * 1000 +
		     (stopTime.tv_usec / 1000 + 1000 -
		      startTime.tv_usec / 1000);
	else
		ms = (stopTime.tv_sec - startTime.tv_sec) * 1000 +
		     (stopTime.tv_usec / 1000 - startTime.tv_usec / 1000);
	log_debug(" compute_raw_from_trans in %ld ms'\n", ms);
#endif

	return r;

err:
	mls_level_destroy(mraw);
	free(mraw);
	free(work);
	free(match);
	ebitmap_destroy(&tmp);
	ebitmap_destroy(&set);
	ebitmap_destroy(&clear);
	pcre2_match_data_free(match_data);
	return NULL;
}

static char *compute_trans_from_raw(const char *level, domain_t *domain)
{
#ifdef DEBUG
	struct timeval startTime;
	gettimeofday(&startTime, 0);
#endif

	word_group_t *g;
	mls_level_t *l = NULL;
	char *rval = NULL;
	char *obuf = NULL;
	size_t ocap = 0, olen = 0;
	word_group_t *groups = NULL;
	ebitmap_t bit_diff, temp, handled, nothandled, unhandled,
		orig_unhandled;

	ebitmap_init(&bit_diff);
	ebitmap_init(&temp);
	ebitmap_init(&handled);
	ebitmap_init(&nothandled);
	ebitmap_init(&unhandled);
	ebitmap_init(&orig_unhandled);

	if (!level)
		goto err;

	l = parse_raw(level, false);
	if (!l)
		goto err;
	log_debug(" compute_trans_from_raw raw = %s\n", level);

	/* YYY */
	/* check constraints */
	if (violates_constraints(l)) {
		syslog(LOG_ERR, "%s violates constraints", level);
		goto err;
	}

	base_classification_t *bc, *last = NULL;
	int done = 0;
	for (bc = domain->base_classifications; bc && !done; bc = bc->next) {
		if (l->sens == bc->level->sens) {
			/* skip if alias of last bc */
			if (last && last->level->sens == bc->level->sens &&
			    ebitmap_cmp(&last->level->cat, &bc->level->cat))
				continue;

			/* compute bits not consumed by base classification */
			if (ebitmap_xor(&unhandled, &l->cat, &bc->level->cat) <
			    0)
				goto err;
			if (ebitmap_cpy(&orig_unhandled, &unhandled) < 0)
				goto err;

			/* prebuild groups */
			for (g = domain->groups; g; g = g->next) {
				word_group_t **t;
				for (t = &groups; *t; t = &(*t)->next)
					if (!strcmp(g->name, (*t)->name))
						break;

				if (!*t) {
					word_group_t *wg =
						create_group(&groups, g->name);
					if (!wg)
						goto err;
					if (g->prefixes)
						if (append(&wg->prefixes,
							   g->prefixes->text) <
						    0)
							goto err;
					if (g->suffixes)
						if (append(&wg->suffixes,
							   g->suffixes->text) <
						    0)
							goto err;
					if (g->join)
						if (update(&wg->join, g->join) <
						    0)
							goto err;
				}
			}

			int loops, hamming, change = 1;
			for (loops = 50; ebitmap_cardinality(&unhandled) &&
					 loops > 0 && change;
			     loops--) {
				change = 0;
				hamming = 10000;
				if (ebitmap_xor(&handled, &unhandled,
						&orig_unhandled) < 0)
					goto err;
				if (ebitmap_not(&nothandled, &handled, maxbit) <
				    0)
					goto err;
				word_group_t *currentGroup = NULL;
				word_t *currentWord = NULL;
				for (g = domain->groups; g && hamming;
				     g = g->next) {
					word_t *w;
					for (w = g->words; w && hamming;
					     w = w->next) {
						/* skip words that contradict the level */
						if (!ebitmap_contains(
							    &l->cat,
							    &w->normal) ||
						    ebitmap_match_any(
							    &l->cat,
							    &w->inverse))
							continue;

						/* if only unhandled bits are different */
						if (ebitmap_or(&temp,
							       &w->normal,
							       &w->inverse) < 0)
							goto err;
						if (ebitmap_and(
							    &bit_diff, &temp,
							    &nothandled) < 0)
							goto err;
						ebitmap_destroy(&temp);
						// xor bit_diff handled?
						if (ebitmap_and(&temp,
								&bit_diff,
								&unhandled) < 0)
							goto err;
						if (ebitmap_cmp(&bit_diff,
								&temp)) {
							int h = ebitmap_hamming_distance(
								&bit_diff,
								&unhandled);
							if (h < hamming) {
								hamming = h;
								currentGroup =
									g;
								currentWord = w;
							}
						}
						ebitmap_destroy(&bit_diff);
						ebitmap_destroy(&temp);
					}
				}
				ebitmap_destroy(&handled);
				ebitmap_destroy(&nothandled);

				if (currentWord) {
					/* a word handles only the bits it sets or clears */
					if (ebitmap_or(&bit_diff,
						       &currentWord->normal,
						       &currentWord->inverse) <
					    0)
						goto err;

					if (ebitmap_cpy(&temp, &unhandled) < 0)
						goto err;
					ebitmap_destroy(&unhandled);
					if (ebitmap_andnot(&unhandled, &temp,
							   &bit_diff,
							   maxbit) < 0)
						goto err;

					ebitmap_destroy(&bit_diff);
					ebitmap_destroy(&temp);

					word_group_t **t;
					for (t = &groups; *t; t = &(*t)->next)
						if (!strcmp(currentGroup->name,
							    (*t)->name))
							break;
					if (!create_word(&(*t)->words,
							 currentWord->text))
						goto err;
					change++;
				}
			}

			done = (ebitmap_cardinality(&unhandled) == 0);
			ebitmap_destroy(&unhandled);
			ebitmap_destroy(&orig_unhandled);
			if (done) {
#define OAPPEND(s)                                        \
	do {                                              \
		if (buf_append(&obuf, &ocap, &olen, (s))) \
			goto err;                         \
	} while (0)
				OAPPEND(bc->trans);
				OAPPEND(" ");
				for (g = groups; g; g = g->next) {
					if (g->words && g->prefixes) {
						OAPPEND(g->prefixes->text);
						OAPPEND(" ");
					}
					word_t *w;
					for (w = g->words; w; w = w->next) {
						OAPPEND(w->text);
						if (w->next)
							OAPPEND(g->join);
					}
					if (g->words && g->suffixes) {
						OAPPEND(" ");
						OAPPEND(g->suffixes->text);
					}
					word_group_t *n = g->next;
					while (g->words && n) {
						if (n->words) {
							OAPPEND(" ");
							break;
						}
						n = n->next;
					}
				}
				rval = obuf;
				obuf = NULL;
#undef OAPPEND
			}
			/* clean up */
			while (groups)
				destroy_group(&groups, groups);
		}
		last = bc;
	}
	if (l) {
		mls_level_destroy(l);
		free(l);
	}

#ifdef DEBUG
	struct timeval stopTime;
	gettimeofday(&stopTime, 0);
	long int ms;
	if (startTime.tv_usec > stopTime.tv_usec)
		ms = (stopTime.tv_sec - startTime.tv_sec - 1) * 1000 +
		     (stopTime.tv_usec / 1000 + 1000 -
		      startTime.tv_usec / 1000);
	else
		ms = (stopTime.tv_sec - startTime.tv_sec) * 1000 +
		     (stopTime.tv_usec / 1000 - startTime.tv_usec / 1000);

	log_debug(" compute_trans_from_raw in %ld ms'\n", ms);
#endif

	return rval;

err:
	free(obuf);
	while (groups)
		destroy_group(&groups, groups);
	mls_level_destroy(l);
	free(l);
	return NULL;
}

/*
 * Cache a translation computed for a raw level taken from a client request.
 * Keep noncanonical variants from consuming additional cache entries.
 */
static int add_cache_from_raw(domain_t *domain, char *raw, char *trans)
{
	int rc = 0;
	mls_level_t *l = parse_raw(raw, false);
	char *canonical = l ? mls_level_to_string(l) : NULL;

	if (canonical && !strcmp(canonical, raw))
		rc = add_cache(domain, raw, trans, RAW_TO_TRANS);
	free(canonical);
	if (l) {
		mls_level_destroy(l);
		free(l);
	}
	return rc;
}

/*
 * Cache a raw level computed for a translated level taken from a client
 * request. Keep noncanonical variants from consuming additional cache entries.
 * Text that trans_context() has made itself is not such a variant, see
 * level_in_domain().
 */
static int add_cache_from_trans(domain_t *domain, const char *raw,
				const char *trans)
{
	int rc = 0;
	const char *cached;
	char *canonical;

	if (domain->cache_entries >= CACHE_MAX_ENTRIES)
		return 0;

	cached = find_in_table(domain->raw_to_trans, raw);
	if (cached) {
		if (!strcmp(cached, trans))
			rc = add_cache(domain, raw, trans, TRANS_TO_RAW);
		return rc;
	}

	canonical = compute_trans_from_raw(raw, domain);
	if (canonical && !strcmp(canonical, trans))
		rc = add_cache(domain, raw, trans, TRANS_TO_RAW);
	free(canonical);
	return rc;
}

/*
 * Compare two raw levels by value.  Return 1 if they are the same level,
 * 0 if they are different levels and -1 if either is not a raw level.
 */
static int same_level(const char *raw1, const char *raw2)
{
	unsigned int saved_maxbit = maxbit;
	mls_level_t *l1, *l2;
	int same = -1;

	if (!strcmp(raw1, raw2))
		return 1;

	/* a configured translation may use categories at or above maxbit */
	l1 = parse_raw(raw1, true);
	l2 = parse_raw(raw2, true);
	maxbit = saved_maxbit;

	if (l1 && l2)
		same = mls_level_eq(l1, l2);
	mls_level_destroy(l1);
	mls_level_destroy(l2);
	free(l1);
	free(l2);
	return same;
}

/* The ends of a range whose text trans_context() has made itself */
#define OWN_LOW 1U
#define OWN_HIGH 2U
#define OWN_BOTH (OWN_LOW | OWN_HIGH)

static int untrans(const char *incon, char **rcon, unsigned int own);

/*
 * A label is chosen by level but read by text, and one text may stand for
 * more than one level, e.g. when two modifier groups share a word.  Tell
 * whether untrans_context() reads the translated context as another low or
 * high level than those of range.  Text that it does not read as a raw
 * level at all is not another level.  own: the ends of the range in con
 * that were made here, see range_in_domains().
 */
static bool reads_as_other_range(const char *con, char *range, unsigned int own)
{
	char *rawcon = NULL, *raw = NULL, *dashp, *rawdashp;
	bool other;

	/* An end of con that is made here, from a raw level, is no spelling
	 * of the client: there is one such text for a level, however the
	 * client spells the raw level.  An end that no domain could
	 * translate is the text of the client, and is read like one. */
	if (untrans(con, &rawcon, own) == 0 && rawcon)
		raw = extract_range(rawcon);
	free(rawcon);
	/* not known: do not display the label */
	if (!raw)
		return true;

	dashp = strchr(range, '-');
	if (dashp)
		*dashp = 0;
	rawdashp = strchr(raw, '-');
	if (rawdashp)
		*rawdashp = 0;
	other = same_level(range, raw) == 0 ||
		same_level(dashp ? dashp + 1 : range,
			   rawdashp ? rawdashp + 1 : raw) == 0;
	if (dashp)
		*dashp = '-';
	free(raw);
	return other;
}

/*
 * Translate a level with one domain, by its table or else by its rules:
 * to a raw level if to_raw, else from one.  Returns -1 on an error, and 0
 * with *out NULL when the domain has no translation.
 *
 * own says that the text to take back is one that trans_context() has made
 * and now reads back, not the text of a client.  It is cached as it is,
 * also where it is read as another level than the one it was made for and
 * so is not the translation of the level that it is read as: that label is
 * read back whenever its level is displayed.
 */
static int level_in_domain(domain_t *domain, char *level, bool to_raw, bool own,
			   char **out)
{
	int rc = 0;

	*out = find_in_hashtable(level, to_raw ? domain->trans_to_raw :
						 domain->raw_to_trans);
	if (*out)
		return 0;

	if (to_raw) {
		*out = compute_raw_from_trans(level, domain);
		/*
		 * Text that is split when looked up as a whole range must
		 * not be cached as a single level.
		 */
		if (*out && !strchr(level, '-'))
			rc = own ? add_cache(domain, *out, level,
					     TRANS_TO_RAW) :
				   add_cache_from_trans(domain, *out, level);
	} else {
		*out = compute_trans_from_raw(level, domain);
		if (*out)
			rc = add_cache_from_raw(domain, level, *out);
	}
	if (rc < 0) {
		free(*out);
		*out = NULL;
	}
	return rc;
}

/* Translate a level with the first domain that can. */
static int level_in_domains(char *level, bool to_raw, bool own, char **out)
{
	domain_t *domain;

	*out = NULL;
	for (domain = domains; domain && !*out; domain = domain->next)
		if (level_in_domain(domain, level, to_raw, own, out) < 0)
			return -1;
	return 0;
}

/*
 * Translate a range, text with a '-'.  The first domain that names the
 * range as a whole, or that can translate both of its levels, does it.
 * If there is none, each level is translated by the first domain that
 * can, and a level that no domain can translate is left as it is.
 *
 * own: the ends of a range to take back that trans_context() has made, see
 * level_in_domain().  made, if not NULL, is set to the ends of *out that
 * are a translation: an end that is left as it is, is the text of the
 * caller's range.
 */
static int range_in_domains(char *range, bool to_raw, unsigned int own,
			    char **out, unsigned int *made)
{
	char *dashp = strchr(range, '-');
	char *low = NULL, *high = NULL;
	unsigned int translated = OWN_BOTH;
	domain_t *domain;
	int rc = 0;

	*out = NULL;
	if (made)
		*made = OWN_BOTH;
	for (domain = domains; domain; domain = domain->next) {
		*out = find_in_hashtable(range, to_raw ? domain->trans_to_raw :
							 domain->raw_to_trans);
		if (*out)
			return 0;

		*dashp = '\0';
		rc = level_in_domain(domain, range, to_raw, own & OWN_LOW,
				     &low);
		if (rc == 0 && low)
			rc = level_in_domain(domain, dashp + 1, to_raw,
					     own & OWN_HIGH, &high);
		*dashp = '-';
		if (rc < 0 || (low && high))
			break;
		free(low);
		low = NULL;
	}

	if (rc == 0 && !domain) {
		*dashp = '\0';
		rc = level_in_domains(range, to_raw, own & OWN_LOW, &low);
		if (rc == 0)
			rc = level_in_domains(dashp + 1, to_raw, own & OWN_HIGH,
					      &high);
		if (rc == 0 && !low) {
			low = strdup(range);
			translated &= ~OWN_LOW;
		}
		if (rc == 0 && !high) {
			high = strdup(dashp + 1);
			translated &= ~OWN_HIGH;
		}
		*dashp = '-';
		if (rc == 0 && (!low || !high)) {
			log_error("strdup failed %s", strerror(errno));
			rc = -1;
		}
	}

	if (rc == 0) {
		if (strcmp(low, high) == 0) {
			/* one text for both ends: a translation if either
			 * end is one */
			if (translated)
				translated = OWN_BOTH;
			*out = low;
			low = NULL;
		} else if (asprintf(out, "%s-%s", low, high) < 0) {
			log_error("asprintf failed %s", strerror(errno));
			*out = NULL;
			rc = -1;
		}
	}
	if (made)
		*made = translated;
	free(low);
	free(high);
	return rc;
}

int trans_context(const char *incon, char **rcon)
{
	char *trans = NULL;
	unsigned int made = OWN_BOTH;
	*rcon = NULL;

#ifdef DEBUG
	struct timeval startTime;
	gettimeofday(&startTime, 0);
#endif

	log_debug(" trans_context input = %s\n", incon);
	char *range = extract_range(incon);
	if (!range)
		return -1;

	if (domains) {
		int rc;

		if (strchr(range, '-'))
			rc = range_in_domains(range, false, 0, &trans, &made);
		else
			rc = level_in_domains(range, false, false, &trans);
		if (rc < 0) {
			free(range);
			return -1;
		}
	}

	if (trans) {
		*rcon = new_context_str(incon, trans);
		free(trans);
		if (*rcon && reads_as_other_range(*rcon, range, made)) {
			free(*rcon);
			*rcon = new_context_str(incon, range);
		}
	} else {
		*rcon = new_context_str(incon, range);
	}
	free(range);

#ifdef DEBUG
	struct timeval stopTime;
	gettimeofday(&stopTime, 0);
	long int ms;
	if (startTime.tv_usec > stopTime.tv_usec)
		ms = (stopTime.tv_sec - startTime.tv_sec - 1) * 1000 +
		     (stopTime.tv_usec / 1000 + 1000 -
		      startTime.tv_usec / 1000);
	else
		ms = (stopTime.tv_sec - startTime.tv_sec) * 1000 +
		     (stopTime.tv_usec / 1000 - startTime.tv_usec / 1000);

	log_debug(" trans_context input='%s' output='%s in %ld ms'\n", incon,
		  *rcon, ms);
#endif
	return 0;
}

/* Take a translated context back to a raw one.  own: the ends of its range
 * that trans_context() has made, see level_in_domain(). */
static int untrans(const char *incon, char **rcon, unsigned int own)
{
	char *raw = NULL;
	*rcon = NULL;

#ifdef DEBUG
	struct timeval startTime;
	gettimeofday(&startTime, 0);
#endif

	log_debug(" untrans_context incon = %s\n", incon);
	char *range = extract_range(incon);
	if (!range)
		return -1;
	log_debug(" untrans_context range = %s\n", range);

	if (domains) {
		int rc;

		if (strchr(range, '-'))
			rc = range_in_domains(range, true, own, &raw, NULL);
		else
			rc = level_in_domains(range, true, own == OWN_BOTH,
					      &raw);
		if (rc < 0) {
			free(range);
			return -1;
		}
	}

	if (raw) {
		*rcon = new_context_str(incon, raw);
		free(raw);
	} else {
		*rcon = new_context_str(incon, range);
	}
	free(range);

#ifdef DEBUG
	struct timeval stopTime;
	gettimeofday(&stopTime, 0);
	long int ms;
	if (startTime.tv_usec > stopTime.tv_usec)
		ms = (stopTime.tv_sec - startTime.tv_sec - 1) * 1000 +
		     (stopTime.tv_usec / 1000 + 1000 -
		      startTime.tv_usec / 1000);
	else
		ms = (stopTime.tv_sec - startTime.tv_sec) * 1000 +
		     (stopTime.tv_usec / 1000 - startTime.tv_usec / 1000);

	log_debug(" untrans_context input='%s' output='%s' n %ld ms\n", incon,
		  *rcon, ms);
#endif
	return 0;
}

int untrans_context(const char *incon, char **rcon)
{
	return untrans(incon, rcon, 0);
}

void finish_context_translations(void)
{
	parser_domain = NULL;
	group = NULL;
	base_classification = 0;
	lineno = 0;

	while (domains) {
		domain_t *next = domains->next;
		destroy_domain(domains);
		domains = next;
	}
	while (sens_constraints) {
		sens_constraint_t *next = sens_constraints->next;
		destroy_sens_constraint(&sens_constraints, sens_constraints);
		sens_constraints = next;
	}
	while (cat_constraints) {
		cat_constraint_t *next = cat_constraints->next;
		destroy_cat_constraint(&cat_constraints, cat_constraints);
		cat_constraints = next;
	}
}
