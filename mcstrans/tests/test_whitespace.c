/* Feed lines to the parser itself: no MLS kernel, no host configuration. */
#include "../src/mcstrans.c"

#define PIPES_CONF "../share/examples/pipes/setrans.d/pipes.conf"

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define LABEL(words) "u:r:t:Restricted Handle Via " words " Pipes Only"
#define COMMA LABEL("Plastic,Iron")
#define BLANK LABEL("Plastic Iron")
#define RAW "u:r:t:s2:c101,c102,c200.c511"

static const struct {
	const char *line;
	bool loads, comma, blank;
} cases[] = {
	/* no Whitespace line: the default set is a blank */
	{ " \t\r \n", true, false, true },
	/* every character after the '=' is a member, blanks and tabs too */
	{ "Whitespace=- ,/\n", true, true, true },
	{ "Whitespace=, \t\n", true, true, true },
	{ "Whitespace=, \n", true, true, true },
	{ "Whitespace=, \r\n", true, true, true },
	{ "Whitespace=, ", true, true, true },
	{ "Whitespace= ,\n", true, true, true },
	{ "Whitespace=, # comment \n", true, true, true },
	{ "Whitespace= \n", true, false, true },
	{ "Whitespace=,\n", true, true, false },
	{ "Whitespace=,\r\n", true, true, false },
	{ "Whitespace=,\t\n", true, true, false },
	{ "Whitespace=,# comment\n", true, true, false },
	/* blanks around the keyword are padding */
	{ " Whitespace\t=,\n", true, true, false },
	/* a line without a value is refused */
	{ "Whitespace=\r\n", false, false, false },
	{ "Whitespace=# comment\n", false, false, false },
	{ "Join= \n", false, false, false },
};

/* All other keywords lose their padding at both ends, as they always did. */
static const char *const config[] = {
	"Base = Sensitivity Levels \n",
	"s2:c200.c511 = Restricted \t\r\n",
	"ModifierGroup = Pipes \n",
	"Prefix = Handle Via \n",
	"Suffix = Pipes Only\r \n",
	"Join = , \n",
	"c101 = Plastic \n",
	"c102 = Iron\t# comment\n",
	"c101 ! c103 \n",
};

static unsigned int failures;

static bool parse(const char *line)
{
	char *copy = strdup(line);
	bool ok = copy && process_trans(copy) == 0;

	free(copy);
	return ok;
}

static void must_parse(const char *line)
{
	if (!parse(line)) {
		fprintf(stderr, "cannot parse '%s'\n", line);
		exit(1);
	}
}

static void check(const char *what, int (*translate)(const char *, char **),
		  const char *in, const char *expected)
{
	char *out = NULL;

	if (translate(in, &out) < 0 || !out || strcmp(out, expected)) {
		fprintf(stderr, "'%s': '%s' -> '%s', expected '%s'\n", what, in,
			out ? out : "(null)", expected);
		failures++;
	}
	free(out);
}

int main(void)
{
	size_t i, j;

	must_parse("Base=Sensitivity Levels\n");
	must_parse("s2:c200.c511=Restricted\n");
	if (read_translations(PIPES_CONF) < 0) {
		fprintf(stderr, "cannot read %s\n", PIPES_CONF);
		return 1;
	}
	check(PIPES_CONF, untrans_context, COMMA, RAW);
	check(PIPES_CONF, untrans_context, BLANK, RAW);
	check(PIPES_CONF, trans_context, RAW, COMMA);
	finish_context_translations();

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		const char *line = cases[i].line;

		for (j = 0; j < ARRAY_SIZE(config); j++)
			must_parse(config[j]);
		if (parse(line) != cases[i].loads) {
			fprintf(stderr, "'%s': %s\n", line,
				cases[i].loads ? "refused" : "accepted");
			failures++;
		} else if (cases[i].loads) {
			check(line, untrans_context, COMMA,
			      cases[i].comma ? RAW : COMMA);
			check(line, untrans_context, BLANK,
			      cases[i].blank ? RAW : BLANK);
			check(line, trans_context, RAW, COMMA);
		}
		finish_context_translations();
	}

	if (failures)
		return 1;
	printf("PASS pipes example and %zu whitespace cases\n", i);
	return 0;
}
