#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <selinux/selinux.h>

#include "mcstrans.h"

#define CON "u:r:t:"

int __wrap_is_selinux_mls_enabled(void);

static char root[] = "/tmp/mcstrans-read-back-XXXXXX";
static unsigned int cases;

int __wrap_is_selinux_mls_enabled(void)
{
	return 1;
}

static void load(const char *conf)
{
	FILE *fp = fopen("setrans.conf", "w");

	assert(fp);
	assert(fputs(conf, fp) >= 0);
	assert(fclose(fp) == 0);

	finish_context_translations();
	assert(init_translations() == 0);
}

static void check(int (*convert)(const char *, char **), const char *in,
		  const char *expected)
{
	char *con, *out;

	assert(asprintf(&con, CON "%s", in) > 0);
	assert(convert(con, &out) == 0);
	if (strcmp(out + strlen(CON), expected)) {
		fprintf(stderr, "'%s' -> '%s', expected '" CON "%s'\n", con,
			out, expected);
		abort();
	}
	free(con);
	freecon(out);
}

/* raw is displayed as trans, and trans is read as back */
static void shown_as(const char *raw, const char *trans, const char *back)
{
	check(trans_context, raw, trans);
	check(untrans_context, trans, back);
	/* the same answer once both directions are cached */
	check(trans_context, raw, trans);
	cases++;
}

static void translated(const char *raw, const char *trans)
{
	shown_as(raw, trans, raw);
}

static void untranslated(const char *raw)
{
	shown_as(raw, raw, raw);
}

#define LEVELS "s0=LOW\ns9=HIGH\nBase=Levels\ns5:c200.c203=SECRET\n"
#define RELEASE(whitespace)                                  \
	"ModifierGroup=Release\nWhitespace=" whitespace "\n" \
	"Join=/\nPrefix=REL\nDefault=c200.c203\n"            \
	"~c200,~c201=AUS\n~c200,~c202=TK\n"
#define CODEWORDS "ModifierGroup=Codewords\nc21=TK\nc22=HCS\n"

int main(void)
{
	assert(mkdtemp(root));
	assert(chdir(root) == 0);
	assert(selinux_set_policy_root(root) == 0);

	/* A word of a later group that the group before it reads as its own. */
	load(LEVELS RELEASE("- ,/") CODEWORDS);
	translated("s5:c22,c202,c203", "SECRET REL AUS HCS");
	translated("s5:c21,c200.c203", "SECRET TK");
	translated("s5:c203", "SECRET REL AUS/TK");
	translated("s0-s5:c22,c202,c203", "LOW-SECRET REL AUS HCS");
	untranslated("s5:c21,c202,c203");
	untranslated("s0-s5:c21,c202,c203");
	untranslated("s5:c21,c202,c203-s9");
	/* The text itself is read as before. */
	check(untrans_context, "SECRET REL AUS TK", "s5:c203");

	/* The same words without the blank that lets them be mixed up. */
	load(LEVELS RELEASE(",/") CODEWORDS);
	translated("s5:c21,c202,c203", "SECRET REL AUS TK");

	/* Words that together spell another word of their group. */
	load("Base=Levels\ns5=SECRET\n"
	     "ModifierGroup=Words\nc1=A\nc2=B\nc3=A B\n");
	translated("s5:c3", "SECRET A B");
	untranslated("s5:c1,c2");

	/*
	 * A word that ends in punctuation beside the same word without it,
	 * and a word without ASCII letters: the text is read as another level.
	 */
	load("Base=Levels\ns5=Secret\n"
	     "ModifierGroup=Words\nc1=FVEY\nc2=FVEY+\nc3=NOFORN\nc4=\u0414\u0421\u041f\n");
	translated("s5:c1", "Secret FVEY");
	translated("s5:c3", "Secret NOFORN");
	untranslated("s5:c2");
	untranslated("s5:c4");
	untranslated("s0-s5:c2");
	check(untrans_context, "Secret FVEY+", "s5:c1");
	check(untrans_context, "Secret \u0414\u0421\u041f", "s5");

	/* One label for two levels, and a range split at another dash. */
	load("s1=A\ns2=A\ns3=A-B\ns4=B-C\ns6=C\n");
	translated("s1", "A");
	untranslated("s2");
	untranslated("s1-s2");
	translated("s3", "A-B");
	translated("s1-s4", "A-B-C");
	untranslated("s3-s6");

	/* The same level or range in another spelling is not another one. */
	load("s0=LOW\ns0:c0.c1023=HIGH\ns0:c0,c1.c1023=HIGH\n"
	     "Base=Levels\ns5=SECRET\n"
	     "ModifierGroup=Words\nc1=A\nc2=B\nc3=C\n");
	shown_as("s0-s0", "LOW", "s0");
	shown_as("s0:c0,c1.c1023", "HIGH", "s0:c0.c1023");
	shown_as("s5:c1,c2,c3", "SECRET A B C", "s5:c1.c3");

	/* Text that is not read as any level is displayed as before. */
	load("Base=Levels\ns5=SECRET\n"
	     "ModifierGroup=Words\nPrefix=FOR\nJoin=,\nc1=A\nc2=B\n");
	translated("s5:c1", "SECRET FOR A");
	shown_as("s5:c1,c2", "SECRET FOR A,B", "SECRET FOR A,B");

	finish_context_translations();
	assert(unlink("setrans.conf") == 0);
	assert(rmdir(root) == 0);
	printf("PASS %u read-back cases\n", cases);
	return 0;
}
