# Copyright (C) 2012 Red Hat
# see file 'COPYING' for use and warranty information
#
# setrans is a tool for analyzing process transitions in SELinux policy
#
#    This program is free software; you can redistribute it and/or
#    modify it under the terms of the GNU General Public License as
#    published by the Free Software Foundation; either version 2 of
#    the License, or (at your option) any later version.
#
#    This program is distributed in the hope that it will be useful,
#    but WITHOUT ANY WARRANTY; without even the implied warranty of
#    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#    GNU General Public License for more details.
#
#    You should have received a copy of the GNU General Public License
#    along with this program; if not, write to the Free Software
#    Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA
#                                        02111-1307  USA
#
#
import itertools
import sepolicy
import sys

from setools.terulequery import TERuleQuery


def usage(parser, msg):
    parser.print_help()

    sys.stderr.write("\n%s\n" % msg)
    sys.stderr.flush()
    sys.exit(1)


def expand_attribute(attribute):
    try:
        return list(next(sepolicy.info(sepolicy.ATTRIBUTE, attribute))["types"])
    except StopIteration:
        return [attribute]


def enabling_states(rule, state):
    """Yield every way to complete the boolean values in state so that the conditional rule is active."""
    names = list(map(str, rule.conditional.booleans))
    unset = [b for b in names if b not in state]
    for values in itertools.product((True, False), repeat=len(unset)):
        newstate = dict(state)
        newstate.update(zip(unset, values))
        if rule.conditional.evaluate(**{b: newstate[b] for b in names}) == rule.conditional_block:
            yield newstate


def can_grant(perms, rules, state):
    """Tell whether the conditional rules can grant all of perms under a single completion of state."""
    if not perms:
        return True
    # each missing permission has to come from some rule, so branch on the one with the fewest candidates
    for rule in min(([r for r in rules if p in r.perms] for p in perms), key=len):
        left = perms - rule.perms
        for s in enabling_states(rule, state):
            if can_grant(left, [r for r in rules if left & r.perms and any(enabling_states(r, s))], s):
                return True
    return False


def get_types(src, tclass, perm):
    # The conditional expressions must be evaluated below, and search() hands them out as text only
    if not sepolicy._pol:
        sepolicy.init_policy()
    q = TERuleQuery(sepolicy._pol, ruletype=[sepolicy.ALLOW], source=str(src), tclass=str(tclass).split(','))
    q.perms = perm
    allows = list(q.results())
    if not allows:
        raise ValueError("The %s type is not allowed to %s any types" % (src, ",".join(perm)))

    # An access decision is the sum of every rule matching a type and class, so
    # gather the rules that way. Conditional rules only add up with each other
    # where one setting of the booleans makes all of them active at once.
    missing = {}
    conditional = {}
    for rule in allows:
        for t in expand_attribute(str(rule.target)):
            key = (t, str(rule.tclass))
            missing.setdefault(key, set(perm))
            if hasattr(rule, "conditional"):
                conditional.setdefault(key, []).append(rule)
            else:
                missing[key] -= rule.perms

    return [key[0] for key in missing if can_grant(missing[key], conditional.get(key, []), {})]
