import unittest
import sepolgen.access as access
import sepolgen.interfaces as interfaces
import sepolgen.matching as matching
import sepolgen.objectmodel as objectmodel
import sepolgen.refparser as refparser

# Both interfaces allow the requested append on svc_log_t. On the
# unrelated svc_conf_t, svc_read only allows reading while svc_all
# allows everything.
test_wildcard = """
interface(`svc_read',`
   gen_require(`
       type svc_conf_t, svc_log_t;
   ')
   allow $1 svc_log_t:file append;
   allow $1 svc_conf_t:file { getattr read };
')

interface(`svc_all',`
   gen_require(`
       type svc_conf_t, svc_log_t;
   ')
   allow $1 svc_log_t:file append;
   allow $1 svc_conf_t:file *;
')
"""

class TestWildcardPerms(unittest.TestCase):
    def setUp(self):
        self.info = objectmodel.PermMappings()
        fd = open("perm_map")
        self.info.from_file(fd)
        fd.close()

    def test_getdefault_distance(self):
        info = self.info

        # "*" is every permission of the class, not one unknown permission
        everything = info.getdefault_distance("file", info.classes["file"])
        self.assertEqual(info.getdefault_distance("file", ["*"]), everything)
        self.assertEqual(info.getdefault_distance("file", ["read", "*"]), everything)
        self.assertEqual(info.getdefault_distance("file", ["foo", "*"]), everything + 5)
        self.assertTrue(info.getdefault_distance("file", ["*"]) >
                        info.getdefault_distance("file", ["getattr", "read"]))

        # The permissions of a class without a map cannot be listed, so
        # "*" weighs as much as a full access vector.
        self.assertEqual(info.getdefault_distance("foo", ["*"]), 32 * 5)
        self.assertEqual(info.getdefault_distance("foo", ["bar", "*"]), 32 * 5)
        self.assertTrue(info.getdefault_distance("foo", ["*"]) >
                        info.getdefault_distance("foo", ["bar", "baz"]))

        # Sets without "*" are not affected
        self.assertEqual(info.getdefault_distance("file", ["getattr", "read"]), 17)
        self.assertEqual(info.getdefault_distance("foo", ["bar", "baz"]), 10)
        self.assertEqual(info.getdefault_distance("file", []), 0)

    def test_search(self):
        h = refparser.parse(test_wildcard)
        i = interfaces.InterfaceSet()
        i.add_headers(h)

        a = access.AccessVector(["user_t", "svc_log_t", "file", "append"])
        m = matching.AccessMatcher(self.info)
        ml = matching.MatchList()
        m.search_ifs(i, a, ml)

        dist = {}
        for match in ml.all():
            dist[match.interface.name] = match.dist
        self.assertEqual(len(dist), 2)
        self.assertTrue(dist["svc_read"] < dist["svc_all"])
        self.assertEqual(ml.best().interface.name, "svc_read")
