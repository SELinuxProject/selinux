#!/usr/bin/python3
#
# Check which template sepolicy.generate selects for a writable path. Only a
# path that lies below one of the default directories may get the template
# (and thus the file type transition rules) of that directory; a path that
# merely shares its leading characters, e.g. /etcd-data and /etc, must get
# the generic "rw" template. This needs neither root nor an SELinux enabled
# system.

import os
import sys
import types
import unittest
from unittest import mock

# sepolicy imports setools at module level, but selecting a template for a
# path never queries the policy. Provide empty placeholders when setools is
# not available, e.g. in CI.
try:
    import setools  # noqa: F401
except ImportError:
    sys.modules["setools"] = types.ModuleType("setools")
    for module, name in (("boolquery", "BoolQuery"),
                         ("objclassquery", "ObjClassQuery"),
                         ("policyrep", "SELinuxPolicy"),
                         ("portconquery", "PortconQuery"),
                         ("rbacrulequery", "RBACRuleQuery"),
                         ("rolequery", "RoleQuery"),
                         ("terulequery", "TERuleQuery"),
                         ("typeattrquery", "TypeAttributeQuery"),
                         ("typequery", "TypeQuery"),
                         ("userquery", "UserQuery")):
        placeholder = types.ModuleType("setools." + module)
        setattr(placeholder, name, type(name, (), {}))
        sys.modules["setools." + module] = placeholder

# Test the modules of this source tree, not installed ones, and leave no
# bytecode behind in it
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from sepolicy import generate  # noqa: E402

BELOW_DEFAULT_DIR = (
    ("/etc", "etc_rw"),
    ("/etc/kvstore", "etc_rw"),
    ("/tmp/kvstore", "tmp"),
    ("/usr/lib/systemd/system/kvstore.service", "unit_file"),
    ("/var/cache/kvstore", "var_cache"),
    ("/var/lib/kvstore", "var_lib"),
    ("/var/log/kvstore", "var_log"),
    ("/var/run/kvstore", "var_run"),
    ("/var/spool/kvstore", "var_spool"),
)

SHARED_PREFIX_ONLY = (
    "/etcd-data",
    "/tmpdata",
    "/usr/lib/systemd/system-generators/kvstore",
    "/var/cached",
    "/var/library",
    "/var/logs",
    "/var/runtime",
    "/var/spooler",
)

PACKAGE_FILES = [
    "/usr/sbin/kvstore",
    "/usr/lib/systemd/system/kvstore.service",
    "/usr/lib/systemd/system-generators/kvstore",
    "/var/lib/kvstore",
    "/var/library/kvstore",
    "/var/log/kvstore",
    "/var/logs/kvstore",
]


class GenerateWritablePathTests(unittest.TestCase):

    def setUp(self):
        # The constructor only asks the policy for its roles and ports
        with mock.patch.object(generate, "get_all_roles", return_value=[]), \
                mock.patch.object(generate, "get_all_ports", return_value={}):
            self.policy = generate.policy("kvstore", generate.DAEMON)
        self.policy.set_program("/usr/sbin/kvstore")

    def test_below_default_dir(self):
        "Verify a path below a default directory gets its template"
        for path, template in BELOW_DEFAULT_DIR:
            self.policy.add_dir(path)
            self.assertEqual(self.policy.dirs[path][0], template, path)
            self.policy.add_file(path)
            self.assertEqual(self.policy.files[path][0], template, path)

    def test_sharing_prefix_only(self):
        "Verify a path only sharing a prefix gets the rw template"
        for path in SHARED_PREFIX_ONLY:
            self.policy.add_dir(path)
            self.assertEqual(self.policy.dirs[path][0], "rw", path)
            self.policy.add_file(path)
            self.assertEqual(self.policy.files[path][0], "rw", path)

    def test_te_inside_etc(self):
        "Verify a directory inside /etc grants creating entries in /etc"
        self.policy.add_dir("/etc/kvstore")
        te = self.policy.generate_te()
        self.assertIn("files_etc_filetrans(kvstore_t, kvstore_etc_rw_t,", te)

    def test_te_outside_etc(self):
        "Verify a directory outside /etc grants nothing on /etc"
        self.policy.add_dir("/etcd-data")
        te = self.policy.generate_te()
        self.assertIn("type kvstore_rw_t;", te)
        self.assertNotIn("kvstore_etc_rw_t", te)
        self.assertNotIn("files_etc_filetrans", te)

    def check_package_files(self):
        self.policy.gen_writeable()
        added = set(self.policy.files) | set(self.policy.dirs)
        for path in ("/usr/lib/systemd/system/kvstore.service",
                     "/var/lib/kvstore",
                     "/var/log/kvstore"):
            self.assertIn(path, added)
        for path in ("/usr/sbin/kvstore",
                     "/usr/lib/systemd/system-generators/kvstore",
                     "/var/library/kvstore",
                     "/var/logs/kvstore"):
            self.assertNotIn(path, added)
        self.assertEqual(self.policy.DEFAULT_DIRS["rw"][1], [])

    def test_package_files_dnf4(self):
        "Verify only package files below a default directory are added (dnf)"
        package = mock.Mock(files=PACKAGE_FILES, source_name="kvstore")
        package.name = "kvstore"
        dnf = mock.MagicMock()
        query = dnf.Base.return_value.__enter__.return_value.sack.query.return_value
        query.available.return_value.filter.return_value = [package]
        with mock.patch.dict(sys.modules, {"libdnf5": None, "dnf": dnf}):
            self.check_package_files()

    def test_package_files_dnf5(self):
        "Verify only package files below a default directory are added (dnf5)"
        package = mock.Mock()
        package.get_name.return_value = "kvstore"
        package.get_files.return_value = PACKAGE_FILES
        libdnf5 = mock.MagicMock()
        libdnf5.rpm.PackageQuery.return_value.__iter__.return_value = [package]
        with mock.patch.dict(sys.modules, {"libdnf5": libdnf5}):
            self.check_package_files()


ROLES = ["object_r", "system_r", "staff_r", "staff_uk_r", "staff_test_r"]


class GenerateNameSuffixTests(unittest.TestCase):
    """Only the _u that ends a user name and the _t that ends a type name
    are removed to make the names of the role and the type."""

    def new_policy(self, name, policytype):
        # The rules are expanded from templates and the roles are given
        # here, the loaded policy is not looked at
        with mock.patch.object(generate, "get_all_roles", return_value=ROLES), \
                mock.patch.object(generate, "get_all_ports", return_value={}):
            return generate.policy(name, policytype)

    def test_application_user_with_u_in_name(self):
        mypolicy = self.new_policy("payroll", generate.USER)
        mypolicy.set_transition_users(["staff_uk_u"])
        te = mypolicy.generate_transition_rules()
        self.assertIn("type staff_uk_t;", te)
        self.assertIn("role staff_uk_r;", te)
        self.assertIn("payroll_run(staff_uk_t, staff_uk_r)", te)
        self.assertNotIn("staff_t", te)
        self.assertNotIn("staff_r", te)

    def test_application_user_suffix(self):
        mypolicy = self.new_policy("payroll", generate.USER)
        # selinux-polgengui passes the user names without the suffix
        mypolicy.set_transition_users(["staff_u", "staff_uk"])
        te = mypolicy.generate_transition_rules()
        self.assertIn("payroll_run(staff_t, staff_r)", te)
        self.assertIn("payroll_run(staff_uk_t, staff_uk_r)", te)

    def test_admin_user_with_u_in_name(self):
        mypolicy = self.new_policy("payadm", generate.RUSER)
        mypolicy.set_transition_users(["staff_uk_u"])
        te = mypolicy.generate_admin_rules()
        self.assertIn("role staff_uk_r;", te)
        self.assertIn("allow staff_uk_r payadm_r;", te)
        self.assertNotIn("staff_r", te)

    def test_existing_domain_with_t_in_name(self):
        mypolicy = self.new_policy("payroll", generate.EUSER)
        mypolicy.set_existing_domains(["staff_test_t"])
        te = mypolicy.generate_existing_user_types()
        self.assertIn("type staff_test_t;", te)
        self.assertIn("role staff_test_r;", te)
        self.assertNotIn("staff_r", te)

    def test_existing_domain_admin_with_t_in_name(self):
        mypolicy = self.new_policy("payroll", generate.EUSER)
        mypolicy.set_existing_domains(["staff_test_t"])
        mypolicy.set_admin_domains(["httpd"])
        te = mypolicy.generate_admin_rules()
        self.assertIn("httpd_admin(staff_test_t, staff_test_r)", te)


if __name__ == "__main__":
    unittest.main()
