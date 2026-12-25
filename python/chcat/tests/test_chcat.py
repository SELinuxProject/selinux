import contextlib
import importlib.machinery
import io
import os.path
import sys
import types
import unittest
from unittest import mock

CHCAT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "chcat")


def load_chcat(labels):
    """Load the chcat script as a module, with stand-ins for the selinux and
    seobject modules so that neither an SELinux kernel nor a policy is needed.
    labels maps each file name to its level."""
    selinux = types.ModuleType("selinux")
    selinux.getfilecon = lambda path: [0, "system_u:object_r:user_home_t:" + labels[path]]
    selinux.selinux_trans_to_raw_context = lambda con: [0, con]

    loader = importlib.machinery.SourceFileLoader("chcat", CHCAT)
    chcat = types.ModuleType(loader.name)
    chcat.__file__ = CHCAT
    with mock.patch.dict(sys.modules, {"selinux": selinux, "seobject": types.ModuleType("seobject")}), \
            mock.patch.object(sys, "dont_write_bytecode", True):
        loader.exec_module(chcat)
    return chcat


class ChcatRemoveTests(unittest.TestCase):

    def remove(self, category, labels):
        """Run the equivalent of "chcat -- -CATEGORY FILE..." on labels and
        return what it returned and what it printed."""
        chcat = load_chcat(labels)

        def chcon(cmd, **kwargs):
            # chcon -l LEVEL ... FILE
            self.assertEqual(cmd[0], "chcon")
            labels[cmd[-1]] = cmd[cmd.index("-l") + 1]

        out = io.StringIO()
        with mock.patch.object(chcat.subprocess, "check_call", side_effect=chcon), \
                contextlib.redirect_stdout(out):
            errors = chcat.chcat_remove(category, chcat.translate([category]), list(labels), 0)
        return errors, out.getvalue()

    def test_remove_from_several_files(self):
        "Verify that the same category is removed from every file"
        labels = {
            "april": "s0:c1,c5",
            "may": "s0:c1,c5",
            "june": "s0:c1,c5",
            "july": "s0:c1",
        }
        errors, out = self.remove("c5", labels)
        self.assertEqual(errors, 0)
        self.assertEqual(labels, {"april": "s0:c1", "may": "s0:c1", "june": "s0:c1", "july": "s0:c1"})
        self.assertEqual(out, "july is not in c5\n")

    def test_remove_after_last_category(self):
        "Verify that files following one left without a category are handled"
        labels = {
            "april": "s0:c5",
            "may": "s0:c1,c5",
        }
        errors, out = self.remove("c5", labels)
        self.assertEqual(errors, 0)
        self.assertEqual(labels, {"april": "s0", "may": "s0:c1"})
        self.assertEqual(out, "")

    def test_remove_after_several_categories(self):
        "Verify that files following one left in several categories are handled"
        labels = {
            "april": "s0:c1,c2,c5",
            "may": "s0:c1,c5",
            "june": "s0:c2,c5,c7",
        }
        errors, out = self.remove("c5", labels)
        self.assertEqual(errors, 0)
        self.assertEqual(labels, {"april": "s0:c1,c2", "may": "s0:c1", "june": "s0:c2,c7"})
        self.assertEqual(out, "")


if __name__ == "__main__":
    unittest.main()
