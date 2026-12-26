# Regression tests for selinux-polgengui (gui/polgengui.py).
#
# The wizard is exercised without a display and without a loaded policy:
# PyGObject and sepolicy are replaced by mocks, so that only the paths the
# wizard hands to sepolicy.generate.policy are checked.

import importlib.util
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

POLGENGUI = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "polgengui.py")


def load_polgengui():
    gi = mock.MagicMock()
    sepolicy = mock.MagicMock()
    sepolicy.generate.DAEMON = "daemon"
    sepolicy.generate.APPLICATIONS = [sepolicy.generate.DAEMON]
    modules = {
        "gi": gi,
        "gi.repository": gi.repository,
        "sepolicy": sepolicy,
        "sepolicy.generate": sepolicy.generate,
        "sepolicy.interface": sepolicy.interface,
    }
    # Do not leave gui/__pycache__ behind
    dont_write_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        with mock.patch.dict(sys.modules, modules):
            spec = importlib.util.spec_from_file_location("polgengui", POLGENGUI)
            polgengui = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(polgengui)
    finally:
        sys.dont_write_bytecode = dont_write_bytecode
    return polgengui


class PolgenguiPathTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.polgengui = load_polgengui()

    def setUp(self):
        self.generate = self.polgengui.sepolicy.generate
        self.generate.policy.reset_mock()
        self.policy = self.generate.policy.return_value

        self.tmpdir = os.path.realpath(tempfile.mkdtemp(prefix="polgengui-test-"))
        self.addCleanup(shutil.rmtree, self.tmpdir)
        # An alternatives-style layout: the well-known name is a symbolic
        # link and the program is a regular file with another name.
        self.program = os.path.join(self.tmpdir, "reportd.v2")
        self.program_link = os.path.join(self.tmpdir, "reportd")
        self.init_script = os.path.join(self.tmpdir, "reportd.init")
        self.init_script_link = os.path.join(self.tmpdir, "reportd.rc")
        for target, link in ((self.program, self.program_link), (self.init_script, self.init_script_link)):
            with open(target, "w"):
                pass
            os.symlink(os.path.basename(target), link)

        # The wizard with "Standard Init Daemon" selected and empty lists
        self.window = mock.MagicMock()
        self.window.get_type.return_value = self.generate.DAEMON
        self.window.confine_application.return_value = True
        self.window.name_entry.get_text.return_value = "reportd"
        self.window.exec_entry.get_text.return_value = self.program_link
        self.window.init_script_entry.get_text.return_value = ""
        self.window.boolean_store.get_iter_first.return_value = None
        self.window.store.get_iter_first.return_value = None
        self.window.label_dict = {}
        self.window.tooltip_dict = {}

    def test_generate_policy_plain_executable(self):
        "A regular file is passed on unchanged"
        self.window.exec_entry.get_text.return_value = self.program
        self.polgengui.childWindow.generate_policy(self.window)
        self.policy.set_program.assert_called_once_with(self.program)
        self.policy.generate.assert_called_once_with(self.window.output_entry.get_text.return_value)

    def test_generate_policy_symlinked_executable(self):
        "The policy is generated for the program a symbolic link points to"
        self.polgengui.childWindow.generate_policy(self.window)
        self.policy.set_program.assert_called_once_with(self.program)
        self.policy.generate.assert_called_once_with(self.window.output_entry.get_text.return_value)

    def test_generate_policy_symlinked_init_script(self):
        "The policy is generated for the init script a symbolic link points to"
        self.window.init_script_entry.get_text.return_value = self.init_script_link
        self.polgengui.childWindow.generate_policy(self.window)
        self.policy.set_init_script.assert_called_once_with(self.init_script)

    def test_generate_policy_no_init_script(self):
        "An empty init script entry does not become the current directory"
        self.polgengui.childWindow.generate_policy(self.window)
        for args, kwargs in self.policy.set_init_script.call_args_list:
            self.assertEqual(args, ("",))

    def test_name_page_symlinked_executable(self):
        "The program a symbolic link points to is the one that is scanned"
        self.assertFalse(self.polgengui.childWindow.on_name_page_next(self.window))
        self.policy.set_program.assert_called_once_with(self.program)
        self.policy.gen_writeable.assert_called_once_with()
        self.policy.gen_symbols.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
