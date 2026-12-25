#!/usr/bin/python3
#
# The status page has to leave the chosen mode and policy type in the config
# file, spelled the way libselinux reads them, no matter how the file looked
# beforehand. The gi and selinux modules are stand-ins, so neither root, a
# display nor an SELinux enabled system is required.

import os
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for name in ("gi", "gi.repository", "selinux"):
    sys.modules[name] = mock.MagicMock()

import statusPage

WRITTEN = "SELINUX=enforcing\nSELINUXTYPE=mls\n"

# (config file before, config file once "enforcing" and "mls" were chosen)
CASES = (
    ("SELINUX=permissive\nSELINUXTYPE=targeted\n", WRITTEN),
    ("SELINUX=permissive\nSELINUXTYPE=targeted", WRITTEN),
    ("SELINUX = permissive\nSELINUXTYPE = targeted\n", WRITTEN),
    ("  SELINUX=permissive\n\tSELINUXTYPE=targeted\n", WRITTEN),
    ("selinux=permissive\nselinuxtype=targeted\n", WRITTEN),
    ("SELINUX=permissive\n", WRITTEN),
    ("SELINUXTYPE=targeted\n", "SELINUXTYPE=mls\nSELINUX=enforcing\n"),
    ("#SELINUX=permissive\n#SELINUXTYPE=targeted\n", "#SELINUX=permissive\n#SELINUXTYPE=targeted\n" + WRITTEN),
    ("AUTORELABEL=0", "AUTORELABEL=0\n" + WRITTEN),
    ("", WRITTEN),
)


class WriteConfigTests(unittest.TestCase):

    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = root.name

        # Nothing is read from or written to the configuration of this system
        selinux = mock.Mock()
        selinux.selinux_path.return_value = self.root + "/"
        selinux.is_selinux_enabled.return_value = 0
        patcher = mock.patch.multiple(statusPage, selinux=selinux,
                                      SELINUX_CONFDIRS=(self.root + "/",))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_write_selinux_config(self):
        config = os.path.join(self.root, "config")
        page = statusPage.statusPage.__new__(statusPage.statusPage)
        for before, after in CASES:
            with self.subTest(config=before):
                with open(config, "w") as f:
                    f.write(before)
                page.write_selinux_config("enforcing", "mls")
                with open(config) as f:
                    self.assertEqual(f.read(), after)


if __name__ == "__main__":
    unittest.main()
