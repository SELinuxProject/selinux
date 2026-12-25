import os
import tempfile
import unittest
from unittest import mock

import sepolgen.access as access
import sepolgen.policygen as policygen

class SEToolsException(Exception):
    pass


class TestWriteHint(unittest.TestCase):
    """ The "source type can write to" hint. setools is optional, so a
        mock takes its place. """

    def setUp(self):
        patcher = mock.patch.object(policygen, "setools")
        self.setools = patcher.start()
        self.addCleanup(patcher.stop)
        self.setools.exception.SEToolsException = SEToolsException

        self.policy = self.setools.SELinuxPolicy.return_value
        self.policy.lookup_typeattr.return_value.expand.return_value = ["src_t"]
        rule = mock.Mock()
        rule.target.expand.return_value = ["src_t", "log_t"]
        self.query = self.setools.TERuleQuery.return_value
        self.query.results.return_value = [rule]

        self.g = policygen.PolicyGenerator()

    def generate(self):
        """ Generate two rules and return their comments. """
        avs = access.AccessVectorSet()
        avs.add_av(access.AccessVector(["src_t", "a_t", "dir", "write"]))
        avs.add_av(access.AccessVector(["src_t", "b_t", "dir", "write"]))
        self.g.add_access(avs)

        rules = self.g.module.children
        self.assertEqual(sorted(r.to_string() for r in rules),
            ["allow src_t a_t:dir write;", "allow src_t b_t:dir write;"])
        return [r.comment for r in rules]

    def test_system_policy(self):
        """ Test that the system policy is queried by default. """
        self.g.set_policy_path(None)
        for comment in self.generate():
            self.assertIn("# log_t\n", comment)
        self.setools.SELinuxPolicy.assert_called_once_with(None)

    def test_policy_file(self):
        """ Test that the given policy file is queried. """
        with tempfile.NamedTemporaryFile() as f:
            self.g.set_policy_path(f.name)
            for comment in self.generate():
                self.assertIn("# log_t\n", comment)
            self.setools.SELinuxPolicy.assert_called_once_with(f.name)

    def test_policy_pipe(self):
        """ Test that a policy given as a pipe is not opened again, and
            that the system policy is not opened in its place. """
        with tempfile.TemporaryDirectory() as tmp:
            fifo = os.path.join(tmp, "policy")
            os.mkfifo(fifo)
            self.g.set_policy_path(fifo)
            self.assertEqual(self.generate(), ["", ""])
        self.setools.SELinuxPolicy.assert_not_called()

    def test_load_failure(self):
        """ Test that a policy which fails to load is tried once and
            costs the hint only, not the rules. """
        for error in (RuntimeError, PermissionError, UnicodeError,
                      SEToolsException):
            with self.subTest(error=error):
                self.g = policygen.PolicyGenerator()
                self.setools.SELinuxPolicy.reset_mock()
                self.setools.SELinuxPolicy.side_effect = error
                self.assertEqual(self.generate(), ["", ""])
                self.setools.SELinuxPolicy.assert_called_once_with(None)

    def test_no_domain_attribute(self):
        """ Test that a policy lacking the domain attribute costs the
            hint only. """
        self.policy.lookup_typeattr.side_effect = SEToolsException
        self.assertEqual(self.generate(), ["", ""])
        self.setools.SELinuxPolicy.assert_called_once_with(None)

    def test_query_failure(self):
        """ Test that a failed query costs the hint of that rule only. """
        self.query.results.side_effect = [UnicodeError, mock.DEFAULT]
        comments = self.generate()
        self.assertEqual(comments[0], "")
        self.assertIn("# log_t\n", comments[1])
