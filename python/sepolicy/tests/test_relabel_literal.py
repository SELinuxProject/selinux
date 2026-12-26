from pathlib import Path
import re
import runpy
import shlex
import subprocess
import unittest

# Run the template modules directly: the package wants setools and a policy.
TEMPLATES = Path(__file__).resolve().parents[1] / "sepolicy" / "templates"
script = runpy.run_path(str(TEMPLATES / "script.py"))
spec = runpy.run_path(str(TEMPLATES / "spec.py"))

PATHS = [
    "/usr/bin/plain",
    "/home/user/.{.,x}/.{.,x}/srv/payroll",
    "/opt/app[1]/prog",
    "/opt/*/prog?",
    "~root",
    "-n",
    "/opt/it's a $(prog)",
]


def rpm_expand(body):
    "Return the body of a %define as RPM would give it to the shell"
    # The template has no backslash but the one that continues the line
    assert body.count("\\") == 1 and body.endswith("\\\n"), body
    return body[:-2].replace("%%", "%")


class RelabelLiteralTests(unittest.TestCase):
    """Operands and newline-separated names are glob(3) patterns to
    restorecon, so a generated command may only hand the path to -0 -f -."""

    def assertLiteral(self, command, path, end=b"\0"):
        stub = 'restorecon() { echo "$@"; cat; }\n'
        out = subprocess.run(["sh", "-e", "-c", stub + command], check=True,
                             stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE).stdout
        args, names = out.split(b"\n", 1)
        self.assertRegex(args, rb"^(-[FRv] )*-0 -f -$")
        self.assertEqual(names, path.encode() + end)

    def test_script(self):
        "Verify the setup script relabels the literal path"
        template = script["restorecon"].replace("/sbin/", "")
        for path in PATHS + ["/opt/100%s\\0", "/opt/a\nb"]:
            with self.subTest(path=path):
                command = template.replace("FILENAME", shlex.quote(path))
                self.assertLiteral(command, path)

    def test_spec(self):
        "Verify the RPM scriptlets relabel the literal path"
        template = spec["define_relabel_files_end"]
        for path in PATHS:
            with self.subTest(path=path):
                command = template.replace("FILENAME", shlex.quote(path))
                # one name, with no null character after it
                self.assertLiteral(rpm_expand(command), path, end=b"")


if __name__ == "__main__":
    unittest.main()
