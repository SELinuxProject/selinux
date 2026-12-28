import unittest
import glob
import importlib.machinery
import importlib.util
import os
import resource
import shutil
import sys
import time
import types
import warnings
from tempfile import mkdtemp
from subprocess import Popen, PIPE


class SandboxTests(unittest.TestCase):

    def assertDenied(self, err):
        self.assertTrue(b'Permission denied' in err,
                        '"Permission denied" not found in %r' % err)

    def assertNotFound(self, err):
        self.assertTrue(b'not found' in err,
                        '"not found" not found in %r' % err)

    def assertFailure(self, status):
        self.assertTrue(status != 0,
                        '"Succeeded when it should have failed')

    def assertSuccess(self, status, err):
        self.assertTrue(status == 0,
                        '"Sandbox should have succeeded for this test %r' % err)

    def test_no_warnings(self):
        "Verify that Python compiles sandbox without a warning"
        with open('sandbox') as fd:
            source = fd.read()
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            compile(source, 'sandbox', 'exec')

    def test_simple_success(self):
        "Verify that we can read file descriptors handed to sandbox"
        p1 = Popen(['cat', '/etc/passwd'], stdout=PIPE)
        p2 = Popen([sys.executable, 'sandbox', 'grep', 'root'], stdin=p1.stdout, stdout=PIPE)
        p1.stdout.close()
        out, err = p2.communicate()
        self.assertTrue(b'root' in out)

    def test_cant_kill(self):
        "Verify that we cannot send kill signal in the sandbox"
        pid = os.getpid()
        p = Popen([sys.executable, 'sandbox', 'kill', '-HUP', str(pid)], stdout=PIPE, stderr=PIPE)
        out, err = p.communicate()
        self.assertDenied(err)

    def test_cant_ping(self):
        "Verify that we can't ping within the sandbox"
        p = Popen([sys.executable, 'sandbox', 'ping', '-c 1 ', '127.0.0.1'], stdout=PIPE, stderr=PIPE)
        out, err = p.communicate()
        self.assertDenied(err)

    def test_cant_mkdir(self):
        "Verify that we can't mkdir within the sandbox"
        parent = mkdtemp(dir=os.path.expanduser('~'), prefix='.sandbox_test')
        try:
            p = Popen([sys.executable, 'sandbox', 'mkdir', parent + '/test'],
                      stdout=PIPE, stderr=PIPE)
            out, err = p.communicate()
            self.assertFailure(p.returncode)
        finally:
            shutil.rmtree(parent)

    def test_cant_list_homedir(self):
        "Verify that we can't list homedir within the sandbox"
        p = Popen([sys.executable, 'sandbox', 'ls', os.path.expanduser('~')],
                  stdout=PIPE, stderr=PIPE)
        out, err = p.communicate()
        self.assertFailure(p.returncode)

    def test_cant_send_mail(self):
        "Verify that we can't send mail within the sandbox"
        if shutil.which('mail') is None:
            self.skipTest("mail is not installed")
        # Without a message to send, mail also fails outside of a sandbox when
        # there is no mail to read. With -d it does not send the message.
        p = Popen([sys.executable, 'sandbox', 'mail', '-d', '-s', 'test', 'root'],
                  stdin=PIPE, stdout=PIPE, stderr=PIPE)
        out, err = p.communicate(b'test\n')
        # The message depends on the implementation of mail.
        self.assertFailure(p.returncode)

    def test_cant_sudo(self):
        "Verify that we can't run sudo within the sandbox"
        if shutil.which('sudo') is None:
            self.skipTest("sudo is not installed")
        # Without arguments sudo also fails outside of a sandbox.
        p = Popen([sys.executable, 'sandbox', 'sudo', '-V'], stdout=PIPE, stderr=PIPE)
        out, err = p.communicate()
        self.assertFailure(p.returncode)

    def test_mount(self):
        "Verify that we mount a file system"
        p = Popen([sys.executable, 'sandbox', '-M', 'id'], stdout=PIPE, stderr=PIPE)
        out, err = p.communicate()
        self.assertSuccess(p.returncode, err)

    def test_set_level(self):
        "Verify that we set level a file system"
        p = Popen([sys.executable, 'sandbox', '-l', 's0', 'id'], stdout=PIPE, stderr=PIPE)
        out, err = p.communicate()
        self.assertSuccess(p.returncode, err)

    def test_homedir(self):
        "Verify that we set homedir a file system"
        homedir = mkdtemp(dir=".", prefix=".sandbox_test")
        p = Popen([sys.executable, 'sandbox', '-H', homedir, '-M', 'id'], stdout=PIPE, stderr=PIPE)
        out, err = p.communicate()
        shutil.rmtree(homedir)
        self.assertSuccess(p.returncode, err)

    def test_tmpdir(self):
        "Verify that we set tmpdir a file system"
        tmpdir = mkdtemp(dir="/tmp", prefix=".sandbox_test")
        p = Popen([sys.executable, 'sandbox', '-T', tmpdir, '-M', 'id'], stdout=PIPE, stderr=PIPE)
        out, err = p.communicate()
        shutil.rmtree(tmpdir)
        self.assertSuccess(p.returncode, err)

    def test_include_file(self):
        "Verify that sandbox can copy a file in the sandbox home and use it"
        p = Popen([sys.executable, 'sandbox', '-i' ,'test_sandbox.py' , '-M', '/bin/cat', 'test_sandbox.py'],
                  stdout=PIPE, stderr=PIPE)
        out, err = p.communicate()
        self.assertSuccess(p.returncode, err)

    def test_dirs_closed_to_others(self):
        "Verify that the sandbox cannot open its directories to other users"
        before = set(glob.glob("/tmp/.sandbox_*"))
        p = Popen([sys.executable, 'sandbox', '-M', '/bin/sh', '-c',
                   'chmod 777 "$HOME"; echo ready; read line'],
                  stdin=PIPE, stdout=PIPE, stderr=PIPE)
        if p.stdout.readline() != b'ready\n':
            # stderr is only read here: it is empty while all is well
            out, err = p.communicate()
            self.fail("sandbox did not run the command: %r" % err)
        try:
            ours = [d for d in set(glob.glob("/tmp/.sandbox_*")) - before
                    if os.lstat(d).st_uid == os.getuid()]
            self.assertTrue(ours)
            opened = 0
            for d in ours:
                self.assertEqual(os.lstat(d).st_mode & 0o077, 0, d)
                opened += len([b for b in glob.glob(d + "/*")
                               if os.lstat(b).st_mode & 0o007 == 0o007])
            # the chmod did work, on a directory below
            self.assertEqual(opened, 1)
        finally:
            out, err = p.communicate(b'\n')
        self.assertSuccess(p.returncode, err)

    def test_link_out_of_homedir(self):
        "Verify that a link in the homedir to a file outside is not followed"
        homedir = mkdtemp(dir="/tmp", prefix=".sandbox_test")
        outside = mkdtemp(dir="/tmp", prefix=".sandbox_test")
        try:
            with open(outside + "/private", "w") as fd:
                fd.write("private text\n")
            with open(homedir + "/own", "w") as fd:
                fd.write("own text\n")
            os.symlink(outside + "/private", homedir + "/file")
            os.symlink(outside, homedir + "/dir")
            os.symlink("own", homedir + "/inside")
            os.symlink(homedir + "/own", homedir + "/absolute")
            os.symlink("/bin/cat", homedir + "/cat")
            for name in ("/file", "/dir/private"):
                for args in (['/bin/cat'], ['-i', homedir + name, '/bin/true']):
                    p = Popen([sys.executable, 'sandbox', '-H', homedir, '-M'] + args + [homedir + name],
                              stdout=PIPE, stderr=PIPE)
                    out, err = p.communicate()
                    self.assertFailure(p.returncode)
                    self.assertTrue(b'leads out of the sandbox directory' in err, err)
                    self.assertFalse(b'private text' in out)
            # A link that stays inside, and one to a file that is not copied
            for cat, name in (("/bin/cat", "/inside"), ("/bin/cat", "/absolute"),
                              (homedir + "/cat", "/inside")):
                p = Popen([sys.executable, 'sandbox', '-H', homedir, '-M', cat, homedir + name],
                          stdout=PIPE, stderr=PIPE)
                out, err = p.communicate()
                self.assertSuccess(p.returncode, err)
                self.assertTrue(b'own text' in out)
        finally:
            shutil.rmtree(homedir)
            shutil.rmtree(outside)

    def test_link_replaced_after_check(self):
        "Verify that a file is copied from where the check has found it"
        homedir = mkdtemp(dir="/tmp", prefix=".sandbox_test")
        outside = mkdtemp(dir="/tmp", prefix=".sandbox_test")
        try:
            with open(outside + "/private", "w") as fd:
                fd.write("private text\n")
            os.symlink(outside + "/private", homedir + "/file")
            os.mkfifo(outside + "/list")
            # sandbox looks at the options in turn, and waits at -I until
            # the list is opened for writing. Meanwhile a program with the
            # same homedir replaces the link by a file of its own. sandbox
            # then has to take the file, or fail, but not copy what the
            # link led to: that would be /tmp/.../private in the sandbox.
            p = Popen([sys.executable, 'sandbox', '-H', homedir, '-M', '-i', homedir + "/file",
                       '-I', outside + "/list", '/bin/sh', '-c',
                       'cat %s/file %s/private' % (homedir, outside)],
                      stdout=PIPE, stderr=PIPE)
            fd = -1
            for _ in range(600):
                try:
                    fd = os.open(outside + "/list", os.O_WRONLY | os.O_NONBLOCK)
                    break
                except OSError:
                    if p.poll() is not None:
                        break
                    time.sleep(0.1)
            self.assertTrue(fd >= 0, "sandbox did not read the list")
            os.unlink(homedir + "/file")
            with open(homedir + "/file", "w") as own:
                own.write("own text\n")
            os.close(fd)
            out, err = p.communicate()
            self.assertFalse(b'private text' in out, out)
        finally:
            shutil.rmtree(homedir)
            shutil.rmtree(outside)

    def test_link_replaced_before_copy(self):
        "Verify that a name is checked again by the walk that the file is copied from"
        loader = importlib.machinery.SourceFileLoader("sandbox_script", "sandbox")
        script = importlib.util.module_from_spec(importlib.util.spec_from_loader("sandbox_script", loader))
        loader.exec_module(script)

        def descriptors():
            return len(os.listdir("/proc/self/fd"))

        homedir = mkdtemp(dir="/tmp", prefix=".sandbox_test")
        outside = mkdtemp(dir="/tmp", prefix=".sandbox_test")
        dest = mkdtemp(dir="/tmp", prefix=".sandbox_test")
        try:
            for name in (outside + "/private", outside + "/own", homedir + "/own"):
                with open(name, "w") as fd:
                    fd.write("%s text\n" % os.path.basename(name))
            os.mkdir(dest + "/home")
            os.mkdir(dest + "/tmp")

            def sandbox(names):
                sb = script.Sandbox()
                sb._Sandbox__mount = True
                sb._Sandbox__options = types.SimpleNamespace(homedir=homedir, tmpdir=None, runuserdir=None)
                sb._Sandbox__includes = names
                sb._Sandbox__homedir = dest + "/home"
                sb._Sandbox__tmpdir = dest + "/tmp"
                return sb

            def copied():
                return sorted(os.path.join(d, f)[len(dest):] for d, _, files in os.walk(dest) for f in files)

            before = descriptors()
            # Nothing happens to the names: each file is copied once.
            sb = sandbox([homedir + "/own", outside + "/own", homedir + "/own"])
            sb._Sandbox__resolve_names([])
            self.assertEqual(descriptors(), before)
            sb._Sandbox__copyfiles()
            self.assertEqual(copied(), sorted(["/tmp" + homedir[4:] + "/own", "/tmp" + outside[4:] + "/own"]))
            self.assertEqual(descriptors(), before)
            shutil.rmtree(dest + "/tmp")
            os.mkdir(dest + "/tmp")

            # The program of a sandbox with the same homedir puts a link
            # to a file outside in place of a file after the first walk.
            sb = sandbox([homedir + "/own"])
            sb._Sandbox__resolve_names([])
            os.unlink(homedir + "/own")
            os.symlink(outside + "/private", homedir + "/own")
            with self.assertRaises(ValueError) as raised:
                sb._Sandbox__copyfiles()
            self.assertIn("leads out of the sandbox directory", raised.exception.args[0])
            self.assertEqual(copied(), [])
            self.assertEqual(descriptors(), before)

            # The same with a name of the user's own: the command would
            # be given a name that the copy is not at.
            sb = sandbox([outside + "/own"])
            sb._Sandbox__resolve_names([])
            os.unlink(outside + "/own")
            os.symlink("private", outside + "/own")
            with self.assertRaises(ValueError) as raised:
                sb._Sandbox__copyfiles()
            self.assertIn("was changed while the sandbox was set up", raised.exception.args[0])
            self.assertEqual(copied(), [])
            self.assertEqual(descriptors(), before)
        finally:
            shutil.rmtree(homedir)
            shutil.rmtree(outside)
            shutil.rmtree(dest)

    def test_many_names(self):
        "Verify that there can be more names to copy than descriptors"
        def limited():
            resource.setrlimit(resource.RLIMIT_NOFILE,
                               (64, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))

        workdir = mkdtemp(dir="/tmp", prefix=".sandbox_test")
        try:
            names = []
            for i in range(80):
                names.append("%s/file%d" % (workdir, i))
                with open(names[-1], "w") as fd:
                    fd.write("text %d\n" % i)
            deep = workdir + "/d" * 70
            os.makedirs(deep)
            with open(deep + "/file", "w") as fd:
                fd.write("deep text\n")

            # the same file many times, and many files
            for listed in ([names[0]] * 80, names):
                with open(workdir + "/list", "w") as fd:
                    fd.write("".join(name + "\n" for name in listed))
                p = Popen([sys.executable, 'sandbox', '-M', '-I', workdir + "/list",
                           '/bin/cat', listed[0], listed[-1]],
                          stdout=PIPE, stderr=PIPE, preexec_fn=limited)
                out, err = p.communicate()
                self.assertSuccess(p.returncode, err)
                self.assertEqual(out, b"text 0\n" + ("text %d\n" % names.index(listed[-1])).encode())

            # A name that takes more descriptors than there are is not
            # one that does not exist.
            for args in (['-i', deep + "/file", '/bin/true'], ['/bin/cat', deep + "/file"]):
                p = Popen([sys.executable, 'sandbox', '-M'] + args,
                          stdout=PIPE, stderr=PIPE, preexec_fn=limited)
                out, err = p.communicate()
                self.assertFailure(p.returncode)
                self.assertIn(b'Too many open files', err)
                self.assertNotIn(b'not found', err)
            p = Popen([sys.executable, 'sandbox', '-M', '/bin/cat', deep + "/file"],
                      stdout=PIPE, stderr=PIPE)
            out, err = p.communicate()
            self.assertSuccess(p.returncode, err)
            self.assertEqual(out, b"deep text\n")
        finally:
            shutil.rmtree(workdir)


if __name__ == "__main__":
    import selinux
    if selinux.is_selinux_enabled() and selinux.security_getenforce() == 1:
        unittest.main()
    else:
        print("SELinux must be in enforcing mode for this test")
