import unittest
import os
import os.path
import shutil
import sys
from tempfile import mkdtemp
from subprocess import Popen, PIPE

# test_dummy_policy.cil allows the attribute test_attr to read var_t files
test_interface = """## <summary>Test module.</summary>

interface(`test_attr_domain',`
    gen_require(`
        attribute test_attr;
    ')

    typeattribute $1 test_attr;
')
"""


class SepolgenIfgenTests(unittest.TestCase):

    def test_attribute_access(self):
        "Verify sepolgen-ifgen records the access granted through a type attribute"
        temp_directory = mkdtemp(suffix='sepolgen_ifgen_test')
        self.addCleanup(shutil.rmtree, temp_directory)
        headers = os.path.join(temp_directory, 'include')
        os.mkdir(headers)
        with open(os.path.join(headers, 'obj_perm_sets.spt'), 'w') as f:
            f.write("define(`read_file_perms',`{ getattr open read }')\n")
        with open(os.path.join(headers, 'test.if'), 'w') as f:
            f.write(test_interface)
        output_file = os.path.join(temp_directory, 'interface_info')
        p = Popen([
            sys.executable, './sepolgen-ifgen', '-p', 'test_dummy_policy', '-o', output_file,
            '--attr-helper', './sepolgen-ifgen-attr-helper', '-i', headers
            ], stdout=PIPE)
        out, err = p.communicate()
        if err:
            print(out, err)
        self.assertEqual(p.returncode, 0)
        with open(output_file) as f:
            interface_info = f.read()
        self.assertIn('[InterfaceVector test_attr_domain $1:source ]\n'
                      '$1,var_t,file,getattr,read\n', interface_info)


if __name__ == "__main__":
    unittest.main()
