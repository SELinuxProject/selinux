import unittest
import sys

sys.path.insert(0, "../src/.")
from test_access import *
from test_audit import *
from test_audit_xperms import *
from test_audit_access_list import *
from test_dmesg import *
from test_matching_params import *
from test_refpolicy import *
from test_refparser import *
from test_policygen import *
from test_policygen_hint import *
from test_policygen_constraint import *
from test_policygen_xperms import *
from test_matching import *
from test_matching_info_dir import *
from test_interfaces import *
from test_ifcalls import *
from test_attributes import *
from test_objectmodel import *
from test_perm_map import *
from test_wildcard import *
from test_compute_sid_syslog import *
from test_complement import *
from test_module import *
from test_shared_perms import *
from test_conditional import *
from test_compute_sid import *

if __name__ == "__main__":
    unittest.main()
