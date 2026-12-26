"""Check which type sepolicy generate uses for a port.

A port that the policy gives a type of its own keeps that type.  Any other
port gets a type of the new module and a line in the setup script that
assigns it, whatever range the port is in.
"""
import os
import sys
import types
import unittest

# generate.py of this tree, without setools and without a policy
sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sepolicy = types.ModuleType("sepolicy")
sepolicy.__path__ = [os.path.join(HERE, "..", "sepolicy")]
sepolicy.get_all_types = sepolicy.get_all_attributes = list
sepolicy.get_all_roles = lambda: ["system_r"]
sepolicy.get_methods = list
sepolicy.PORT = None
sepolicy.info = lambda *args: iter(PORTCONS)
sys.modules["sepolicy"] = sepolicy

from sepolicy import generate  # noqa: E402

# The five types that only label "every port in this range that has no type
# of its own", together with two ports that do have a type of their own.
PORTCONS = [
    {'type': "http_cache_port_t", 'low': 8080, 'high': 8080, 'protocol': "tcp", 'range': "s0"},
    {'type': "dns_port_t", 'low': 53, 'high': 53, 'protocol': "udp", 'range': "s0"},
    {'type': "reserved_port_t", 'low': 1, 'high': 511, 'protocol': "tcp", 'range': "s0"},
    {'type': "reserved_port_t", 'low': 1, 'high': 511, 'protocol': "udp", 'range': "s0"},
    {'type': "hi_reserved_port_t", 'low': 512, 'high': 1023, 'protocol': "tcp", 'range': "s0"},
    {'type': "hi_reserved_port_t", 'low': 512, 'high': 1023, 'protocol': "udp", 'range': "s0"},
    {'type': "unreserved_port_t", 'low': 1024, 'high': 32767, 'protocol': "tcp", 'range': "s0"},
    {'type': "unreserved_port_t", 'low': 1024, 'high': 32767, 'protocol': "udp", 'range': "s0"},
    {'type': "ephemeral_port_t", 'low': 32768, 'high': 60999, 'protocol': "tcp", 'range': "s0"},
    {'type': "ephemeral_port_t", 'low': 32768, 'high': 60999, 'protocol': "udp", 'range': "s0"},
    {'type': "unreserved_port_t", 'low': 61000, 'high': 65535, 'protocol': "tcp", 'range': "s0"},
    {'type': "unreserved_port_t", 'low': 61000, 'high': 65535, 'protocol': "udp", 'range': "s0"},
]

GENERIC_PORT_TYPES = ["port_t", "reserved_port_t", "hi_reserved_port_t",
                      "unreserved_port_t", "ephemeral_port_t"]

# One port out of each range that is only covered by a generic type
UNASSIGNED_PORTS = [80, 777, 12345, 40000, 65000]


class GeneratePortsTests(unittest.TestCase):

    def daemon(self):
        return generate.policy("ledger", generate.DAEMON)

    def test_get_all_ports_skips_generic_types(self):
        "Verify get_all_ports leaves out the types that only label a range"
        ports = generate.get_all_ports()
        for port_type, mls_range in ports.values():
            self.assertNotIn(port_type, GENERIC_PORT_TYPES)
        self.assertEqual(ports[(8080, 8080, "tcp")], ("http_cache_port_t", "s0"))
        self.assertEqual(ports[(53, 53, "udp")], ("dns_port_t", "s0"))

    def test_find_port(self):
        "Verify find_port only returns a type that was assigned to the port"
        pol = self.daemon()
        for port in UNASSIGNED_PORTS:
            self.assertIsNone(pol.find_port(port, "tcp"), "tcp port %d" % port)
            self.assertIsNone(pol.find_port(port, "udp"), "udp port %d" % port)
        self.assertEqual(pol.find_port(8080, "tcp"), ("http_cache_port_t", "s0"))
        self.assertEqual(pol.find_port(53, "udp"), ("dns_port_t", "s0"))

    def test_in_tcp_unassigned_port(self):
        "Verify an unassigned inbound tcp port gets a type of its own"
        for port in UNASSIGNED_PORTS:
            pol = self.daemon()
            pol.set_in_tcp(False, False, False, str(port))
            pol.generate_network_types()
            self.assertTrue(pol.need_in_tcp_type, "port %d" % port)
            self.assertFalse(pol.need_out_tcp_type, "port %d" % port)
            self.assertEqual(pol.found_tcp_ports, [], "port %d" % port)
            self.assertIn("semanage port -a -t ledger_port_t -p tcp %d\n" % port, pol.generate_sh())

    def test_out_tcp_unassigned_port(self):
        "Verify an unassigned outbound tcp port gets a type of its own"
        for port in UNASSIGNED_PORTS:
            pol = self.daemon()
            pol.set_out_tcp(False, str(port))
            pol.generate_network_types()
            self.assertTrue(pol.need_out_tcp_type, "port %d" % port)
            self.assertFalse(pol.need_in_tcp_type, "port %d" % port)
            self.assertEqual(pol.found_tcp_ports, [], "port %d" % port)
            self.assertIn("semanage port -a -t ledger_port_t -p tcp %d\n" % port, pol.generate_sh())

    def test_in_udp_unassigned_port(self):
        "Verify an unassigned inbound udp port gets a type of its own"
        for port in UNASSIGNED_PORTS:
            pol = self.daemon()
            pol.set_in_udp(False, False, False, str(port))
            pol.generate_network_types()
            self.assertTrue(pol.need_udp_type, "port %d" % port)
            self.assertEqual(pol.found_udp_ports, [], "port %d" % port)
            self.assertIn("semanage port -a -t ledger_port_t -p udp %d\n" % port, pol.generate_sh())

    def test_in_tcp_assigned_port(self):
        "Verify a port with a type of its own keeps using that type"
        pol = self.daemon()
        pol.set_in_tcp(False, False, False, "8080")
        pol.generate_network_types()
        self.assertFalse(pol.need_in_tcp_type)
        self.assertFalse(pol.need_out_tcp_type)
        self.assertEqual(len(pol.found_tcp_ports), 1)
        self.assertIn("allow ledger_t http_cache_port_t:tcp_socket name_bind;", pol.found_tcp_ports[0])
        self.assertNotIn("semanage port", pol.generate_sh())

    def network(self, in_tcp, out_tcp):
        "Return the network part of the .te file of a daemon that binds on in_tcp and connects to out_tcp"
        pol = self.daemon()
        pol.set_in_tcp(False, False, False, in_tcp)
        pol.set_out_tcp(False, out_tcp)
        return pol.generate_network_types() + pol.generate_network_rules()

    def test_tcp_own_type_permissions(self):
        """Verify the type of the module only gets the permission of the list
        that has a port without a type: 8080 has one, 777 and 778 have none"""
        bind = "allow ledger_t ledger_port_t:tcp_socket name_bind;"
        connect = "allow ledger_t ledger_port_t:tcp_socket name_connect;"
        for in_tcp, out_tcp, binds, connects in (("777", "", True, False),
                                                 ("", "777", False, True),
                                                 ("777", "8080", True, False),
                                                 ("8080", "777", False, True),
                                                 ("777", "778", True, True)):
            with self.subTest(in_tcp=in_tcp, out_tcp=out_tcp):
                te = self.network(in_tcp, out_tcp)
                self.assertIn("type ledger_port_t;", te)
                self.assertEqual(bind in te, binds)
                self.assertEqual(connect in te, connects)

    def test_tcp_assigned_ports_only(self):
        "Verify ports with a type of their own do not bring the type of the module"
        te = self.network("8080", "8080")
        self.assertNotIn("ledger_port_t", te)
        self.assertIn("allow ledger_t http_cache_port_t:tcp_socket name_bind;", te)
        self.assertIn("allow ledger_t http_cache_port_t:tcp_socket name_connect;", te)


if __name__ == "__main__":
    unittest.main()
