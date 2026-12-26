#!/usr/bin/env python3
"""Generate the real bindings; node address bytes must come back whole."""
import importlib
import os
from pathlib import Path
import shlex
import shutil
import socket
import subprocess
import sys
import sysconfig
import tempfile

# Zero bytes at the start, in the middle, at the end, and nowhere.
CASES = (
    ('10.0.0.1', '255.255.255.255'),
    ('192.168.1.1', '255.255.0.0'),
    ('0.0.0.0', '0.0.0.0'),
    ('fd12:3456:789a:1::42', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'),
    ('::1', 'ffff:ffff:ffff:ffff::'),
)

RUBY_SCRIPT = '''
require "semanage"
handle = Semanage.semanage_handle_create
_, node = Semanage.semanage_node_create(handle)
ARGV.each_slice(2) do |addr, mask|
  proto = addr.include?(":") ? Semanage::SEMANAGE_PROTO_IP6 : Semanage::SEMANAGE_PROTO_IP4
  Semanage.semanage_node_set_addr(handle, node, proto, addr)
  Semanage.semanage_node_set_mask(handle, node, proto, mask)
  [Semanage.semanage_node_get_addr_bytes(handle, node),
   Semanage.semanage_node_get_mask_bytes(handle, node)].each do |rc, value, size|
    puts "#{rc} #{value.unpack1("H*")} #{size}"
  end
end
'''


def packed(text):
    return socket.inet_pton(socket.AF_INET6 if ':' in text else socket.AF_INET, text)


def build(language, component, output, flags):
    library = component / 'src/libsemanage.so.2'
    wrapper = output.with_name(language + '.c')
    subprocess.run(shlex.split(os.environ.get('SWIG', 'swig')) + [
        '-' + language, '-outdir', str(output.parent), '-o', str(wrapper),
        str(component / ('src/semanageswig_%s.i' % language))], check=True)
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) + [
        '-shared', '-fPIC', '-g', '-I' + str(component / 'include'), str(wrapper),
        str(library), '-Wl,-rpath,' + str(library.parent), '-o', str(output)] + flags,
        check=True)


def check_python(component, temp):
    build('python', component, temp / ('_semanage' + sysconfig.get_config_var('EXT_SUFFIX')),
          ['-I' + sysconfig.get_path('include'), '-I' + sysconfig.get_path('platinclude')])
    sys.path.insert(0, str(temp))
    module = importlib.import_module('_semanage')
    handle = module.semanage_handle_create()
    _, node = module.semanage_node_create(handle)
    # A fresh node has no address or mask: an empty value of size 0.
    assert module.semanage_node_get_addr_bytes(handle, node) == [0, b'', 0]
    assert module.semanage_node_get_mask_bytes(handle, node) == [0, b'', 0]
    for addr, mask in CASES:
        proto = module.SEMANAGE_PROTO_IP6 if ':' in addr else module.SEMANAGE_PROTO_IP4
        module.semanage_node_set_proto(node, proto)
        module.semanage_node_set_addr(handle, node, proto, addr)
        module.semanage_node_set_mask(handle, node, proto, mask)
        for text, result in ((addr, module.semanage_node_get_addr_bytes(handle, node)),
                             (mask, module.semanage_node_get_mask_bytes(handle, node))):
            assert result == [0, packed(text), len(packed(text))], (text, result)
        # The text getters must still return NUL-terminated strings.
        assert module.semanage_node_get_addr(handle, node) == [0, addr]
        assert module.semanage_node_get_mask(handle, node) == [0, mask]
    module.semanage_node_free(node)
    module.semanage_handle_destroy(handle)


def check_ruby(ruby, component, temp):
    config = subprocess.check_output([
        ruby, '-e', 'puts RbConfig::CONFIG.values_at("rubyarchhdrdir", "rubyhdrdir")'],
        text=True).splitlines()
    build('ruby', component, temp / 'semanage.so', ['-I' + path for path in config])
    values = [text for case in CASES for text in case]
    results = subprocess.check_output(
        [ruby, '-I', str(temp), '-e', RUBY_SCRIPT] + values, text=True).splitlines()
    expected = ['0 %s %d' % (packed(text).hex(), len(packed(text))) for text in values]
    assert results == expected, results


def main():
    component = Path(__file__).resolve().parents[2]
    with tempfile.TemporaryDirectory(prefix='semanage-node-bytes-') as tmp:
        check_python(component, Path(tmp))
        print('node-bytes: Python passed')
        ruby = shutil.which(os.environ.get('RUBY', 'ruby'))
        if ruby:
            check_ruby(ruby, component, Path(tmp))
        print('node-bytes: Ruby ' + ('passed' if ruby else 'skipped'))


if __name__ == '__main__':
    main()
