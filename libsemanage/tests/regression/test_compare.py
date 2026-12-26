#!/usr/bin/env python3
"""Generate the real bindings; comparing records must return the order, not raise."""
import importlib
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import sysconfig
import tempfile


def exercise(module):
    handle = module.semanage_handle_create()

    def name(record, field='name'):
        setter = getattr(module, 'semanage_%s_set_%s' % (record, field))
        return lambda rec, n: setter(handle, rec, 'name%d' % n)

    def ibendport(rec, n):
        module.semanage_ibendport_set_ibdev_name(handle, rec, 'mlx4_0')
        module.semanage_ibendport_set_port(rec, n)

    def node(rec, n):
        proto = module.SEMANAGE_PROTO_IP4
        module.semanage_node_set_proto(rec, proto)
        module.semanage_node_set_addr(handle, rec, proto, '10.0.0.%d' % n)
        module.semanage_node_set_mask(handle, rec, proto, '255.255.255.255')

    # A setter fills in what its record type is ordered by, from the number.
    records = {
        'bool': name('bool'),
        'user': name('user'),
        'seuser': name('seuser'),
        'iface': name('iface'),
        'fcontext': name('fcontext', 'expr'),
        'port': module.semanage_port_set_port,
        'ibpkey': module.semanage_ibpkey_set_pkey,
        'ibendport': ibendport,
        'node': node,
    }
    found = {api for api in dir(module) if re.search('_compare2?$', api)}
    assert found == {'semanage_%s_compare%s' % (record, suffix)
                     for record in records for suffix in ('', '2')}, found

    for record, setter in records.items():
        def api(suffix):
            return getattr(module, 'semanage_%s_%s' % (record, suffix))

        recs, keys = [], []
        for n in (1, 2):
            recs.append(api('create')(handle)[1])
            setter(recs[-1], n)
            keys.append(api('key_extract')(handle, recs[-1])[1])
        for compare, others in (api('compare'), keys), (api('compare2'), recs):
            assert compare(recs[0], others[1]) < 0, record
            assert compare(recs[0], others[0]) == 0, record
            assert compare(recs[1], others[0]) > 0, record
        for rec, key in zip(recs, keys):
            api('key_free')(key)
            api('free')(rec)

    # Functions that do report failure with a negative result keep raising.
    try:
        module.semanage_node_key_create(handle, 'invalid', 'invalid',
                                        module.SEMANAGE_PROTO_IP4)
    except OSError:
        pass
    else:
        raise AssertionError('semanage_node_key_create did not raise')
    module.semanage_handle_destroy(handle)


def main():
    component = Path(__file__).resolve().parents[2]
    library = component / 'src/libsemanage.so.2'
    assert library.is_file(), library
    with tempfile.TemporaryDirectory(prefix='semanage-compare-') as tmp:
        temp = Path(tmp)
        # The module built below takes the tracked semanageswig_python_exception.i,
        # so run the generator as well: its output must not wrap the comparators.
        (temp / 'src').mkdir()
        (temp / 'include').symlink_to(component / 'include')
        generated = subprocess.run(
            ['bash', '-e', str(component / 'src/exception.sh')], cwd=temp / 'src',
            check=True, stdout=subprocess.PIPE, text=True).stdout
        assert '%exception semanage_port_create ' in generated
        assert not re.search(r'%exception \w+_compare2? ', generated)

        wrapper = temp / 'wrapper.c'
        subprocess.run(shlex.split(os.environ.get('SWIG', 'swig')) + [
            '-python', '-I' + str(component / 'include'),
            '-I' + str(component / 'src'), '-outdir', tmp, '-o', str(wrapper),
            str(component / 'src/semanageswig_python.i')], check=True)
        output = temp / ('_semanage' + sysconfig.get_config_var('EXT_SUFFIX'))
        subprocess.run(shlex.split(os.environ.get('CC', 'cc')) + [
            '-shared', '-fPIC', '-O2', '-g', '-I' + sysconfig.get_path('include'),
            '-I' + str(component / 'include'), str(wrapper), str(library),
            '-Wl,-rpath,' + str(library.parent), '-o', str(output)], check=True)
        sys.path.insert(0, tmp)
        exercise(importlib.import_module('_semanage'))
        print('compare: 18 functions passed')


if __name__ == '__main__':
    main()
