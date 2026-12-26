#!/usr/bin/env python3
"""Generate the real bindings; strings read from module records stay with the record."""
import argparse
import importlib
import os
from pathlib import Path
import shlex
import subprocess
import sys
import sysconfig
import tempfile

# getter -> (record type, setter suffix, value); modules.h: "Caller should not free"
BORROWED = {
    'semanage_module_info_get_name': ('info', 'set_name', 'regression-module'),
    'semanage_module_info_get_lang_ext': ('info', 'set_lang_ext', 'cil'),
    'semanage_module_key_get_name': ('key', 'set_name', 'regression-module'),
}
# A getter whose result is allocated for the caller: the wrapper must still free it.
OWNED = 'semanage_context_to_string'


def wrapper_body(source, api):
    start = source.index('_wrap_' + api + '(')
    return source[start:source.index('\n}\n', start)]


def exercise(case):
    semanage = importlib.import_module('semanage')
    record, setter, value = BORROWED[case]
    prefix = 'semanage_module_' + record + '_'
    handle = semanage.semanage_handle_create()
    assert handle
    for _ in range(100):
        status, item = getattr(semanage, prefix + 'create')(handle)
        assert status == 0
        assert getattr(semanage, prefix + setter)(handle, item, value) == 0
        # A wrapper that frees the record's string returns garbage the next time.
        for _ in range(3):
            status, result = getattr(semanage, case)(handle, item)
            assert status == 0 and result == value, result
        # modules.h asks for this; it frees the strings the getters handed out.
        assert getattr(semanage, prefix + 'destroy')(handle, item) == 0
    semanage.semanage_handle_destroy(handle)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--library', type=Path)
    parser.add_argument('--case', choices=tuple(BORROWED))
    args = parser.parse_args()
    if args.case:
        exercise(args.case)
        return

    component = Path(__file__).resolve().parents[2]
    library = (args.library or component / 'src/libsemanage.so.2').resolve()
    assert library.is_file(), library
    with tempfile.TemporaryDirectory(prefix='semanage-strings-') as tmp:
        temp = Path(tmp)
        wrapper = temp / 'wrapper.c'
        # Inspect both bindings: an allocator may not notice the second free.
        for language in ('ruby', 'python'):
            subprocess.run(shlex.split(os.environ.get('SWIG', 'swig')) + [
                '-' + language, '-I' + str(component / 'include'),
                '-I' + str(component / 'src'), '-outdir', tmp, '-o', str(wrapper),
                str(component / 'src' / ('semanageswig_' + language + '.i'))], check=True)
            source = wrapper.read_text()
            for api in BORROWED:
                assert 'free(' not in wrapper_body(source, api), \
                    language + ': ' + api + ' must not free the record\'s string'
            assert 'free(*arg' in wrapper_body(source, OWNED), \
                language + ': ' + OWNED + ' must free the caller\'s string'
        output = temp / ('_semanage' + sysconfig.get_config_var('EXT_SUFFIX'))
        subprocess.run(shlex.split(os.environ.get('CC', 'cc')) + [
            '-shared', '-fPIC', '-O2', '-g', '-I' + sysconfig.get_path('include'),
            '-I' + str(component / 'include'), str(wrapper), str(library),
            '-Wl,-rpath,' + str(library.parent), '-o', str(output)], check=True)
        # Make freed memory unmistakable where the C library supports it.
        env = dict(os.environ, PYTHONPATH=tmp, MALLOC_PERTURB_='85')
        for case in BORROWED:
            subprocess.run([sys.executable, str(Path(__file__).resolve()), '--case', case],
                           env=env, cwd=tmp, check=True, timeout=30)
        print('module-strings: 3 getters, 900 calls passed')


if __name__ == '__main__':
    main()
