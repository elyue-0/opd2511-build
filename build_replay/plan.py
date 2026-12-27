"""Predict this repository's Apple job selection for a local commit range. Never contacts GitHub."""
import argparse
import ast
import json
import os
import subprocess

from build_replay.catalog import ROOT, JOBS, LOGGER

WORKFLOW = '.github/workflows/opd2511-xnu.yml'
BASE_DIRS = ('b35/', 'b36/', 'b37/', 'b39/', 'b40/', 'b40-intel/', 'b41/', 'b42/')
BASE_HANDLERS = {'m1/cache.py', 'm1/provider.py'}


def git(*args):
    env = dict(os.environ, GIT_ALLOW_PROTOCOL='', GIT_NO_LAZY_FETCH='1', GIT_NO_REPLACE_OBJECTS='1')
    return subprocess.check_output(['git', *args], cwd=ROOT, env=env)


def commit(ref):
    return git('rev-parse', '--verify', '--end-of-options', ref + '^{commit}').decode().strip()


def delta(before, after):
    output = git('diff', '--name-only', '--no-ext-diff', '--no-renames', '-z', before, after)
    return {name.decode() for name in output.split(b'\0') if name}


def selector(source, name):
    node, = [n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef) and n.name == name]
    return ast.dump(node)


def verify_rules(after):
    # A changed workflow or selection function needs a fresh review. Read Git
    # blobs as data only. No script from the requested commits is executed.
    reference = JOBS[LOGGER][0]
    if git('show', after + ':' + WORKFLOW) != git('show', reference + ':' + WORKFLOW):
        raise ValueError('workflow changed since the audited Apple job')
    for path, name in [('m1/diagnostic.py', 'requested'), ('m1/link.py', 'main')]:
        def body(rev):
            return selector(git('show', rev + ':' + path), name)
        if body(reference) != body(after):
            raise ValueError('job selection changed in ' + path)


def diagnostic(path):
    return path == 'm1/diagnostic.py' or path.startswith('m1/entry_log/')


def selection(changed, last, single_commit, dispatch=False):
    push_path = any(p == WORKFLOW or p.startswith(('m1/', 'peripherals/')) for p in changed)
    selected = dispatch or push_path
    only_board = bool(changed) and all(p.startswith('peripherals/') for p in changed)
    link = selected and (dispatch or not (only_board and single_commit))
    logger = link and not dispatch and any(map(diagnostic, last))
    warnings = []
    if any(map(diagnostic, changed)) and not logger:
        warnings.append('entry logger inputs changed but this event omits the diagnostic link')
    if any(p.startswith(BASE_DIRS) for p in changed) and not link:
        warnings.append('base inputs changed outside the kernel push filter')
    if changed & BASE_HANDLERS:
        warnings.append('review the v2 cache namespace for seal or provider changes')
    return dict(apple_job=selected, collection=link, standalone_if_classic=link,
                entrylog_if_classic_and_standalone_pass=logger,
                base_tree_key_changes=any(p.startswith(BASE_DIRS) for p in changed),
                warnings=warnings)


def plan(before, after, dispatch):
    after = commit(after)
    parent = commit(after + '^')
    before = commit(before) if before else parent
    verify_rules(after)
    changed, last = delta(before, after), delta(parent, after)
    selection_data = selection(changed, last, before == parent, dispatch)
    frozen = delta(JOBS[LOGGER][0], after)
    base = sorted(p for p in frozen if p.startswith(BASE_DIRS))
    seal = sorted(frozen & BASE_HANDLERS)
    return dict(before=before, after=after, event='workflow_dispatch' if dispatch else 'push',
                files_changed=len(changed), changed_base_files_since_logger=base,
                changed_handlers_since_logger=seal,
                base_sources_match_52109868284=not base and not seal,
                remote_cache_available=None, **selection_data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--before', help='previous branch tip, default is the parent of --after')
    parser.add_argument('--after', default='HEAD', help='committed revision, default HEAD')
    parser.add_argument('--dispatch', action='store_true', help='model an explicit workflow_dispatch')
    parser.add_argument('--require-entrylog', action='store_true', help='exit 2 when the logger would be omitted')
    args = parser.parse_args()
    result = plan(args.before, args.after, args.dispatch)
    print(json.dumps(result, indent=2, sort_keys=True))
    if args.require_entrylog and not result['entrylog_if_classic_and_standalone_pass']:
        raise SystemExit(2)


if __name__ == '__main__':
    main()
