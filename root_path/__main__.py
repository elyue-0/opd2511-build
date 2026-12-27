"""Inspect the original 26C5035r recovery root, then correlate the pinned ArmVirt runs."""
import argparse
import json
from pathlib import Path
import struct
import subprocess

from . import graph, replay, volume


def inspect(restore_cache, compare_caches=None, captures=replay.CHAIN, image=volume.IMAGE, details=False):
    caches = graph.cache_sets(restore_cache, compare_caches)
    with volume.open_tree(image) as (tree, metadata):
        analysis = graph.closure(tree, caches, details=details)
    results = {key: replay.capture(captures, key, metadata, analysis["decmpfs_files"])
               for key in ("native19", "scaled24")}
    return dict(build="26C5035r", volume=metadata, cache_sizes={k: len(v) for k, v in caches.items()},
                **analysis, runs=results, physical_handoff="HOLD", boot_demonstrated=False,
                scope="Offline path resolution and primary CMS verification, no revocation check. "
                      "Missing external metadata stays unresolved. No guest trust or runtime loading inferred.")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--restore-cache", type=Path, required=True, help="original 141-22079-021.dmg.trustcache")
    cli.add_argument("--compare-caches", type=Path, help="optional pinned customer cache directory")
    cli.add_argument("--captures", type=Path, default=replay.CHAIN, help="directory with saved test-* captures")
    cli.add_argument("--image", type=Path, default=volume.IMAGE, help="reviewed plain recovery .apfs file")
    cli.add_argument("--details", action="store_true", help="include executable metadata and dependency edges")
    try:
        result = inspect(**vars(cli.parse_args()))
    except (OSError, ValueError, ImportError, KeyError, struct.error, subprocess.SubprocessError) as exc:
        cli.error(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
