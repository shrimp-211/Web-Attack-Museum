#!/usr/bin/env python3
"""Read-only audit of legacy lab inventory, live routes and optional Docker state."""
import argparse
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from merge_backends import INVENTORY, NETWORK, check_inventory, check_live, load, restricted


def check_docker():
    # Do not inspect environment variables, logs or credentials. Include stopped
    # containers, since an old restart policy can bring them back later.
    out = subprocess.run(['docker', 'ps', '-a', '--format', '{{.Names}}|{{.Image}}|{{.Networks}}'],
                         capture_output=True, text=True, check=True, timeout=10)
    for line in out.stdout.splitlines():
        name, image, networks = line.split('|')
        if restricted(name, {'image': image}) or NETWORK in networks.split(','):
            raise ValueError('existing lab container or network attachment; review manually')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, default=HERE.parents[1] / 'config' / 'dyn_backends.json')
    parser.add_argument('--docker', action='store_true', help='also check docker ps -a (read only)')
    args = parser.parse_args()
    try:
        inventory = load(INVENTORY)
        check_inventory(inventory)
        check_live(load(args.config), inventory)
        if args.docker:
            check_docker()
    except (ValueError, TypeError, OSError, subprocess.SubprocessError) as exc:
        print(f'audit failed: {exc}', file=sys.stderr)
        return 1
    print('Disabled lab inventory and config verified; Docker ' + ('checked' if args.docker else 'not checked'))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
