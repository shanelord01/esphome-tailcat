#!/usr/bin/env python3
"""Checks that every Tailcat hook in an upstream file is still there (docs/adr/0002).

Reads tools/hooks.txt: each line names an upstream file, how many 'esphome-tailcat' comments it
must have, and any text that must stay in it. Exit 1 on a miss.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MARK = 'esphome-tailcat'


def main():
    bad = []
    for n, line in enumerate((ROOT / 'tools' / 'hooks.txt').read_text().splitlines(), 1):
        line = line.split('#', 1)[0].strip()
        if not line:
            continue
        fields = line.split()
        if len(fields) < 2 or not fields[1].isdigit():
            bad.append(f'tools/hooks.txt line {n}: expected "path count [text...]"')
            continue
        path, count, *texts = fields
        f = ROOT / path
        if not f.is_file():
            bad.append(f'{path}: missing')
            continue
        src = f.read_text(errors='replace')
        have = src.count(MARK)
        if have < int(count):
            bad.append(f'{path}: {have} of {count} hooks')
        elif have > int(count):
            bad.append(f'{path}: {have} hooks, {count} listed. Update tools/hooks.txt')
        bad += [f'{path}: "{t}" is gone' for t in texts if t not in src]
    for b in bad:
        print(b)
    print('Hooks: ' + ('missing, see above' if bad else 'all there'))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
