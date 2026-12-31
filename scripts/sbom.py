#!/usr/bin/env python3
"""Writes a CycloneDX 1.5 SBOM of GRT Sentry for one target: the Rust crates compiled into it and the rule files it packs.

    python3 scripts/sbom.py --target x86_64-unknown-linux-gnu -o grt-sentry-linux.cdx.json

The same tree gives the same file: no timestamp unless SOURCE_DATE_EPOCH is set, and a serial number made from the content.
"""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import subprocess
import uuid

ROOT = pathlib.Path(__file__).resolve().parent.parent
CRATE = ROOT / 'src-tauri'


def crates(target):
    """Name, version and licence of every crate the program links on `target`, from cargo tree."""
    out = subprocess.run(
        ['cargo', 'tree', '-p', 'grt-sentry', '--target', target, '-e', 'normal', '--prefix', 'none', '-f', '{p}\t{l}'],
        cwd=CRATE, check=True, capture_output=True, text=True).stdout
    found = {}
    for line in out.splitlines():
        head, _, licence = line.partition('\t')
        parts = head.split()
        if len(parts) < 2 or not parts[1].startswith('v'):
            continue
        local = len(parts) > 2 and parts[2].startswith('(/')
        found[(parts[0], parts[1][1:])] = (licence.strip(), local)
    return found


def checksums():
    """Registry checksums from Cargo.lock, by name and version."""
    sums = {}
    package = {}
    for line in (CRATE / 'Cargo.lock').read_text().splitlines() + ['[[package]]']:
        if line == '[[package]]':
            if 'checksum' in package:
                sums[(package['name'], package['version'])] = package['checksum']
            package = {}
        elif ' = ' in line:
            key, _, value = line.partition(' = ')
            package[key] = value.strip('"')
    return sums


def rules_component(path):
    """One rule file packed into the binary, by its hash."""
    return {
        'type': 'data',
        'bom-ref': f'rules:{path.name}',
        'group': 'rules',
        'name': path.name,
        'version': hashlib.sha256(path.read_bytes()).hexdigest()[:12],
        'hashes': [{'alg': 'SHA-256', 'content': hashlib.sha256(path.read_bytes()).hexdigest()}],
        'licenses': [{'license': {'id': 'MIT'}}],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--target', required=True)
    ap.add_argument('-o', '--output', required=True)
    args = ap.parse_args()

    version = json.loads((CRATE / 'tauri.conf.json').read_text())['version']
    sums = checksums()
    components = []
    for (name, ver), (licence, local) in sorted(crates(args.target).items()):
        if local:
            continue
        c = {'type': 'library', 'bom-ref': f'pkg:cargo/{name}@{ver}', 'name': name, 'version': ver, 'purl': f'pkg:cargo/{name}@{ver}'}
        if licence:
            c['licenses'] = [{'expression': licence.replace('/', ' OR ')}]
        if (name, ver) in sums:
            c['hashes'] = [{'alg': 'SHA-256', 'content': sums[(name, ver)]}]
        components.append(c)
    rules = CRATE / 'rules'
    components += [rules_component(p) for p in sorted([*rules.glob('*.yar'), rules / 'logs.rules'])]

    bom = {
        'bomFormat': 'CycloneDX',
        'specVersion': '1.5',
        'version': 1,
        'metadata': {
            'component': {'type': 'application', 'bom-ref': 'grt-sentry', 'name': 'GRT Sentry', 'version': version, 'licenses': [{'license': {'id': 'MIT'}}]},
            'properties': [{'name': 'grt:target', 'value': args.target}],
        },
        'components': components,
    }
    epoch = os.environ.get('SOURCE_DATE_EPOCH')
    if epoch:
        bom['metadata']['timestamp'] = datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    body = json.dumps(bom, sort_keys=True, ensure_ascii=False)
    bom['serialNumber'] = f'urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, hashlib.sha256(body.encode()).hexdigest())}'
    pathlib.Path(args.output).write_text(json.dumps(bom, indent=1, sort_keys=True, ensure_ascii=False) + '\n')
    print(f'{args.output}: {len(components)} components')


if __name__ == '__main__':
    main()
