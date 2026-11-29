#!/usr/bin/env python3
"""Read-only byte recheck of retained inert-fixture runs, not production verification.

Usage: recheck-artifacts-v2.py [--output FILE] /explicit/results.json [...]
No passed/installedApprovedTree/runtimePass fields are trusted. Signatures are
checked against retained operator keys; expired historical trust is not renewed.
This supplements, rather than replaces, policy/audit/network acceptance checks.
"""
import argparse
import base64
import hashlib
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tarfile

MAX_FILE = 64 * 1024 * 1024
MAX_EXPANDED = 512 * 1024 * 1024
MAX_ENTRIES = 100000
HEX = re.compile(r"[a-f0-9]{64}\Z")
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]*\Z")
ENV = {k: v for k, v in os.environ.items() if k not in ("NODE_OPTIONS", "NODE_PATH")}
NODE_SNAPSHOT = "console.log(require(process.argv[1]).BUILD_ID)"
NODE_SIGNATURE = r'''
const fs=require('node:fs'),crypto=require('node:crypto');
const envelope=JSON.parse(fs.readFileSync(process.argv[1],'utf8'));
const trust=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));
function canonical(v){if(Array.isArray(v))return '['+v.map(canonical).join(',')+']';if(v&&typeof v==='object')return '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canonical(v[k])).join(',')+'}';return JSON.stringify(v);}
if(!trust.signers||!Object.hasOwn(trust.signers,envelope.signerId))process.exit(1);
const signer=trust.signers[envelope.signerId];if(signer.status!=='active')process.exit(1);
const key=crypto.createPublicKey(signer.publicKey);if(key.asymmetricKeyType!=='ed25519')process.exit(1);
const {signature,...payload}=envelope;
if(!crypto.verify(null,Buffer.from(canonical(payload)),key,Buffer.from(signature,'base64')))process.exit(1);
console.log('signature-verified');
'''

class Refused(Exception):
    def __init__(self, code, detail=None):
        self.code, self.detail = code, detail
        super().__init__(code)


def refuse(code, detail=None):
    raise Refused(code, detail)


def directory(file):
    try:
        mode = file.lstat().st_mode
    except FileNotFoundError:
        refuse('DIRECTORY_MISSING', str(file))
    if not stat.S_ISDIR(mode):
        refuse('UNSAFE_DIRECTORY', str(file))


def regular(file, maximum=MAX_FILE):
    """O_NOFOLLOW plus fstat; never follow an artifact/file symlink or FIFO."""
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    try:
        if not stat.S_ISREG(file.lstat().st_mode):
            refuse('UNSAFE_FILE', str(file))
        fd = os.open(file, flags)
    except FileNotFoundError:
        refuse('FILE_MISSING', str(file))
    except OSError:
        refuse('UNSAFE_FILE', str(file))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
            refuse('UNSAFE_FILE', str(file))
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > maximum:
                refuse('FILE_SIZE_LIMIT', str(file))
            chunks.append(chunk)
        return b''.join(chunks)
    finally:
        os.close(fd)


def no_duplicates(items):
    result = {}
    for key, value in items:
        if key in result:
            refuse('DUPLICATE_JSON_KEY')
        result[key] = value
    return result


def document(file, include_bytes=False):
    try:
        raw = regular(file, 16 * 1024 * 1024)
        parsed = json.loads(raw.decode('utf-8'), object_pairs_hook=no_duplicates)
        return (parsed, raw) if include_bytes else parsed
    except (ValueError, UnicodeError):
        refuse('INVALID_JSON', str(file))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def node(script, *args):
    try:
        result = subprocess.run(['node', '-e', script, *map(str, args)], env=ENV,
                                capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired):
        refuse('NODE_CHECK_UNAVAILABLE')
    return result.returncode, result.stdout.strip()


def snapshot_build(workroot, expected):
    directory(workroot)
    directory(workroot / 'scanner')
    directory(workroot / 'scanner/src')
    regular(workroot / 'scanner/src/artifact.js')
    code, actual = node(NODE_SNAPSHOT, workroot / 'scanner/src/artifact.js')
    if code or not HEX.fullmatch(str(expected)) or actual != expected:
        refuse('SOURCE_SNAPSHOT_MISMATCH')
    return actual


def location_name(value):
    if not isinstance(value, str) or '\\' in value:
        refuse('UNSAFE_DEPENDENCY_LOCATION')
    parts, names, index = value.split('/'), [], 0
    while index < len(parts):
        if parts[index] != 'node_modules' or index + 1 >= len(parts):
            refuse('UNSAFE_DEPENDENCY_LOCATION', value)
        index += 1
        if parts[index].startswith('@'):
            if not NAME.fullmatch(parts[index][1:]) or index + 1 >= len(parts) or not NAME.fullmatch(parts[index + 1]):
                refuse('UNSAFE_DEPENDENCY_LOCATION', value)
            names.append(parts[index] + '/' + parts[index + 1]); index += 2
        else:
            if not NAME.fullmatch(parts[index]):
                refuse('UNSAFE_DEPENDENCY_LOCATION', value)
            names.append(parts[index]); index += 1
    if not names:
        refuse('UNSAFE_DEPENDENCY_LOCATION', value)
    return names[-1]


def integrity(bytes_, sri):
    sizes = {'sha1': 20, 'sha256': 32, 'sha384': 48, 'sha512': 64}
    entries = []
    if not isinstance(sri, str) or not sri.split():
        refuse('INVALID_ARCHIVE_INTEGRITY')
    for token in sri.split():
        match = re.fullmatch(r'(sha1|sha256|sha384|sha512)-([A-Za-z0-9+/]+={0,2})', token)
        if not match:
            refuse('INVALID_ARCHIVE_INTEGRITY')
        try:
            expected = base64.b64decode(match[2] + '=' * (-len(match[2]) % 4), validate=True)
        except ValueError:
            refuse('INVALID_ARCHIVE_INTEGRITY')
        if len(expected) != sizes[match[1]] or base64.b64encode(expected).decode().rstrip('=') != match[2].rstrip('='):
            refuse('INVALID_ARCHIVE_INTEGRITY')
        entries.append((match[1], expected))
    strongest = max(sizes[algorithm] for algorithm, _ in entries)
    if not any(hashlib.new(algorithm, bytes_).digest() == expected
               for algorithm, expected in entries if sizes[algorithm] == strongest):
        refuse('ARCHIVE_INTEGRITY_MISMATCH')


def archive_files(file):
    """Hash regular members without extracting or executing them."""
    expected, seen, expanded = {}, set(), 0
    try:
        with tarfile.open(file, 'r:gz') as archive:
            for count, entry in enumerate(archive, 1):
                if count > MAX_ENTRIES:
                    refuse('ARCHIVE_ENTRY_LIMIT')
                name = entry.name.rstrip('/')
                parts = name.split('/')
                if (not name or parts[0] != 'package' or any(p in ('', '.', '..') for p in parts)
                        or any('\\' in p or ':' in p or re.search(r'[\x00-\x1f\x7f]', p) for p in parts)
                        or name in seen or entry.pax_headers):
                    refuse('UNSAFE_ARCHIVE_ENTRY', entry.name)
                seen.add(name)
                if entry.type == tarfile.DIRTYPE:
                    continue
                if entry.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or len(parts) == 1 or 'node_modules' in parts[1:]:
                    refuse('UNSAFE_ARCHIVE_ENTRY', entry.name)
                expanded += entry.size
                if entry.size < 0 or expanded > MAX_EXPANDED:
                    refuse('ARCHIVE_EXPANSION_LIMIT')
                handle = archive.extractfile(entry)
                if handle is None:
                    refuse('UNSAFE_ARCHIVE_ENTRY', entry.name)
                sha, actual = hashlib.sha256(), 0
                with handle:
                    while True:
                        chunk = handle.read(65536)
                        if not chunk:
                            break
                        actual += len(chunk); sha.update(chunk)
                if actual != entry.size:
                    refuse('ARCHIVE_SIZE_MISMATCH', entry.name)
                expected['/'.join(parts[1:])] = sha.hexdigest()
    except (tarfile.TarError, OSError, EOFError):
        refuse('INVALID_ARCHIVE')
    if 'package.json' not in expected:
        refuse('ARCHIVE_PACKAGE_MANIFEST_MISSING')
    return expected


def installed_files(modules):
    directory(modules)
    files = {}
    pending = [(modules, 'node_modules')]
    while pending:
        current, prefix = pending.pop()
        with os.scandir(current) as entries:
            items = list(entries)
        for item in items:
            relative = prefix + '/' + item.name
            if item.is_symlink():
                refuse('UNSAFE_INSTALLED_ENTRY', relative)
            if item.is_dir(follow_symlinks=False):
                pending.append((pathlib.Path(item.path), relative))
            elif item.is_file(follow_symlinks=False):
                # Only the root-generated receipt is excluded. Every nested
                # same-named file remains part of the exact artifact inventory.
                if relative != 'node_modules/.pkgxray-install.json':
                    files[relative] = digest(regular(pathlib.Path(item.path), MAX_EXPANDED))
            else:
                refuse('UNSAFE_INSTALLED_ENTRY', relative)
    return files


def positive(work, build):
    directory(work / 'bundle'); directory(work / 'bundle/archives')
    manifest_file = work / 'bundle/manifest.json'
    envelope = document(manifest_file)
    trust_file = work / 'operator/trust.json'
    document(trust_file)
    code, text = node(NODE_SIGNATURE, manifest_file, trust_file)
    if code or text != 'signature-verified':
        refuse('MANIFEST_SIGNATURE_INVALID')
    body = envelope.get('body', {})
    if envelope.get('format') != 'pkgxray-npm-bundle-v1' or body.get('schemaVersion') != 1 or body.get('scannerBuildId') != build:
        refuse('SIGNED_MANIFEST_INVALID')
    for name, field in [('package.json', 'manifestSha256'), ('package-lock.json', 'lockfileSha256')]:
        if digest(regular(work / 'project' / name)) != body.get(field):
            refuse('PROJECT_INPUT_MISMATCH', name)
    lock = document(work / 'project/package-lock.json')
    dependencies = body.get('dependencies')
    if not isinstance(dependencies, list) or not dependencies or len(dependencies) > 1000:
        refuse('SIGNED_DEPENDENCY_SET_MISMATCH')
    locations = [d.get('location') for d in dependencies]
    if len(set(locations)) != len(locations) or set(locations) != set(lock.get('packages', {})) - {''}:
        refuse('SIGNED_DEPENDENCY_SET_MISMATCH')
    expected, archives = {}, []
    for dependency in dependencies:
        location = dependency['location']
        if location_name(location) != dependency.get('name'):
            refuse('SIGNED_DEPENDENCY_SET_MISMATCH', location)
        locked = lock['packages'][location]
        if any(locked.get(field) != dependency.get(field) for field in ('version', 'resolved', 'integrity')):
            refuse('ARCHIVE_LOCK_MISMATCH', location)
        sha = dependency.get('archiveSha256', '')
        if not HEX.fullmatch(sha):
            refuse('INVALID_ARCHIVE_DIGEST', location)
        archive = work / 'bundle/archives' / (sha + '.tgz')
        bytes_ = regular(archive)
        if digest(bytes_) != sha:
            refuse('ARCHIVE_DIGEST_MISMATCH', location)
        integrity(bytes_, dependency.get('integrity'))
        members = archive_files(archive)
        for name, member_sha in members.items():
            full = location + '/' + name
            if full in expected:
                refuse('OVERLAPPING_ARCHIVE_FILES', full)
            expected[full] = member_sha
        archives.append({'location': location, 'archiveSha256': sha, 'regularFiles': len(members)})
    actual = installed_files(work / 'project/node_modules')
    missing, extra = sorted(set(expected) - set(actual)), sorted(set(actual) - set(expected))
    if missing:
        refuse('MISSING_INSTALLED_FILE', missing[0])
    if extra:
        refuse('UNEXPECTED_INSTALLED_FILE', extra[0])
    altered = sorted(name for name in expected if expected[name] != actual[name])
    if altered:
        refuse('INSTALLED_FILE_DIGEST_MISMATCH', altered[0])
    receipt = document(work / 'project/node_modules/.pkgxray-install.json')
    if receipt.get('lifecycleScripts') != 'disabled' or receipt.get('skipped') != [] or receipt.get('scannerBuildId') != build:
        refuse('INSTALL_RECEIPT_MISMATCH')
    if set(receipt.get('installed', [])) != set(locations):
        refuse('INSTALL_RECEIPT_MISMATCH')
    return {'reason': 'ARTIFACT_BYTES_VERIFIED', 'manifestFileSha256': digest(regular(manifest_file)),
            'archives': archives, 'archivesChecked': len(archives), 'regularFilesChecked': len(expected)}


def previous(work):
    modules = work / 'project/node_modules'; directory(modules)
    if sorted(item.name for item in modules.iterdir()) != ['PREVIOUS']:
        refuse('PREVIOUS_INSTALL_CHANGED')
    if regular(modules / 'PREVIOUS') != b'previous install sentinel\n':
        refuse('PREVIOUS_INSTALL_CHANGED')
    return {'reason': 'PREVIOUS_INSTALL_VERIFIED', 'archivesChecked': 0, 'regularFilesChecked': 1}


def check_reports(paths):
    rows, snapshots, errors = [], [], []
    for supplied in paths:
        report_file = pathlib.Path(supplied).absolute()
        try:
            report, report_bytes = document(report_file, include_bytes=True)
            workroot = pathlib.Path(report['workRoot'])
            if not workroot.is_absolute() or not isinstance(report.get('rows'), list) or not report['rows']:
                refuse('INVALID_RUN_REPORT')
            build = snapshot_build(workroot, report.get('sourceBuildId'))
            snapshots.append({'report': str(report_file), 'reportSha256': digest(report_bytes), 'sourceBuildId': build, 'passed': True})
            seen = set()
            for row in report['rows']:
                case_id = row.get('id')
                if not isinstance(case_id, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', case_id) or case_id in seen:
                    refuse('INVALID_CASE_ID')
                seen.add(case_id)
                result = {'report': str(report_file), 'id': case_id, 'expectedTree': row.get('expected', {}).get('installedTree')}
                try:
                    work = workroot / case_id; directory(work); directory(work / 'project')
                    if result['expectedTree'] == 'approved-bytes':
                        result.update(positive(work, build))
                    elif result['expectedTree'] == 'previous-install-unchanged':
                        result.update(previous(work))
                    else:
                        refuse('UNKNOWN_FILESYSTEM_EXPECTATION')
                    result['passed'] = True
                except Refused as error:
                    result.update({'passed': False, 'reason': error.code, 'detail': error.detail})
                except (OSError, ValueError, KeyError, TypeError, AttributeError):
                    result.update({'passed': False, 'reason': 'INVALID_FIXTURE_ARTIFACT'})
                result['skipped'] = False
                rows.append(result)
        except Refused as error:
            errors.append({'report': str(report_file), 'reason': error.code, 'detail': error.detail})
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            errors.append({'report': str(report_file), 'reason': 'INVALID_RUN_REPORT'})
    passed = sum(row['passed'] for row in rows)
    positive_rows = [row for row in rows if row['expectedTree'] == 'approved-bytes']
    previous_rows = [row for row in rows if row['expectedTree'] == 'previous-install-unchanged']
    return {'schemaVersion': 2, 'scope': 'Retained inert-fixture archive/installed-byte verification; no production trust/policy reauthorization or network/audit replacement.',
            'ready': bool(rows) and passed == len(rows) and not errors,
            'passed': passed, 'total': len(rows), 'skipped': 0,
            'positiveInstalledCases': {'passed': sum(row['passed'] for row in positive_rows), 'total': len(positive_rows)},
            'previousInstallCases': {'passed': sum(row['passed'] for row in previous_rows), 'total': len(previous_rows)},
            'archivesChecked': sum(row.get('archivesChecked', 0) for row in rows),
            'regularFilesChecked': sum(row.get('regularFilesChecked', 0) for row in rows),
            'sourceSnapshots': snapshots, 'inputErrors': errors, 'rows': rows}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=pathlib.Path)
    parser.add_argument('results', nargs='+', type=pathlib.Path)
    args = parser.parse_args(argv)
    report = check_reports(args.results)
    text = json.dumps(report, indent=2) + '\n'
    if args.output:
        if args.output.exists():
            parser.error('Refusing to overwrite prior evidence; choose a new output path')
        with args.output.open('x', encoding='utf-8') as handle:
            handle.write(text)
        print(json.dumps({key: value for key, value in report.items() if key not in ('rows', 'sourceSnapshots')}))
    else:
        sys.stdout.write(text)
    return 0 if report['ready'] else 1


if __name__ == '__main__':
    sys.exit(main())
