"""Build release ZIPs using the checksum-pinned previous layout and current source."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
CONFIG = json.loads((ROOT / '.github/release.json').read_text(encoding='utf-8'))
VERSION = CONFIG['version']


def digest(data):
    return hashlib.sha256(data).hexdigest()


def validate_config():
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', VERSION):
        raise ValueError('Invalid release version')
    if CONFIG['tag'].lower() != 'v' + VERSION or (ROOT / 'VERSION').read_text().strip() != VERSION:
        raise ValueError('Release version mismatch')
    if len({asset['name'] for asset in CONFIG['assets']}) != len(CONFIG['assets']):
        raise ValueError('Duplicate asset names')
    for path, marker in CONFIG.get('version_markers', {}).items():
        if marker.replace('{version}', VERSION) not in (ROOT / path).read_text(encoding='utf-8-sig').splitlines():
            raise ValueError('Source version mismatch: ' + path)
    for path in CONFIG.get('unchanged_paths', []):
        previous = subprocess.check_output(['git', 'show', CONFIG['previous_tag'] + ':' + path], cwd=ROOT)
        if previous != (ROOT / path).read_bytes():
            raise ValueError('Non-script component changed: ' + path)


def build_package(asset, previous, output):
    if digest(previous.read_bytes()) != asset['sha256']:
        raise ValueError('Previous release checksum mismatch')
    with zipfile.ZipFile(previous) as archive:
        entries = archive.infolist()
        # Older Windows ZIP tools wrote backslashes as path separators.
        # Normalize first, then reject traversal, absolute paths and collisions.
        names = [entry.filename.replace('\\', '/') for entry in entries]
        if len({name.casefold() for name in names}) != len(names) or len(entries) > 500 or sum(e.file_size for e in entries) > 100_000_000:
            raise ValueError('Unexpected previous archive inventory')
        for entry, normalized in zip(entries, names):
            name = PurePosixPath(normalized)
            if (not name.parts or name.is_absolute() or '..' in name.parts
                    or ':' in name.parts[0] or stat.S_ISLNK(entry.external_attr >> 16)):
                raise ValueError('Unsupported archive path: ' + entry.filename)
        contents = {normalized: archive.read(entry) for entry, normalized in zip(entries, names)
                    if not entry.is_dir() and not normalized.endswith('/')}
        print('Previous package files:', *sorted(contents), sep='\n  ')
    updated = {}
    for source, aliases in asset['sources'].items():
        matches = [name for name in contents if PurePosixPath(name).name.casefold() in [alias.casefold() for alias in aliases]]
        if not matches and source.endswith('.pdf'):
            matches = [name for name in contents if name.lower().endswith('.pdf')]
        if not matches or (len(matches) != 1 and not source.endswith('.env.example')):
            raise ValueError('Cannot uniquely identify package component: ' + source)
        data = (ROOT / source).read_bytes()
        if source.endswith('.pdf'):
            subprocess.run(['pdfinfo', str(ROOT / source)], check=True, stdout=subprocess.DEVNULL)
        for name in matches:
            contents[name] = updated[name] = data
    # Update existing README and license; do not silently retain old executable or configuration files.
    for name in list(contents):
        basename = PurePosixPath(name).name
        if basename.lower() == 'readme.md':
            contents[name] = updated[name] = (ROOT / asset.get('readme', 'README.md')).read_bytes()
        elif basename.lower() in ('license', 'license.txt'):
            contents[name] = updated[name] = (ROOT / 'LICENSE').read_bytes()
        elif name == '.gitignore':
            contents[name] = updated[name] = (ROOT / '.gitignore').read_bytes()
        elif name not in updated and PurePosixPath(name).suffix.lower() not in (
                '.md', '.txt', '.pdf', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp', '.ico'):
            raise ValueError('Unexpected unreviewed package file: ' + name)
    for name, data in {'VERSION': (VERSION + '\n').encode(),
                       'RELEASE_NOTES.md': (ROOT / '.github/release-notes.md').read_bytes(),
                       'LICENSE': (ROOT / 'LICENSE').read_bytes()}.items():
        if name in contents and name not in updated and name != 'LICENSE':
            raise ValueError('Conflicting package metadata: ' + name)
        contents[name] = updated[name] = data
    target = output / asset['name']
    with zipfile.ZipFile(target, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in sorted(contents.items()):
            entry = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = (0o100755 if name.endswith('.sh') else 0o100644) << 16
            archive.writestr(entry, data)
    with zipfile.ZipFile(target) as archive:
        if archive.testzip() is not None or set(archive.namelist()) != set(contents):
            raise ValueError('Incomplete release archive')
        if any(archive.read(name) != data for name, data in contents.items()):
            raise ValueError('Release archive content mismatch')
        if archive.read('VERSION').decode().strip() != VERSION:
            raise ValueError('Package version mismatch')
    print('Verified package:', target.name, 'SHA256:', digest(target.read_bytes()))
    return target


def main():
    validate_config()
    output = Path(sys.argv[1]).resolve()
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='previous-release-') as directory:
        command = ['gh', 'release', 'download', CONFIG['previous_tag'], '--repo',
                   os.environ['GITHUB_REPOSITORY'], '--dir', directory]
        for asset in CONFIG['assets']:
            command += ['--pattern', asset['previous']]
        subprocess.run(command, check=True, timeout=120)
        targets = [build_package(asset, Path(directory) / asset['previous'], output) for asset in CONFIG['assets']]
    (output / 'SHA256SUMS').write_text(''.join(digest(path.read_bytes()) + '  ' + path.name + '\n' for path in targets), encoding='ascii')
    (output / 'release-notes.md').write_bytes((ROOT / '.github/release-notes.md').read_bytes())
    (output / 'release.json').write_bytes((ROOT / '.github/release.json').read_bytes())


if __name__ == '__main__':
    main()
