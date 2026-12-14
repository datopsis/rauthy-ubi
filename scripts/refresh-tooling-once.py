"""One-off Actions resolver; never used by release builds."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parent))
from artifact_download import download
import rustsec

root = Path(os.environ['RUNNER_TEMP']) / 'auditable-refresh'
root.mkdir()
pins = json.loads(Path('artifacts/locks/amd64.json').read_text())
for name in ('rust', 'cargo-auditable'):
    item = pins['downloads'][name]
    download(item['url'], root / item['filename'], sha256=item['sha256'], size=item.get('size'))
compiler = root / 'compiler'
compiler.mkdir()
subprocess.run(['tar', '-xf', str(root / pins['downloads']['rust']['filename']), '-C', str(compiler), '--strip-components=1'], check=True)
subprocess.run(['bash', str(compiler / 'install.sh'), '--prefix=' + str(root / 'toolchain'), '--without=rust-docs', '--disable-ldconfig'], check=True)
env = dict(os.environ, PATH=str(root / 'toolchain/bin') + ':' + os.environ['PATH'])
subprocess.run(['rustc', '--version'], env=env, check=True)
crate = root / 'crate'
crate.mkdir()
with tarfile.open(root / pins['downloads']['cargo-auditable']['filename']) as archive:
    original = archive.extractfile('cargo-auditable-0.7.8/Cargo.lock').read()
assert hashlib.sha256(original).hexdigest() == pins['downloads']['cargo-auditable']['cargo_lock_sha256']
subprocess.run(['tar', '-xf', str(root / pins['downloads']['cargo-auditable']['filename']), '-C', str(crate), '--strip-components=1'], check=True)
output = Path('tooling-refresh')
output.mkdir()
(output / 'publisher.Cargo.lock').write_bytes(original)
for name, version in [('serde_json', '1.0.157'), ('rustix', '1.1.6')]:
    subprocess.run(['cargo', 'update', '--manifest-path', str(crate / 'Cargo.toml'), '-p', name, '--precise', version], env=env, check=True)
new_lock = (crate / 'Cargo.lock').read_bytes()
(output / 'Cargo.lock').write_bytes(new_lock)
subprocess.run(['cargo', 'metadata', '--locked', '--format-version', '1', '--manifest-path', str(crate / 'Cargo.toml')], env=env, check=True, stdout=(output / 'metadata.json').open('w'))
tool_pin = json.loads(Path('artifacts/cargo-audit.lock.json').read_text())['archives']['amd64']
download(tool_pin['url'], root / 'audit.tgz', sha256=tool_pin['sha256'])
with tarfile.open(root / 'audit.tgz') as archive:
    member, = [m for m in archive.getmembers() if m.isfile() and m.name.endswith('/cargo-audit')]
    audit = root / 'cargo-audit'
    audit.write_bytes(archive.extractfile(member).read())
    audit.chmod(0o755)
db = root / 'advisory-db'
subprocess.run(['git', 'clone', '--depth', '1', 'https://github.com/RustSec/advisory-db.git', str(db)], check=True)
commit = subprocess.check_output(['git', '-C', str(db), 'rev-parse', 'HEAD'], text=True).strip()
report = rustsec.audit(audit, (output / 'Cargo.lock').resolve(), db, (output / 'audit.json').resolve())
rows = rustsec.findings(report)
before = {p['name']: p for p in tomllib.loads(original.decode())['package']}
after = {p['name']: p for p in tomllib.loads(new_lock.decode())['package']}
changes = [(name, before.get(name, {}).get('version'), after.get(name, {}).get('version')) for name in sorted(before.keys() | after.keys()) if before.get(name) != after.get(name)]
summary = dict(cargo_lock_sha256=hashlib.sha256(new_lock).hexdigest(), database_commit=commit, changes=changes,
               findings=[{k: r[k] for k in ('id', 'name', 'version', 'patched')} for r in rows])
(output / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
print(json.dumps(summary, indent=2))
raise SystemExit(int(any(r['patched'] for r in rows)))
