<!-- Image URLs are absolute on purpose: GitHub resolves relative paths, PyPI does not. -->
![reldoctor: Audit your wheel and sdist before you upload.](https://raw.githubusercontent.com/calasdan-sketch/reldoctor/main/docs/brand/reldoctor-banner.png)

**Upload day is too late to find out your release is broken. reldoctor audits the exact wheel and sdist you are about to upload and checks them against the PyPI and pip rules that most often break a release.**

```bash
pip install reldoctor && python -m build && reldoctor dist/
```

Needs Python 3.9 or newer. Run it in your project folder after building. The last line is the verdict (`PASS` or `FAIL`); the exit code is `0` when clean.

A real run (on reldoctor's own freshly built wheel and sdist; offline, nothing edited):

```
$ reldoctor dist/
INFO  sdist_version            PKG-INFO version 0.1.3

0 error(s), 0 warning(s) — PASS
```

- **Checks what installers get.** It reads the built zip and tarball, not your source tree: versions, metadata, RECORD hashes, entry points, licenses, stray secret-looking files.
- **Catches PyPI rejections early.** Local versions (`+local`), plain `linux_*` wheel tags, missing long-description type, a version that already exists on PyPI (`--pypi`).
- **Offline, stdlib only.** No network unless you pass `--pypi`; no `packaging` or `twine` import.

[![CI](https://github.com/calasdan-sketch/reldoctor/actions/workflows/ci.yml/badge.svg)](https://github.com/calasdan-sketch/reldoctor/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/reldoctor)](https://pypi.org/project/reldoctor/)
![License](https://img.shields.io/badge/license-MIT-blue)
![Python](https://img.shields.io/pypi/pyversions/reldoctor)

---

## What it checks

- **Versions**: PEP 440 canonical form, PyPI-illegal local segments (`+local`), dev releases, wheel/sdist agreement, METADATA vs filename agreement
- **Metadata**: Name/Version vs filename, Summary, Requires-Python, license field or classifier, long description + `Description-Content-Type` (so PyPI renders it instead of dumping raw text)
- **Structure**: exactly one `.dist-info`, `WHEEL` and `RECORD` present, RECORD actually covering the files, every RECORD hash and size matching the file in the wheel (as pip checks on install), supported Metadata-Version
- **Entry points**: `console_scripts` lines that parse (`name = pkg.module:attr`), and for `console_scripts`/`gui_scripts` a static check (no import, no install) that `pkg/module.py` or `pkg/module/__init__.py` is in the wheel and binds `attr` at top level (def, class, assignment or import). Compiled modules, star imports and module `__getattr__` are reported as not statically verifiable
- **Sdist**: top-level root dir, `pyproject.toml`/`setup.py`, `PKG-INFO`, LICENSE/COPYING file
- **Filenames**: wheel names with 5 or 6 dash-separated parts, no plain `linux_*` platform tag (PyPI rejects it; use manylinux/musllinux), project names normalized per PEP 427/625 (`my_pkg-1.0.tar.gz`, warning), and a warning for `.zip` sdists (PyPI only accepts `.tar.gz`)
- **Contents**: secret-looking file names in a wheel or sdist (`.env`, `id_rsa*`, `*.pem`, `*.key`, `.pypirc`, `.netrc`; error, judged by name only, so verify before upload), and in wheels: bytecode (`*.pyc`, `__pycache__/`), a top-level `tests/` or `test/` package, repeated zip entries; any artifact over PyPI's default 100 MB per-file limit
- **Cross-artifact**: version drift between wheel and sdist (by filename); wheel METADATA vs sdist PKG-INFO on Name, Version, Requires-Python and Requires-Dist (fields the sdist lists as `Dynamic` are skipped; an sdist with Metadata-Version below 2.2 can't mark fields static, so the comparison is skipped with an info line)

## Quickstart

```bash
pip install reldoctor
python -m build                 # build your dists
reldoctor dist/                 # audit them
reldoctor dist/ --strict        # warnings fail too (release mode)
reldoctor dist/ --json          # machine-readable
reldoctor dist/ --pypi          # also ask pypi.org if this version is already published
reldoctor --help                # every option, with examples
```

Exit codes: `0` clean (warnings allowed unless `--strict`), `1` findings, `2` usage error.

Offline by default. `--pypi` is the only network call: one GET to `https://pypi.org/pypi/<name>/<version>/json` (10 s timeout). If every file you are about to upload already exists it is an error (PyPI would reject the upload with "File already exists"); if only some of them are on PyPI (an earlier upload stopped half way) it is a warning naming the missing files; if PyPI can't be reached it is a warning saying the check was not done, never a pass.

### Release workflow

```yaml
- run: pip install build reldoctor twine
- run: python -m build
- run: reldoctor dist/ --strict
- run: twine check dist/*        # README rendering
- run: twine upload dist/*
```

## Limits up front

- **It does not render your README.** reldoctor only checks that a long description and `Description-Content-Type` are present. Pair it with `twine check`, which does the rendering check.
- Inspects artifacts, not sources: it reads the zips and tarballs, so what it checks is what installers get.
- Secret-looking files are judged by file name only. It does not read file contents for secrets, so verify before upload.
- The entry-point check is static (no import, no install). Compiled modules, star imports and module `__getattr__` are reported as not statically verifiable.
- Any valid PEP 440 spelling is accepted (`1.0.0-rc.1`, `v1.0`, `1.0.0RC1`) and compared in its canonical form; filenames and METADATA that spell one version differently do not count as a mismatch.
- `--pypi` looks the version up on pypi.org. PyPI also refuses to re-upload a file name it has ever held, including deleted releases, and reldoctor cannot see that.
- It checks a fixed list of known problems. A PASS means none of those were found, not that PyPI or pip will accept the release.
- Info-level findings (like the sdist version it found) never affect the exit code.
- Pure stdlib: no `packaging`, no `twine` import.

## Docs and links

- [Changelog](https://github.com/calasdan-sketch/reldoctor/blob/main/CHANGELOG.md)
- [Report an issue](https://github.com/calasdan-sketch/reldoctor/issues)
- License: MIT ([LICENSE](https://github.com/calasdan-sketch/reldoctor/blob/main/LICENSE))

Made by Calas Automations (CAL-us). Need help? Call Cara 431-244-9026.
