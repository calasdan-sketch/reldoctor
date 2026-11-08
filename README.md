# reldoctor

**Upload day is too late to find out your release is broken.** Audit built artifacts — the exact wheel and sdist you're about to upload — the way PyPI and pip will read them:

- **Versions**: PEP 440 canonical form, PyPI-illegal local segments (`+local`), dev releases, wheel/sdist agreement, METADATA vs filename agreement
- **Metadata**: Name/Version vs filename, Summary, Requires-Python, license field or classifier, long description + `Description-Content-Type` (so PyPI renders it instead of dumping raw text)
- **Structure**: exactly one `.dist-info`, `WHEEL` and `RECORD` present, RECORD actually covering the files, every RECORD hash and size matching the file in the wheel (as pip checks on install), supported Metadata-Version
- **Entry points**: `console_scripts` lines that parse (`name = pkg.module:attr`), and for `console_scripts`/`gui_scripts` a static check (no import, no install) that `pkg/module.py` or `pkg/module/__init__.py` is in the wheel and binds `attr` at top level (def, class, assignment or import). Compiled modules, star imports and module `__getattr__` are reported as not statically verifiable
- **Sdist**: top-level root dir, `pyproject.toml`/`setup.py`, `PKG-INFO`, LICENSE/COPYING file
- **Filenames**: wheel names with 5 or 6 dash-separated parts, no plain `linux_*` platform tag (PyPI rejects it; use manylinux/musllinux), project names normalized per PEP 427/625 (`my_pkg-1.0.tar.gz`, warning), and a warning for `.zip` sdists (PyPI only accepts `.tar.gz`)
- **Contents**: secret-looking file names in a wheel or sdist (`.env`, `id_rsa*`, `*.pem`, `*.key`, `.pypirc`, `.netrc`; error, judged by name only, so verify before upload), and in wheels: bytecode (`*.pyc`, `__pycache__/`), a top-level `tests/` or `test/` package, repeated zip entries; any artifact over PyPI's default 100 MB per-file limit
- **Cross-artifact**: version drift between wheel and sdist (by filename); wheel METADATA vs sdist PKG-INFO on Name, Version, Requires-Python and Requires-Dist (fields the sdist lists as `Dynamic` are skipped; an sdist with Metadata-Version below 2.2 can't mark fields static, so the comparison is skipped with an info line)

## Install

```bash
pip install reldoctor
```

## Usage

```bash
python -m build                 # build your dists
reldoctor dist/                 # audit them
reldoctor dist/ --strict        # warnings fail too (release mode)
reldoctor dist/ --json          # machine-readable
reldoctor dist/ --pypi          # also ask pypi.org if this version is already published
```

Offline by default. `--pypi` is the only network call: one GET to `https://pypi.org/pypi/<name>/<version>/json` (10 s timeout). If the version exists it is an error (PyPI would reject the upload with "File already exists"); if PyPI can't be reached it is a warning saying the check was not done, never a pass.

```
WARN  missing_sdist            no sdist built; PyPI encourages shipping one
WARN  no_content_type          long description present but no Description-Content-Type...

0 error(s), 2 warning(s) — PASS
```

Exit codes: `0` clean (warnings allowed unless `--strict`), `1` findings, `2` usage error.

## Release workflow

```yaml
- run: pip install build reldoctor twine
- run: python -m build
- run: reldoctor dist/ --strict
- run: twine check dist/*        # README rendering
- run: twine upload dist/*
```

## Notes

- Inspects artifacts, not sources — `reldoctor` reads the zips and tarballs, so what it checks is what installers get.
- Pure stdlib: no `packaging`, no `twine` import.
- **Pair with `twine check`.** reldoctor does not render your README; it only checks that a long description and `Description-Content-Type` are present. `twine check` does the rendering check.
- Info-level findings (like the sdist version it found) never affect the exit code.

## License

MIT-style: use it, ship it, no warranty.
