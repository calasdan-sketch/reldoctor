# Changelog

## 0.1.2 - 2026-11-27

- Fix: the sdist LICENSE check matched the word "license" anywhere in a path, so a project or module with "license" in its name always passed. It now looks for a LICENSE, LICENCE, COPYING or UNLICENSE file by name.
- Fix: entry-point names that start with a digit, and entry points with extras (`name = pkg:main [extra]`), were reported as unparseable.
- Fix: an entry-point target defined inside a top-level `if`/`try`/`with` block, or by tuple assignment, was reported as missing.
- README: softened the tagline and added limits (canonical PEP 440 only, PyPI filename reuse, a PASS is not an acceptance guarantee).

## 0.1.1 - 2026-11-27

- `python -m reldoctor` now works.
- The dist folder defaults to `dist`; if it is missing the message says how to build it.
- Odd file names no longer crash the report on a legacy console encoding.
