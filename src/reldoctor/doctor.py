"""Release-readiness checks over built artifacts (wheel + sdist).

Everything here inspects what will actually be uploaded — the artifact, not
the source tree — so findings reflect what installers and PyPI will see.
"""

from __future__ import annotations

import ast
import base64
import csv
import email.message
import email.parser
import hashlib
import json
import os
import re
import tarfile
import urllib.error
import zipfile
from collections import Counter
from dataclasses import dataclass
from typing import List, Optional
from urllib.request import urlopen

# PEP 440 (appendix B): every spelling a build backend or a human may write.
PEP440 = re.compile(
    r"^\s*v?(?:(?P<epoch>[0-9]+)!)?(?P<release>[0-9]+(?:\.[0-9]+)*)"
    r"(?P<pre>[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>[0-9]+)?)?"
    r"(?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?))?"
    r"(?P<dev>[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>[0-9]+)?)?"
    r"(?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?\s*$",
    re.IGNORECASE,
)
_PRE_SPELLING = {
    "alpha": "a",
    "a": "a",
    "beta": "b",
    "b": "b",
    "c": "rc",
    "rc": "rc",
    "pre": "rc",
    "preview": "rc",
}


def canonical_version(version: str) -> Optional[str]:
    """Canonical PEP 440 form of any valid spelling, or None if it is not PEP 440."""
    m = PEP440.match(version or "")
    if not m:
        return None
    out = f"{int(m['epoch'])}!" if m["epoch"] else ""
    out += ".".join(str(int(x)) for x in m["release"].split("."))
    if m["pre"]:
        out += _PRE_SPELLING[m["pre_l"].lower()] + str(int(m["pre_n"] or 0))
    if m["post"]:
        out += ".post" + str(int(m["post_n1"] or m["post_n2"] or 0))
    if m["dev"]:
        out += ".dev" + str(int(m["dev_n"] or 0))
    if m["local"]:
        out += "+" + re.sub(r"[-_.]+", ".", m["local"].lower())
    return out


# name = module[:attr] [extras]. The name may be any text without "=" (it may
# start with a digit); extras are deprecated but still valid.
ENTRY_POINT = re.compile(
    r"^[^\s=\[][^=]*?\s*=\s*[A-Za-z_][\w.]*\s*(:\s*[A-Za-z_][\w.]*)?\s*(\[[^\]]*\])?$"
)
LICENSE_FILE = re.compile(r"^(LICEN[CS]E|COPYING|UNLICENSE)([-_.].*)?$", re.IGNORECASE)


@dataclass(frozen=True)
class Finding:
    severity: str  # error | warn | info
    code: str
    message: str

    def as_dict(self):
        return {"severity": self.severity, "code": self.code, "message": self.message}


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_metadata(text: str) -> email.message.Message:
    """Parse RFC822-style metadata into a Message (keeps repeated headers such
    as Classifier listable via get_all — a plain dict would lose them)."""
    return email.parser.Parser().parsestr(text)


MAX_UPLOAD_BYTES = 100 * 1024 * 1024  # PyPI's default per-file upload limit
SECRET_NAMES = (".env", ".pypirc", ".netrc")
SECRET_SUFFIXES = (".pem", ".key")


def content_hygiene(names: List[str], wheel: bool) -> List[Finding]:
    """Files that shouldn't ship: secret-looking names; in wheels also bytecode, top-level tests, duplicates."""
    out: List[Finding] = []
    secrets = [
        n
        for n in names
        if n.rsplit("/", 1)[-1] in SECRET_NAMES
        or n.rsplit("/", 1)[-1].startswith("id_rsa")
        or n.endswith(SECRET_SUFFIXES)
    ]
    if secrets:
        out.append(
            Finding(
                "error",
                "secret_like_file",
                f"file name looks like a secret — verify before upload: {', '.join(secrets)}",
            )
        )
    if not wheel:
        return out
    pyc = [n for n in names if n.endswith(".pyc") or "__pycache__/" in n]
    if pyc:
        out.append(
            Finding(
                "warn", "pyc_in_wheel", f"{len(pyc)} bytecode file(s) in the wheel (e.g. {pyc[0]})"
            )
        )
    tests = sorted(
        {n.split("/", 1)[0] for n in names if n.split("/", 1)[0] in ("tests", "test") and "/" in n}
    )
    if tests:
        out.append(
            Finding(
                "warn",
                "toplevel_tests",
                f"top-level {', '.join(t + '/' for t in tests)} in the wheel installs a package named "
                f"{tests[0]!r} into site-packages",
            )
        )
    dupes = sorted(n for n, k in Counter(names).items() if k > 1)
    if dupes:
        out.append(Finding("error", "duplicate_entry", f"repeated zip entries: {', '.join(dupes)}"))
    return out


def record_hash_problems(
    zf: zipfile.ZipFile, record_path: str, record_lines: List[str]
) -> List[str]:
    """Files whose RECORD hash or size doesn't match the zip member.

    Only RECORD itself (and its .jws/.p7s signatures) may be listed without a hash.
    """
    names = set(zf.namelist())
    unhashed_ok = {record_path, record_path + ".jws", record_path + ".p7s"}
    bad: List[str] = []
    for row in csv.reader(record_lines):
        if not row or row[0] in unhashed_ok:
            continue
        member = row[0]
        hash_field = row[1] if len(row) > 1 else ""
        size_field = row[2] if len(row) > 2 else ""
        algo, _, expected = hash_field.partition("=")
        if member not in names or not expected or algo not in hashlib.algorithms_guaranteed:
            bad.append(member)
            continue
        data = zf.read(member)
        actual = base64.urlsafe_b64encode(hashlib.new(algo, data).digest()).rstrip(b"=").decode()
        if actual != expected or (size_field and size_field != str(len(data))):
            bad.append(member)
    return bad


def filename_name(name: str) -> str:
    """Project name as PEP 427/625 filenames spell it: lowercase, runs of -_. become _."""
    return re.sub(r"[-_.]+", "_", name).lower()


def check_wheel_filename(fname: str) -> List[Finding]:
    out: List[Finding] = []
    parts = fname[: -len(".whl")].split("-")
    if len(parts) not in (5, 6):
        return [
            Finding(
                "error",
                "bad_wheel_filename",
                f"{fname}: expected name-version[-build]-python-abi-platform.whl",
            )
        ]
    if any(t.startswith("linux_") for t in parts[-1].split(".")):
        out.append(
            Finding(
                "error",
                "linux_platform_tag",
                f"{fname}: PyPI rejects plain linux_* platform tags; use manylinux/musllinux",
            )
        )
    if parts[0] != filename_name(parts[0]):
        out.append(
            Finding(
                "warn",
                "non_normalized_filename",
                f"{fname}: name should be {filename_name(parts[0])!r} (PEP 427)",
            )
        )
    return out


def check_wheel(path: str) -> List[Finding]:
    out: List[Finding] = []
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        return [Finding("error", "wheel_corrupt", f"{os.path.basename(path)} is not a valid zip")]
    with zf:
        names = zf.namelist()
        dist_infos = [n for n in names if n.endswith(".dist-info/METADATA")]
        if len(dist_infos) != 1:
            return [
                Finding(
                    "error",
                    "wheel_no_dist_info",
                    f"{os.path.basename(path)}: expected exactly one .dist-info/METADATA",
                )
            ]
        meta_path = dist_infos[0]
        dist_dir = meta_path.rsplit("/", 1)[0]
        meta = parse_metadata(zf.read(meta_path).decode("utf-8", "replace"))
        out.extend(content_hygiene(names, wheel=True))

        fname = os.path.basename(path)
        parts = fname.split("-")
        file_proj, file_ver = parts[0], parts[1] if len(parts) > 1 else ""
        out.extend(check_wheel_filename(fname))

        name, version = meta.get("Name", ""), meta.get("Version", "")
        if normalize(name) != normalize(file_proj.replace("_", "-")):
            out.append(
                Finding(
                    "error",
                    "name_mismatch",
                    f"METADATA Name {name!r} != filename project {file_proj!r}",
                )
            )
        canon = canonical_version(version)
        if (canon or version) != (canonical_version(file_ver) or file_ver):
            out.append(
                Finding(
                    "error",
                    "version_mismatch",
                    f"METADATA Version {version!r} != filename version {file_ver!r}",
                )
            )
        if canon is None:
            out.append(
                Finding("error", "version_not_pep440", f"Version {version!r} is not PEP 440")
            )
        if "+" in (canon or version or ""):
            out.append(
                Finding(
                    "error",
                    "local_version",
                    f"Version {version!r} has a local segment; PyPI rejects it",
                )
            )
        if ".dev" in (canon or version or ""):
            out.append(Finding("warn", "dev_version", f"Version {version!r} is a dev release"))
        if not meta.get("Summary"):
            out.append(Finding("warn", "no_summary", "METADATA has no Summary"))
        if not meta.get("Requires-Python"):
            out.append(Finding("warn", "no_requires_python", "METADATA has no Requires-Python"))
        if not meta.get("License") and not any(k.startswith("License") for k in meta):
            if not any("License" in c for c in meta.get_all("Classifier", [])):
                out.append(
                    Finding(
                        "warn", "no_license_metadata", "no License field or License :: classifier"
                    )
                )
        if not any(k.startswith("Description") or k == "Description-Content-Type" for k in meta):
            body = zf.read(meta_path).decode("utf-8", "replace")
            if body.count("\n\n") == 0:
                out.append(
                    Finding("warn", "no_long_description", "METADATA has no long description body")
                )
        if not meta.get("Description-Content-Type") and "\n\n" in zf.read(meta_path).decode(
            "utf-8", "replace"
        ):
            out.append(
                Finding(
                    "warn",
                    "no_content_type",
                    "long description present but no Description-Content-Type; PyPI may render it as plain text",
                )
            )

        md_ver = meta.get("Metadata-Version", "")
        try:
            if tuple(int(x) for x in md_ver.split(".")[:2]) < (2, 1):
                out.append(
                    Finding(
                        "warn",
                        "old_metadata_version",
                        f"Metadata-Version {md_ver} is old; use >= 2.1",
                    )
                )
        except ValueError:
            out.append(
                Finding("error", "bad_metadata_version", f"unparseable Metadata-Version {md_ver!r}")
            )

        if f"{dist_dir}/WHEEL" not in names:
            out.append(Finding("error", "no_wheel_file", f"{dist_dir}/WHEEL missing"))
        else:
            wheel_meta = parse_metadata(zf.read(f"{dist_dir}/WHEEL").decode("utf-8", "replace"))
            if not wheel_meta.get("Wheel-Version"):
                out.append(Finding("error", "wheel_no_version", "WHEEL file lacks Wheel-Version"))
        if f"{dist_dir}/RECORD" not in names:
            out.append(Finding("error", "no_record", f"{dist_dir}/RECORD missing"))
        else:
            record_lines = [
                line
                for line in zf.read(f"{dist_dir}/RECORD").decode("utf-8", "replace").splitlines()
                if line.strip()
            ]
            listed = {line.split(",", 1)[0] for line in record_lines}
            missing = [n for n in names if n not in listed and not n.endswith("/")]
            if missing:
                out.append(
                    Finding(
                        "warn",
                        "record_incomplete",
                        f"{len(missing)} file(s) absent from RECORD (e.g. {missing[0]})",
                    )
                )
            bad = record_hash_problems(zf, f"{dist_dir}/RECORD", record_lines)
            if bad:
                out.append(
                    Finding(
                        "error",
                        "record_hash_mismatch",
                        f"{len(bad)} file(s) don't match their RECORD hash/size (e.g. {bad[0]}); "
                        "pip verifies these on install",
                    )
                )

        ep_path = f"{dist_dir}/entry_points.txt"
        if ep_path in names:
            ep_text = zf.read(ep_path).decode("utf-8", "replace")
            section = None
            for line in ep_text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("[") and line.endswith("]"):
                    section = line[1:-1]
                    continue
                if "=" not in line or not ENTRY_POINT.match(line):
                    out.append(
                        Finding("error", "bad_entry_point", f"unparseable entry point: {line!r}")
                    )
                elif section in ("console_scripts", "gui_scripts"):
                    out.extend(check_entry_target(zf, names, line))
    return out


def _target_names(target: ast.expr) -> set:
    if isinstance(target, ast.Name):
        return {target.id}
    if isinstance(target, (ast.Tuple, ast.List)):
        return set().union(*(_target_names(t) for t in target.elts)) if target.elts else set()
    if isinstance(target, ast.Starred):
        return _target_names(target.value)
    return set()


def _top_level_names(tree: ast.Module) -> set:
    return _bound_in(tree.body)


def _bound_in(body: list) -> set:
    """Names bound at module level, including inside top-level if/try/with/for/while blocks."""
    bound = set()
    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(node.name)
        elif isinstance(
            node, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try)
        ):
            for field in ("body", "orelse", "finalbody"):
                bound |= _bound_in(getattr(node, field, []))
            for handler in getattr(node, "handlers", []):
                bound |= _bound_in(handler.body)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                bound |= _target_names(t)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            bound.add(node.target.id)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            bound.update((a.asname or a.name).split(".")[0] for a in node.names)
    return bound


def check_entry_target(zf: zipfile.ZipFile, names: List[str], line: str) -> List[Finding]:
    """Static smoke test: does ``pkg.mod:attr`` exist in the wheel? (No import, no install.)"""
    target = re.sub(r"\s*\[[^\]]*\]$", "", line.split("=", 1)[1].strip())
    module, _, attr = (part.strip() for part in target.partition(":"))
    base = module.replace(".", "/")
    source = next((n for n in (f"{base}.py", f"{base}/__init__.py") if n in names), None)
    if source is None:
        if any(n.startswith(base + ".") and n.endswith((".so", ".pyd")) for n in names):
            return [
                Finding(
                    "info",
                    "entry_point_unverified",
                    f"{target}: compiled extension module, not statically verifiable",
                )
            ]
        return [
            Finding(
                "error",
                "entry_point_missing_module",
                f"{target}: neither {base}.py nor {base}/__init__.py is in the wheel",
            )
        ]
    if not attr:
        return []
    try:
        tree = ast.parse(zf.read(source))
    except SyntaxError as e:
        return [
            Finding(
                "error", "entry_point_missing_attr", f"{target}: {source} does not parse ({e.msg})"
            )
        ]
    bound = _top_level_names(tree)
    if "*" in bound or "__getattr__" in bound:
        return [
            Finding(
                "info",
                "entry_point_unverified",
                f"{target}: {source} uses a star import or __getattr__, not statically verifiable",
            )
        ]
    if attr.split(".")[0] not in bound:
        return [
            Finding(
                "error",
                "entry_point_missing_attr",
                f"{target}: {source} has no top-level {attr.split('.')[0]!r}",
            )
        ]
    return []


def check_sdist(path: str) -> List[Finding]:
    out: List[Finding] = []
    fname = os.path.basename(path)
    name, _, version = fname[: -len(".tar.gz")].rpartition("-")
    if name and name != filename_name(name):
        out.append(
            Finding(
                "warn",
                "non_normalized_filename",
                f"{fname}: should be {filename_name(name)}-{version}.tar.gz (PEP 625)",
            )
        )
    try:
        tf = tarfile.open(path, "r:*")
    except tarfile.TarError:
        return [
            Finding("error", "sdist_corrupt", f"{os.path.basename(path)} is not a valid tarball")
        ]
    with tf:
        members = tf.getnames()
        out.extend(content_hygiene(members, wheel=False))
        top = {m.split("/", 1)[0] for m in members}
        if len(top) != 1:
            out.append(
                Finding(
                    "error", "sdist_no_root", "sdist should contain exactly one top-level directory"
                )
            )
        root = sorted(top)[0] if top else ""
        has_build_file = any(
            m == f"{root}/pyproject.toml" or m == f"{root}/setup.py" for m in members
        )
        if not has_build_file:
            out.append(
                Finding(
                    "error",
                    "sdist_no_build_config",
                    "sdist contains neither pyproject.toml nor setup.py",
                )
            )
        pkg_info = next((m for m in members if m == f"{root}/PKG-INFO"), None)
        if not pkg_info:
            out.append(Finding("error", "sdist_no_pkg_info", "sdist lacks PKG-INFO"))
        else:
            meta = parse_metadata(tf.extractfile(pkg_info).read().decode("utf-8", "replace"))
            if not meta.get("Version"):
                out.append(Finding("error", "sdist_no_version", "PKG-INFO has no Version"))
            out.append(Finding("info", "sdist_version", f"PKG-INFO version {meta.get('Version')}"))
        if not any(LICENSE_FILE.match(m.rsplit("/", 1)[-1]) for m in members):
            out.append(
                Finding("warn", "sdist_no_license_file", "no LICENSE/COPYING file in the sdist")
            )
    return out


def check_pypi(name: str, version: str, local_files: Optional[List[str]] = None) -> Finding:
    """Ask PyPI whether ``name==version`` is already published (one GET, 10 s timeout).

    If PyPI already holds only some of ``local_files`` (an earlier upload died half way),
    that is a warning, not an error: twine --skip-existing can finish the release.
    """
    url = f"https://pypi.org/pypi/{normalize(name)}/{canonical_version(version) or version}/json"
    try:
        with urlopen(url, timeout=10) as resp:
            body = resp.read()
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return Finding("info", "pypi_version_free", f"{name} {version} is not on PyPI yet")
        return Finding(
            "warn", "pypi_unreachable", f"PyPI check failed (HTTP {e.code}); not verified"
        )
    except (urllib.error.URLError, OSError) as e:
        return Finding("warn", "pypi_unreachable", f"PyPI check failed ({e}); not verified")
    try:
        uploaded = {u["filename"] for u in json.loads(body).get("urls", [])}
    except (ValueError, TypeError, KeyError, AttributeError):
        uploaded = set()
    missing = sorted(f for f in (local_files or []) if f not in uploaded)
    if uploaded and missing:
        return Finding(
            "warn",
            "pypi_partial_upload",
            f"{name} {version} is on PyPI but these files are not: {', '.join(missing)}; "
            "upload only those (twine upload --skip-existing)",
        )
    return Finding(
        "error",
        "version_exists",
        f"{name} {version} is already on PyPI; PyPI will reject upload: File already exists",
    )


def read_metadata(path: str) -> Optional[email.message.Message]:
    """Wheel METADATA or sdist PKG-INFO, or None if unreadable (other checks report why)."""
    try:
        if path.endswith(".whl"):
            with zipfile.ZipFile(path) as zf:
                metas = [n for n in zf.namelist() if n.endswith(".dist-info/METADATA")]
                return (
                    parse_metadata(zf.read(metas[0]).decode("utf-8", "replace"))
                    if len(metas) == 1
                    else None
                )
        with tarfile.open(path, "r:*") as tf:
            top = tf.getnames()[0].split("/", 1)[0]
            f = tf.extractfile(f"{top}/PKG-INFO")
            return parse_metadata(f.read().decode("utf-8", "replace")) if f else None
    except (zipfile.BadZipFile, tarfile.TarError, KeyError, IndexError, OSError):
        return None


def check_metadata_agreement(wheel: str, sdist: str) -> List[Finding]:
    """Wheel METADATA vs sdist PKG-INFO on Name, Version, Requires-Python, Requires-Dist."""
    wmeta, smeta = read_metadata(wheel), read_metadata(sdist)
    if wmeta is None or smeta is None:
        return []
    md_ver = smeta.get("Metadata-Version", "")
    try:
        old = tuple(int(x) for x in md_ver.split(".")[:2]) < (2, 2)
    except ValueError:
        old = True
    if old:
        return [
            Finding(
                "info",
                "metadata_drift_skipped",
                f"sdist Metadata-Version {md_ver} < 2.2 can't mark fields static, so they may "
                "legitimately differ from the wheel; wheel/sdist metadata not compared",
            )
        ]
    dynamic = {d.strip().lower() for d in smeta.get_all("Dynamic", [])}
    fields = {
        "Name": lambda m: normalize(m.get("Name", "")),
        "Version": lambda m: m.get("Version", ""),
        "Requires-Python": lambda m: m.get("Requires-Python", ""),
        "Requires-Dist": lambda m: sorted(set(m.get_all("Requires-Dist", []))),
    }
    out: List[Finding] = []
    for field, get in fields.items():
        if field.lower() not in dynamic and get(wmeta) != get(smeta):
            out.append(
                Finding(
                    "error",
                    "metadata_drift",
                    f"{field} differs: wheel {get(wmeta)!r} vs sdist {get(smeta)!r}",
                )
            )
    return out


def diagnose_dist_dir(dist_dir: str, pypi: bool = False) -> List[Finding]:
    """Diagnose every artifact in a dist directory, plus cross-artifact checks.

    ``pypi=True`` adds one network call (see :func:`check_pypi`); off by default.
    """
    wheels = sorted(f for f in os.listdir(dist_dir) if f.endswith(".whl"))
    sdists = sorted(f for f in os.listdir(dist_dir) if f.endswith(".tar.gz"))
    out: List[Finding] = [
        Finding("warn", "zip_sdist", f"{z}: PyPI only accepts .tar.gz sdists")
        for z in sorted(f for f in os.listdir(dist_dir) if f.endswith(".zip"))
    ]
    if not wheels and not sdists:
        return out + [Finding("error", "no_artifacts", f"no .whl or .tar.gz files in {dist_dir}")]
    if not wheels:
        out.append(
            Finding("warn", "missing_wheel", "no wheel built; pip will fall back to the sdist")
        )
    if not sdists:
        out.append(Finding("warn", "missing_sdist", "no sdist built; PyPI encourages shipping one"))

    for f in wheels + sdists:
        size = os.path.getsize(os.path.join(dist_dir, f))
        if size > MAX_UPLOAD_BYTES:
            out.append(
                Finding(
                    "warn",
                    "artifact_large",
                    f"{f} is {size / 1024 / 1024:.0f} MB; PyPI's default per-file limit is 100 MB",
                )
            )

    versions = set()
    for w in wheels:
        out.extend(check_wheel(os.path.join(dist_dir, w)))
        parts = w.split("-")
        if len(parts) > 1:
            versions.add(canonical_version(parts[1]) or parts[1])
    for s in sdists:
        out.extend(check_sdist(os.path.join(dist_dir, s)))
        # <name>-<version>.tar.gz
        m = re.match(r"^.+-(\d[^-]*)\.tar\.gz$", s)
        if m:
            versions.add(canonical_version(m.group(1)) or m.group(1))
    if len(versions) > 1:
        out.append(
            Finding("error", "version_drift", f"artifacts disagree on version: {sorted(versions)}")
        )
    if len(sdists) == 1:
        for w in wheels:
            out.extend(
                check_metadata_agreement(
                    os.path.join(dist_dir, w), os.path.join(dist_dir, sdists[0])
                )
            )
    if pypi:
        # name and version as the upload will carry them (from the filename)
        first = wheels[0].split("-")[:2] if wheels else sdists[0][: -len(".tar.gz")].rsplit("-", 1)
        if len(first) == 2:
            out.append(check_pypi(*first, local_files=wheels + sdists))
    return out
