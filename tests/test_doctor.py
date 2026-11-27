"""Artifact tests: build synthetic wheels/sdists and diagnose them."""

import base64
import hashlib
import io
import tarfile
import zipfile

import pytest

from reldoctor.doctor import (
    check_sdist,
    check_wheel,
    diagnose_dist_dir,
    normalize,
)


def make_wheel(
    tmp,
    name="demo",
    version="1.0.0",
    meta_name=None,
    meta_version=None,
    extra_meta="",
    entry_points=None,
    include_record=True,
    corrupt=False,
    license_field="License: MIT",
    summary="A demo package",
    requires_python=">=3.9",
    tamper=False,
    extra_files=None,
):
    dist = f"{name}-{version}.dist-info"
    path = tmp / f"{name}-{version}-py3-none-any.whl"
    if corrupt:
        path.write_bytes(b"not a zip at all")
        return str(path)
    meta = (
        f"Metadata-Version: 2.1\n"
        f"Name: {meta_name or name}\n"
        f"Version: {meta_version or version}\n"
        f"Summary: {summary}\n"
        f"Requires-Python: {requires_python}\n"
        f"{license_field + chr(10) if license_field else ''}"
        f"Description-Content-Type: text/markdown\n"
        f"{extra_meta}\n"
        f"# demo\n\nLong description body.\n"
    )
    records = []

    def put(z, member, data):
        blob = data.encode()
        digest = base64.urlsafe_b64encode(hashlib.sha256(blob).digest()).rstrip(b"=").decode()
        records.append(f"{member},sha256={digest},{len(blob)}")
        z.writestr(
            member,
            blob + (b"# edited after RECORD\n" if tamper and member.endswith(".py") else b""),
        )

    with zipfile.ZipFile(path, "w") as z:
        put(z, f"{dist}/METADATA", meta)
        put(
            z,
            f"{dist}/WHEEL",
            "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        )
        put(z, "demo/__init__.py", "__version__ = '1.0.0'\n")
        if entry_points:
            put(z, f"{dist}/entry_points.txt", entry_points)
        for member, data in (extra_files or {}).items():
            put(z, member, data)
        if include_record:
            records.append(f"{dist}/RECORD,,")
            z.writestr(f"{dist}/RECORD", "\n".join(records) + "\n")
    return str(path)


def make_sdist(
    tmp,
    name="demo",
    version="1.0.0",
    build_config="pyproject.toml",
    include_license=True,
    pkg_info=True,
    extra_files=None,
):
    path = tmp / f"{name}-{version}.tar.gz"
    root = f"{name}-{version}"
    with tarfile.open(path, "w:gz") as tf:

        def add(member, data):
            info = tarfile.TarInfo(member)
            blob = data.encode()
            info.size = len(blob)
            tf.addfile(info, io.BytesIO(blob))

        if pkg_info:
            add(
                f"{root}/PKG-INFO",
                pkg_info
                if isinstance(pkg_info, str)
                else f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n",
            )
        if build_config:
            add(f"{root}/{build_config}", "[project]\nname = 'demo'\n")
        if include_license:
            add(f"{root}/LICENSE", "MIT license text\n")
        add(f"{root}/demo/__init__.py", "x = 1\n")
        for member, data in (extra_files or {}).items():
            add(f"{root}/{member}", data)
    return str(path)


def codes(findings):
    return [f.code for f in findings]


def test_normalize():
    assert normalize("Foo_Bar.baz") == "foo-bar-baz"


def test_healthy_release_is_clean(tmp_path):
    make_wheel(tmp_path)
    make_sdist(tmp_path)
    findings = diagnose_dist_dir(str(tmp_path))
    assert [f for f in findings if f.severity != "info"] == [], findings


def test_name_mismatch(tmp_path):
    make_wheel(tmp_path, meta_name="different")
    assert "name_mismatch" in codes(check_wheel(str(tmp_path / "demo-1.0.0-py3-none-any.whl")))


def test_version_mismatch_and_pep440(tmp_path):
    make_wheel(tmp_path, meta_version="1.0")
    found = codes(check_wheel(str(tmp_path / "demo-1.0.0-py3-none-any.whl")))
    assert "version_mismatch" in found


def test_bad_and_local_and_dev_versions(tmp_path):
    make_wheel(tmp_path, name="x", version="1.0", meta_version="1.0")
    assert "version_not_pep440" not in codes(check_wheel(str(tmp_path / "x-1.0-py3-none-any.whl")))

    make_wheel(tmp_path, name="y", version="1.0.0+local.1", meta_version="1.0.0+local.1")
    assert "local_version" in codes(check_wheel(str(tmp_path / "y-1.0.0+local.1-py3-none-any.whl")))

    make_wheel(tmp_path, name="z", version="2.0.0.dev3", meta_version="2.0.0.dev3")
    assert "dev_version" in codes(check_wheel(str(tmp_path / "z-2.0.0.dev3-py3-none-any.whl")))


def test_corrupt_wheel(tmp_path):
    p = make_wheel(tmp_path, corrupt=True)
    assert codes(check_wheel(p)) == ["wheel_corrupt"]


def test_missing_record(tmp_path):
    make_wheel(tmp_path, include_record=False)
    assert "no_record" in codes(check_wheel(str(tmp_path / "demo-1.0.0-py3-none-any.whl")))


def test_entry_point_validation(tmp_path):
    make_wheel(
        tmp_path,
        entry_points="[console_scripts]\ndemo = demo.cli:main\n",
        extra_files={"demo/cli.py": "def main():\n    pass\n"},
    )
    assert check_wheel(str(tmp_path / "demo-1.0.0-py3-none-any.whl")) == []

    make_wheel(
        tmp_path,
        name="bad",
        version="1.0.0",
        entry_points="[console_scripts]\nbad = not an entry point\n",
    )
    assert "bad_entry_point" in codes(check_wheel(str(tmp_path / "bad-1.0.0-py3-none-any.whl")))


def test_summary_and_python_requires_warns(tmp_path):
    make_wheel(tmp_path, summary="", requires_python="")
    found = codes(check_wheel(str(tmp_path / "demo-1.0.0-py3-none-any.whl")))
    assert "no_summary" in found and "no_requires_python" in found


def test_license_found_in_license_expression_or_classifier(tmp_path):
    # SPDX License-Expression header (what modern setuptools emits)
    make_wheel(
        tmp_path,
        name="spdx",
        version="1.0.0",
        extra_meta="License-Expression: MIT\n",
        license_field="",
    )
    assert "no_license_metadata" not in codes(
        check_wheel(str(tmp_path / "spdx-1.0.0-py3-none-any.whl"))
    )

    # classifier-only metadata (the dict-vs-Message crash CI caught)
    make_wheel(
        tmp_path,
        name="cls",
        version="1.0.0",
        extra_meta="Classifier: OSI Approved :: MIT License\n",
        license_field="",
    )
    assert "no_license_metadata" not in codes(
        check_wheel(str(tmp_path / "cls-1.0.0-py3-none-any.whl"))
    )


def test_license_warns_when_truly_absent(tmp_path):
    make_wheel(tmp_path, name="nolicense", version="1.0.0", license_field="")
    assert "no_license_metadata" in codes(
        check_wheel(str(tmp_path / "nolicense-1.0.0-py3-none-any.whl"))
    )


def test_real_world_metadata_parses_repeated_headers(tmp_path):
    # repeated Classifier headers must all survive parsing (Message, not dict)
    p = make_wheel(
        tmp_path,
        name="rep",
        version="1.0.0",
        license_field="",
        extra_meta="Classifier: OSI Approved :: MIT License\nClassifier: Topic :: Utilities\n",
    )
    import zipfile as zf

    from reldoctor.doctor import check_wheel, parse_metadata

    with zf.ZipFile(p) as z:
        text = z.read("rep-1.0.0.dist-info/METADATA").decode()
    msg = parse_metadata(text)
    assert len(msg.get_all("Classifier", [])) == 2
    # license via classifier passes the strict check without crashing
    assert check_wheel(p) == [], check_wheel(p)


def test_sdist_missing_build_config(tmp_path):
    p = make_sdist(tmp_path, build_config=None)
    assert "sdist_no_build_config" in codes(check_sdist(p))


def test_sdist_missing_license_warns(tmp_path):
    p = make_sdist(tmp_path, include_license=False)
    assert "sdist_no_license_file" in codes(check_sdist(p))


def test_sdist_no_pkg_info(tmp_path):
    p = make_sdist(tmp_path, pkg_info=False)
    assert "sdist_no_pkg_info" in codes(check_sdist(p))


def test_version_drift_across_artifacts(tmp_path):
    make_wheel(tmp_path, version="1.0.0")
    make_sdist(tmp_path, version="1.0.1")
    assert "version_drift" in codes(diagnose_dist_dir(str(tmp_path)))


def test_empty_dir_and_missing_dir(tmp_path):
    assert codes(diagnose_dist_dir(str(tmp_path))) == ["no_artifacts"]
    with pytest.raises(FileNotFoundError):
        diagnose_dist_dir(str(tmp_path / "nope"))


def test_record_hash_mismatch(tmp_path):
    p = make_wheel(tmp_path, tamper=True)
    found = [f for f in check_wheel(p) if f.code == "record_hash_mismatch"]
    assert len(found) == 1 and found[0].severity == "error"
    assert "1 file(s)" in found[0].message and "demo/__init__.py" in found[0].message


def test_record_row_without_hash_is_flagged(tmp_path):
    p = tmp_path / "demo-1.0.0-py3-none-any.whl"
    make_wheel(tmp_path)
    with zipfile.ZipFile(p) as z:
        items = {n: z.read(n) for n in z.namelist()}
    rec = "demo-1.0.0.dist-info/RECORD"
    items[rec] = (
        b"\n".join(
            (line.split(b",")[0] + b",," if line.startswith(b"demo/") else line)
            for line in items[rec].splitlines()
        )
        + b"\n"
    )
    with zipfile.ZipFile(p, "w") as z:
        for n, b in items.items():
            z.writestr(n, b)
    assert "record_hash_mismatch" in codes(check_wheel(str(p)))


WHL = "demo-1.0.0-py3-none-any.whl"


@pytest.mark.parametrize(
    "member,code,severity",
    [
        ("demo/__pycache__/x.cpython-311.pyc", "pyc_in_wheel", "warn"),
        ("demo/old.pyc", "pyc_in_wheel", "warn"),
        ("tests/__init__.py", "toplevel_tests", "warn"),
        ("test/test_x.py", "toplevel_tests", "warn"),
        ("demo/.env", "secret_like_file", "error"),
        ("demo/id_rsa", "secret_like_file", "error"),
        ("demo/certs/server.pem", "secret_like_file", "error"),
        ("demo/signing.key", "secret_like_file", "error"),
        (".pypirc", "secret_like_file", "error"),
        ("demo/.netrc", "secret_like_file", "error"),
    ],
)
def test_wheel_content_hygiene(tmp_path, member, code, severity):
    make_wheel(tmp_path, extra_files={member: "x"})
    found = [(f.code, f.severity) for f in check_wheel(str(tmp_path / WHL))]
    assert found == [(code, severity)]


def test_secret_message_does_not_claim_contents(tmp_path):
    make_wheel(tmp_path, extra_files={"demo/.env": "x"})
    msg = check_wheel(str(tmp_path / WHL))[0].message
    assert "looks like a secret" in msg and "verify before upload" in msg


def test_nested_tests_dir_is_fine(tmp_path):
    make_wheel(tmp_path, extra_files={"demo/tests/test_a.py": "x", "demo/.env.example": "x"})
    assert check_wheel(str(tmp_path / WHL)) == []


def test_duplicate_zip_entry(tmp_path):
    make_wheel(tmp_path)
    import warnings

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(tmp_path / WHL, "a") as z:
            z.writestr("demo/__init__.py", "__version__ = '1.0.0'\n")
    assert "duplicate_entry" in codes(check_wheel(str(tmp_path / WHL)))


def test_secret_like_file_in_sdist(tmp_path):
    p = make_sdist(tmp_path, extra_files={".env": "TOKEN=x"})
    assert "secret_like_file" in codes(check_sdist(p))


def test_artifact_large(tmp_path, monkeypatch):
    import reldoctor.doctor as d

    make_wheel(tmp_path)
    make_sdist(tmp_path)
    assert "artifact_large" not in codes(diagnose_dist_dir(str(tmp_path)))
    monkeypatch.setattr(d, "MAX_UPLOAD_BYTES", 100)
    found = [f for f in diagnose_dist_dir(str(tmp_path)) if f.code == "artifact_large"]
    assert len(found) == 2 and all(f.severity == "warn" for f in found)


def ep_codes(tmp_path, ep_line, files):
    make_wheel(tmp_path, entry_points=f"[console_scripts]\n{ep_line}\n", extra_files=files)
    return [(f.severity, f.code) for f in check_wheel(str(tmp_path / WHL))]


def test_entry_point_missing_attr(tmp_path):
    files = {"demo/cli.py": "import sys\n\ndef main():\n    return 0\n"}
    assert ep_codes(tmp_path, "demo = demo.cli:mian", files) == [
        ("error", "entry_point_missing_attr")
    ]


def test_entry_point_missing_module(tmp_path):
    assert ep_codes(tmp_path, "demo = demo.nope:main", {}) == [
        ("error", "entry_point_missing_module")
    ]


@pytest.mark.parametrize(
    "src",
    [
        "def main(): pass\n",
        "async def main(): pass\n",
        "class main: pass\n",
        "main = lambda: 0\n",
        "main: object = None\n",
        "from ._impl import main\n",
        "import thing as main\n",
    ],
)
def test_entry_point_attr_bindings_accepted(tmp_path, src):
    assert ep_codes(tmp_path, "demo = demo.cli:main", {"demo/cli/__init__.py": src}) == []


def test_entry_point_dotted_attr_checks_first_name(tmp_path):
    files = {"demo/cli.py": "class App:\n    def run(self): pass\n"}
    assert ep_codes(tmp_path, "demo = demo.cli:App.run", files) == []


def test_entry_point_compiled_module_is_info(tmp_path):
    files = {"demo/fast.cpython-311-x86_64-linux-gnu.so": "binary"}
    assert ep_codes(tmp_path, "demo = demo.fast:main", files) == [
        ("info", "entry_point_unverified")
    ]


def rename(src, dst):
    import os

    os.replace(src, dst)
    return str(dst)


def test_linux_platform_tag_is_error(tmp_path):
    p = rename(
        make_wheel(tmp_path, name="pkg", version="1.0"),
        tmp_path / "pkg-1.0-cp312-cp312-linux_x86_64.whl",
    )
    found = [f for f in check_wheel(p) if f.code == "linux_platform_tag"]
    assert len(found) == 1 and found[0].severity == "error" and "manylinux" in found[0].message
    ok = rename(p, tmp_path / "pkg-1.0-cp312-cp312-manylinux_2_17_x86_64.whl")
    assert "linux_platform_tag" not in codes(check_wheel(ok))


@pytest.mark.parametrize("fname", ["pkg-1.0-py3-none.whl", "pkg-1.0-1-2-py3-none-any.whl"])
def test_bad_wheel_filename(tmp_path, fname):
    p = rename(make_wheel(tmp_path, name="pkg", version="1.0"), tmp_path / fname)
    assert "bad_wheel_filename" in codes(check_wheel(p))


def test_build_tag_wheel_filename_is_fine(tmp_path):
    p = rename(
        make_wheel(tmp_path, name="pkg", version="1.0"), tmp_path / "pkg-1.0-1-py3-none-any.whl"
    )
    assert "bad_wheel_filename" not in codes(check_wheel(p))


def test_non_normalized_sdist_filename(tmp_path):
    p = make_sdist(tmp_path, name="My.Pkg", version="1.0")
    found = [f for f in check_sdist(p) if f.code == "non_normalized_filename"]
    assert (
        len(found) == 1 and found[0].severity == "warn" and "my_pkg-1.0.tar.gz" in found[0].message
    )
    assert "non_normalized_filename" not in codes(
        check_sdist(make_sdist(tmp_path, name="my_pkg", version="1.0"))
    )


def test_non_normalized_wheel_filename(tmp_path):
    p = make_wheel(tmp_path, name="My.Pkg", version="1.0", meta_name="My.Pkg")
    assert "non_normalized_filename" in codes(check_wheel(p))


def test_zip_sdist_only(tmp_path):
    (tmp_path / "x-1.0.zip").write_bytes(b"PK")
    found = codes(diagnose_dist_dir(str(tmp_path)))
    assert "zip_sdist" in found


def pkg_info(md="2.2", rp=">=3.9", extra=""):
    return f"Metadata-Version: {md}\nName: demo\nVersion: 1.0.0\nRequires-Python: {rp}\n{extra}"


def drift(tmp_path):
    return [
        f
        for f in diagnose_dist_dir(str(tmp_path))
        if f.code in ("metadata_drift", "metadata_drift_skipped")
    ]


def test_metadata_drift_requires_python(tmp_path):
    make_wheel(tmp_path)  # Requires-Python: >=3.9
    make_sdist(tmp_path, pkg_info=pkg_info(rp=">=3.8"))
    found = drift(tmp_path)
    assert [(f.severity, f.code) for f in found] == [("error", "metadata_drift")]
    assert (
        "Requires-Python" in found[0].message
        and ">=3.8" in found[0].message
        and ">=3.9" in found[0].message
    )


def test_metadata_agreement_is_clean(tmp_path):
    make_wheel(tmp_path, extra_meta="Requires-Dist: requests>=2\n")
    make_sdist(tmp_path, pkg_info=pkg_info(extra="Requires-Dist: requests>=2\n"))
    assert drift(tmp_path) == []


def test_metadata_drift_requires_dist(tmp_path):
    make_wheel(tmp_path, extra_meta="Requires-Dist: requests>=2\n")
    make_sdist(tmp_path, pkg_info=pkg_info())
    assert "Requires-Dist" in drift(tmp_path)[0].message


def test_dynamic_fields_are_not_compared(tmp_path):
    make_wheel(tmp_path)
    make_sdist(tmp_path, pkg_info=pkg_info(rp=">=3.8", extra="Dynamic: Requires-Python\n"))
    assert drift(tmp_path) == []


def test_old_metadata_version_skips_with_info(tmp_path):
    make_wheel(tmp_path)
    make_sdist(tmp_path, pkg_info=pkg_info(md="2.1", rp=">=3.8"))
    found = drift(tmp_path)
    assert [(f.severity, f.code) for f in found] == [("info", "metadata_drift_skipped")]
    assert "2.1" in found[0].message


def test_entry_point_name_may_start_with_digit_and_carry_extras(tmp_path):
    files = {"demo/cli.py": "def main():\n    return 0\n"}
    assert ep_codes(tmp_path, "7z = demo.cli:main", files) == []
    assert ep_codes(tmp_path, "demo = demo.cli:main [extra1, extra2]", files) == []
    # still rejected: a value that is not module:attr
    assert ep_codes(tmp_path, "bad = not an entry point", files) == [("error", "bad_entry_point")]


def test_entry_point_bound_conditionally_or_by_tuple_is_found(tmp_path):
    guarded = (
        "try:\n    from ._impl import main\n"
        "except ImportError:\n    def main():\n        return 1\n"
    )
    assert ep_codes(tmp_path, "demo = demo.cli:main", {"demo/cli.py": guarded}) == []
    cond = "import sys\nif sys.platform == 'win32':\n    def main():\n        return 0\nelse:\n    main = None\n"
    assert ep_codes(tmp_path, "demo = demo.cli:main", {"demo/cli.py": cond}) == []
    tup = "main, other = (lambda: 0), 1\n"
    assert ep_codes(tmp_path, "demo = demo.cli:main", {"demo/cli.py": tup}) == []
    # a genuinely missing attr is still an error
    assert ep_codes(tmp_path, "demo = demo.cli:nope", {"demo/cli.py": guarded}) == [
        ("error", "entry_point_missing_attr")
    ]


def test_sdist_license_check_ignores_license_words_in_other_paths(tmp_path):
    # project name and a module both contain "license"; neither is a license file
    p = make_sdist(
        tmp_path,
        name="license-tool",
        include_license=False,
        extra_files={"license_tool/licenses.py": "x = 1\n"},
    )
    assert "sdist_no_license_file" in codes(check_sdist(p))


def test_sdist_license_file_variants_accepted(tmp_path):
    for member in ("LICENSE.txt", "LICENCE", "COPYING", "licenses/LICENSE-MIT"):
        p = make_sdist(
            tmp_path,
            name="v" + str(abs(hash(member)) % 1000),
            include_license=False,
            extra_files={member: "text\n"},
        )
        assert "sdist_no_license_file" not in codes(check_sdist(p)), member


@pytest.mark.parametrize(
    "spelling",
    [
        "1.0.0RC1",
        "1.0rc1",
        "v1.0",
        "1.0.0.POST1",
        "1.0.0_beta_3",
        "1.0pre",
        "1.0.0c2",
        "1!2.0",
        "1.0.0.DEV4",
    ],
)
def test_non_canonical_pep440_spellings_are_accepted(tmp_path, spelling):
    make_wheel(tmp_path, name="x", version=spelling, meta_version=spelling)
    found = codes(check_wheel(str(tmp_path / f"x-{spelling}-py3-none-any.whl")))
    assert "version_not_pep440" not in found and "version_mismatch" not in found


@pytest.mark.parametrize(
    "meta, filename_ver",
    [
        ("1.0.0-RC.1", "1.0.0rc1"),
        ("1.0-1", "1.0.post1"),
        ("1.0.0-alpha.2", "1.0.0a2"),
        ("V1.0.0", "1.0.0"),
        ("1.0.0.Post.3", "1.0.0.post3"),
    ],
)
def test_non_canonical_metadata_matches_canonical_filename(tmp_path, meta, filename_ver):
    make_wheel(tmp_path, name="x", version=filename_ver, meta_version=meta)
    found = codes(check_wheel(str(tmp_path / f"x-{filename_ver}-py3-none-any.whl")))
    assert "version_mismatch" not in found and "version_not_pep440" not in found


@pytest.mark.parametrize("bad", ["1.0.0.final2x", "banana", "1..0", "1.0+"])
def test_garbage_versions_still_rejected(tmp_path, bad):
    make_wheel(tmp_path, name="x", version=bad, meta_version=bad)
    assert "version_not_pep440" in codes(check_wheel(str(tmp_path / f"x-{bad}-py3-none-any.whl")))
