"""--pypi: opt-in check that the version isn't already published. urlopen is stubbed."""

import io
import urllib.error

import pytest

from reldoctor import doctor
from reldoctor.cli import main
from tests.test_doctor import make_sdist, make_wheel


def stub(monkeypatch, result):
    calls = []

    def fake_urlopen(url, timeout):
        calls.append((url, timeout))
        if isinstance(result, Exception):
            raise result
        return io.BytesIO(b"{}")

    monkeypatch.setattr(doctor, "urlopen", fake_urlopen)
    return calls


def http_error(code):
    return urllib.error.HTTPError("u", code, "x", {}, None)


def pypi_findings(tmp_path):
    return [
        f
        for f in doctor.diagnose_dist_dir(str(tmp_path), pypi=True)
        if "pypi" in f.code or f.code == "version_exists"
    ]


def test_version_exists_is_error(tmp_path, monkeypatch):
    make_wheel(tmp_path)
    make_sdist(tmp_path)
    calls = stub(monkeypatch, None)
    found = pypi_findings(tmp_path)
    assert [(f.severity, f.code) for f in found] == [("error", "version_exists")]
    assert "File already exists" in found[0].message
    assert calls == [("https://pypi.org/pypi/demo/1.0.0/json", 10)]


def test_404_passes(tmp_path, monkeypatch):
    make_wheel(tmp_path)
    stub(monkeypatch, http_error(404))
    found = pypi_findings(tmp_path)
    assert [(f.severity, f.code) for f in found] == [("info", "pypi_version_free")]


# factories, not instances: pytest builds ids from parametrize values and the HTTPError
# tempfile wrapper breaks that on Python 3.9
@pytest.mark.parametrize(
    "make_err",
    [
        lambda: urllib.error.URLError("no network"),
        lambda: http_error(503),
        lambda: TimeoutError(),
    ],
    ids=["urlerror", "http503", "timeout"],
)
def test_network_failure_warns_never_passes(tmp_path, monkeypatch, make_err):
    make_wheel(tmp_path)
    stub(monkeypatch, make_err())
    found = pypi_findings(tmp_path)
    assert [(f.severity, f.code) for f in found] == [("warn", "pypi_unreachable")]


def test_offline_by_default(tmp_path, monkeypatch, capsys):
    make_wheel(tmp_path)
    make_sdist(tmp_path)
    calls = stub(monkeypatch, None)
    assert main([str(tmp_path)]) == 0
    assert calls == []
    assert main([str(tmp_path), "--pypi"]) == 1
    assert "version_exists" in capsys.readouterr().out


def stub_release(monkeypatch, filenames):
    import json

    def fake_urlopen(url, timeout):
        return io.BytesIO(json.dumps({"urls": [{"filename": f} for f in filenames]}).encode())

    monkeypatch.setattr(doctor, "urlopen", fake_urlopen)


def test_partial_upload_retry_is_a_warning_not_an_error(tmp_path, monkeypatch):
    make_wheel(tmp_path)
    make_sdist(tmp_path)
    stub_release(monkeypatch, ["demo-1.0.0-py3-none-any.whl"])  # sdist upload failed earlier
    found = pypi_findings(tmp_path)
    assert [(f.severity, f.code) for f in found] == [("warn", "pypi_partial_upload")]
    assert "demo-1.0.0.tar.gz" in found[0].message


def test_all_files_already_uploaded_is_still_an_error(tmp_path, monkeypatch):
    make_wheel(tmp_path)
    make_sdist(tmp_path)
    stub_release(monkeypatch, ["demo-1.0.0-py3-none-any.whl", "demo-1.0.0.tar.gz"])
    found = pypi_findings(tmp_path)
    assert [(f.severity, f.code) for f in found] == [("error", "version_exists")]
