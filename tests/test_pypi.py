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
    return [f for f in doctor.diagnose_dist_dir(str(tmp_path), pypi=True) if "pypi" in f.code
            or f.code == "version_exists"]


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


@pytest.mark.parametrize("err", [urllib.error.URLError("no network"), http_error(503), TimeoutError()])
def test_network_failure_warns_never_passes(tmp_path, monkeypatch, err):
    make_wheel(tmp_path)
    stub(monkeypatch, err)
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
