import json
from pathlib import Path

import pytest

from attackmapper import cli, osv

FIXTURE = Path(__file__).parent / "fixtures" / "osv_django_3.2.0.json"


@pytest.fixture
def offline_osv(monkeypatch):
    """Answer OSV queries from the saved django response, never the network."""
    with open(FIXTURE, encoding="utf-8") as f:
        django = json.load(f)
    monkeypatch.setattr(osv, "fetch_osv", lambda name, version: django if name == "django" else {})
    monkeypatch.setattr(osv, "fetch_vuln", lambda vuln_id: None)


def write(tmp_path, text):
    path = tmp_path / "requirements.txt"
    path.write_text(text, encoding="utf-8")
    return path


def test_full_run_writes_layer_and_report(tmp_path, offline_osv, capsys):
    req = write(tmp_path, "django==3.2.0\nrequests>=2.0\n")
    out = tmp_path / "results"
    assert cli.main([str(req), "-o", str(out)]) == 0

    layer = json.loads((out / "requirements_layer.json").read_text(encoding="utf-8"))
    assert layer["techniques"]
    assert "| django | 3.2.0 | 5.2.17 | 38 of 38 |" in (out / "requirements_report.md").read_text(encoding="utf-8")
    printed = capsys.readouterr().out
    assert "38 vulnerabilities, 32 reach ATT&CK" in printed
    assert "1 line skipped" in printed


def test_missing_file(tmp_path, capsys):
    assert cli.main([str(tmp_path / "nope.txt")]) == 1
    assert "error: file not found" in capsys.readouterr().err


def test_folder_instead_of_file(tmp_path, capsys):
    assert cli.main([str(tmp_path)]) == 1
    assert "is a folder" in capsys.readouterr().err


def test_empty_file(tmp_path, capsys):
    assert cli.main([str(write(tmp_path, "# nothing here\n\n"))]) == 1
    assert "is empty" in capsys.readouterr().err


def test_no_pinned_packages(tmp_path, capsys):
    assert cli.main([str(write(tmp_path, "django>=3\nflask\n"))]) == 1
    err = capsys.readouterr().err
    assert "no pinned packages" in err
    assert "django>=3  (not pinned to an exact version)" in err


def test_malformed_line_stops_with_line_number(tmp_path, capsys):
    assert cli.main([str(write(tmp_path, "django==3.2.0\nnot a valid line!!\n"))]) == 1
    err = capsys.readouterr().err
    assert "line 2: could not parse 'not a valid line!!'" in err
    assert "Traceback" not in err


def test_unreadable_encoding(tmp_path, capsys):
    path = tmp_path / "requirements.txt"
    path.write_bytes(b"django==3.2.0 \xff\xfe\xfa\n")
    assert cli.main([str(path)]) == 1
    assert "isn't UTF-8 or UTF-16" in capsys.readouterr().err


def test_osv_unreachable(tmp_path, monkeypatch, capsys):
    def offline(name, version):
        raise osv.OSVError("could not reach api.osv.dev (no internet)")

    monkeypatch.setattr(osv, "fetch_osv", offline)
    assert cli.main([str(write(tmp_path, "django==3.2.0\n"))]) == 1
    err = capsys.readouterr().err
    assert "could not reach api.osv.dev" in err
    assert "Check your internet connection" in err
