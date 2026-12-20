import json
from pathlib import Path

from attackmapper import chain
from attackmapper import output
from attackmapper import upgrade
from attackmapper.chain import Vulnerability, load_tables, map_packages, score
from attackmapper.requirements_parser import Pinned, Skipped

FIXTURE = Path(__file__).parent / "fixtures" / "osv_django_3.2.0.json"


def django_run():
    with open(FIXTURE, encoding="utf-8") as f:
        response = json.load(f)
    tables = load_tables()
    packages = [Pinned("django", "3.2.0")]
    result = map_packages(packages, tables, query=lambda n, v: response, fetch=lambda i: None)
    return packages, result, score(result.findings, tables.techniques)


# --- upgrade advice ---

PYSEC_RANGES = [[{"introduced": "4.0"}, {"fixed": "4.0.4"}, {"introduced": "3.2"}, {"fixed": "3.2.13"}]]


def test_is_affected_with_unsorted_events():
    assert upgrade.is_affected(PYSEC_RANGES, "3.2.0")
    assert not upgrade.is_affected(PYSEC_RANGES, "3.2.13")
    assert upgrade.is_affected(PYSEC_RANGES, "4.0.1")
    assert not upgrade.is_affected(PYSEC_RANGES, "3.1")


def test_advise_picks_lowest_version_that_closes_most():
    vulns = [
        Vulnerability("A", "", [], ranges=[[{"introduced": "0"}, {"fixed": "3.2.13"}]]),
        Vulnerability("B", "", [], ranges=[[{"introduced": "0"}, {"fixed": "4.2.0"}]]),
        Vulnerability("C", "", [], ranges=[[{"introduced": "0"}]]),
    ]
    advice = upgrade.advise(vulns, "3.2.0")
    assert advice["target"] == "4.2.0"
    assert advice["closes"] == ["A", "B"]
    assert advice["still_open"] == ["C"]
    assert advice["no_fix"] == ["C"]


def test_advise_skips_a_target_that_reopens_another_hole():
    vulns = [
        Vulnerability("A", "", [], ranges=[[{"introduced": "0"}, {"fixed": "2.0"}]]),
        Vulnerability("B", "", [], ranges=[[{"introduced": "1.0"}, {"fixed": "1.5"}, {"introduced": "2.0"}, {"fixed": "2.1"}]]),
    ]
    advice = upgrade.advise(vulns, "1.0")
    assert advice["target"] == "2.1"
    assert advice["closes"] == ["A", "B"]


def test_django_upgrade_closes_everything():
    packages, result, _ = django_run()
    advice = upgrade.advise(result.vulnerabilities["django"], "3.2.0")
    assert advice["target"] == "5.2.17"
    assert len(advice["closes"]) == 38


# --- 6.1 / 6.2 Navigator layer ---

def test_layer_scores_comments_and_gradient():
    _, result, ranked = django_run()
    layer = output.build_layer(ranked, result.findings, "requirements.txt")
    entries = {e["techniqueID"]: e for e in layer["techniques"]}

    assert layer["domain"] == "enterprise-attack"
    assert entries["T1499"]["score"] == ranked[0]["score"] == layer["gradient"]["maxValue"]
    assert "django 3.2.0 > GHSA-2gwj-7jmv-h26r > CWE-89 > CTID: SQL Injection" in entries["T1059"]["comment"]
    # Parent of a scored sub-technique is expanded.
    assert entries["T1505"]["showSubtechniques"] is True
    assert "score" not in entries["T1505"]


def test_layer_with_nothing_found():
    layer = output.build_layer([], [], "empty.txt")
    assert layer["techniques"] == []
    assert layer["gradient"]["maxValue"] == 1


# --- 6.3 report ---

def test_report_sections():
    packages, result, ranked = django_run()
    report = output.build_report("requirements.txt", packages, [Skipped("requests>=2.0", "not pinned to an exact version")],
                                 result, ranked)
    assert "**38** known vulnerabilities" in report
    assert "| django | 3.2.0 | 5.2.17 | 38 of 38 |" in report
    assert "### T1499 Endpoint Denial of Service" in report
    assert "| no ATT&CK | 6 |" in report
    assert "`requests>=2.0`: not pinned to an exact version" in report


def test_write_outputs(tmp_path):
    layer_path, report_path = output.write_outputs(tmp_path / "out", "reqs", {"name": "x"}, "# hi\n")
    assert json.loads(layer_path.read_text(encoding="utf-8")) == {"name": "x"}
    assert report_path.read_text(encoding="utf-8") == "# hi\n"
