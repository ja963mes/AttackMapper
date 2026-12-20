import json
from pathlib import Path

from attackmapper import chain
from attackmapper.chain import NO_ATTACK, NO_CWE, NO_VULNS, Tables, Vulnerability, load_tables, map_packages, score, trace
from attackmapper.requirements_parser import Pinned

FIXTURE = Path(__file__).parent / "fixtures" / "osv_django_3.2.0.json"


def django_response():
    with open(FIXTURE, encoding="utf-8") as f:
        return json.load(f)


def no_network(vuln_id):
    raise AssertionError(f"unexpected network lookup for {vuln_id}")


def fake_query(name, version):
    return django_response() if name == "django" else {}


def small_tables():
    return Tables(
        cwe_to_capec={"CWE-89": ["CAPEC-66"], "CWE-1": ["CAPEC-1"]},
        capec_to_attack={"CAPEC-66": ["T1190"], "CAPEC-1": ["T1562.001"]},
        ctid={"CWE-89": {"type": "SQL Injection", "via": [], "exploitation": [],
                         "primary": ["T1059"], "secondary": ["T1190"]}},
        techniques={
            "T1059": {"name": "Command and Scripting Interpreter", "tactics": ["execution"], "status": "active"},
            "T1190": {"name": "Exploit Public-Facing Application", "tactics": ["initial-access"], "status": "active"},
            "T1562.001": {"name": "Disable or Modify Tools", "tactics": [], "status": "retired", "replaced_by": "T1685"},
            "T1685": {"name": "Disable or Modify Tools", "tactics": [], "status": "active"},
        },
    )


# --- 5.1 one vulnerability ---

def test_alias_records_become_one_vulnerability():
    vulns = chain.vulnerabilities(django_response(), fetch=no_network)
    assert len(vulns) == 38
    sqli = next(v for v in vulns if v.id == "GHSA-2gwj-7jmv-h26r")
    assert "PYSEC-2022-190" in sqli.aliases
    assert sqli.cwes == ["CWE-89"]


def test_trace_keeps_full_path_and_every_source():
    vuln = Vulnerability("GHSA-x", "SQL injection", ["CWE-89"])
    findings, dead_end = trace("django", "3.2.0", vuln, small_tables())
    assert dead_end is None
    paths = {(f.technique, f.source) for f in findings}
    assert paths == {("T1190", "CAPEC-66"), ("T1190", "CTID: SQL Injection"), ("T1059", "CTID: SQL Injection")}
    assert all(f.package == "django" and f.vuln_id == "GHSA-x" and f.cwe == "CWE-89" for f in findings)


def test_retired_technique_follows_replacement():
    vuln = Vulnerability("GHSA-y", "", ["CWE-1"])
    findings, _ = trace("pkg", "1.0", vuln, small_tables())
    assert [(f.technique, f.replaces) for f in findings] == [("T1685", ["T1562.001"])]


# --- 5.3 dead ends ---

def test_dead_end_no_cwe():
    _, dead_end = trace("pkg", "1.0", Vulnerability("GHSA-z", "", []), small_tables())
    assert dead_end.stage == NO_CWE


def test_dead_end_no_attack():
    _, dead_end = trace("pkg", "1.0", Vulnerability("GHSA-z", "", ["CWE-347"]), small_tables())
    assert dead_end.stage == NO_ATTACK
    assert dead_end.cwes == ["CWE-347"]


def test_dead_end_no_vulnerabilities():
    result = map_packages([Pinned("tiny", "1.0")], small_tables(), query=lambda n, v: {}, fetch=no_network)
    assert [(d.package, d.stage) for d in result.dead_ends] == [("tiny", NO_VULNS)]
    assert result.findings == []


# --- 5.4 scores ---

def test_score_counts_each_vulnerability_once():
    vulns = [Vulnerability("GHSA-a", "", ["CWE-89"]), Vulnerability("GHSA-b", "", ["CWE-89"])]
    findings = []
    for v in vulns:
        findings += trace("django", "3.2.0", v, small_tables())[0]
    ranked = {t["technique"]: t for t in score(findings, small_tables().techniques)}
    # T1190 is reached by 2 sources per vulnerability, but scores 2 (vulnerabilities), not 4 (paths).
    assert ranked["T1190"]["score"] == 2
    assert ranked["T1190"]["vulnerabilities"] == ["GHSA-a", "GHSA-b"]
    assert ranked["T1190"]["name"] == "Exploit Public-Facing Application"


# --- 5.2 whole file, with the real data tables ---

def test_django_end_to_end():
    packages = [Pinned("django", "3.2.0"), Pinned("tiny", "1.0")]
    result = map_packages(packages, load_tables(), query=fake_query, fetch=no_network)

    assert len(result.vulnerabilities["django"]) == 38
    assert len({f.vuln_id for f in result.findings}) == 32
    stages = [d.stage for d in result.dead_ends]
    assert stages.count(NO_ATTACK) == 6
    assert stages.count(NO_VULNS) == 1
    assert NO_CWE not in stages

    ranked = score(result.findings, load_tables().techniques)
    assert ranked == sorted(ranked, key=lambda t: (-t["score"], t["technique"]))
    assert all(t["status"] != "retired" for t in ranked)
