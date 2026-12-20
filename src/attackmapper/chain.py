"""Milestone 5: follow each package all the way to ATT&CK techniques.

package -> vulnerability -> CWE -> source (CAPEC or CTID) -> technique
"""
import json
from dataclasses import dataclass, field
from pathlib import Path

from packaging.utils import canonicalize_name

from . import attack
from . import ctid
from . import mapping
from . import osv

DATA_DIR = Path(__file__).resolve().parents[2] / "data"

# Where a chain can stop.
NO_VULNS = "no vulnerabilities"
NO_CWE = "no CWE"
NO_ATTACK = "no ATT&CK"


@dataclass
class Tables:
    cwe_to_capec: dict
    capec_to_attack: dict
    ctid: dict
    techniques: dict


def load_tables(data_dir=DATA_DIR):
    data_dir = Path(data_dir)

    def read(name):
        with open(data_dir / name, encoding="utf-8") as f:
            return json.load(f)

    return Tables(
        cwe_to_capec=read("cwe_to_capec.json"),
        capec_to_attack=read("capec_to_attack.json"),
        ctid=ctid.load_cwe_lookup(data_dir / "ctid_vuln_types.json"),
        techniques=read("attack_techniques.json"),
    )


@dataclass
class Vulnerability:
    id: str
    summary: str
    cwes: list
    aliases: list = field(default_factory=list)
    ranges: list = field(default_factory=list)  # OSV ECOSYSTEM event lists, for upgrade advice


@dataclass
class Finding:
    """One full path from a package to a technique."""
    package: str
    version: str
    vuln_id: str
    cwe: str
    source: str
    technique: str
    replaces: list = field(default_factory=list)


@dataclass
class DeadEnd:
    package: str
    version: str
    stage: str
    vuln_id: str = None
    cwes: list = field(default_factory=list)


@dataclass
class Result:
    findings: list = field(default_factory=list)
    dead_ends: list = field(default_factory=list)
    vulnerabilities: dict = field(default_factory=dict)


def _ranges(record, package):
    """The record's ECOSYSTEM version ranges for this PyPI package (all packages if None)."""
    found = []
    for affected in record.get("affected", []):
        pkg = affected.get("package", {})
        if pkg.get("ecosystem") != "PyPI":
            continue
        if package is not None and canonicalize_name(pkg.get("name", "")) != package:
            continue
        for rng in affected.get("ranges", []):
            if rng.get("type") == "ECOSYSTEM":
                found.append(rng.get("events", []))
    return found


def vulnerabilities(response, fetch=None, package=None):
    """Turn one OSV query response into vulnerabilities, one per group of alias records.

    The GHSA record names the vulnerability when there is one. CWEs are pooled
    from every record in the group, with the GHSA alias fallback if none has any.
    package: normalized name, so only that package's version ranges are kept.
    """
    known = osv.records_by_id(response)
    result = []
    for group in osv.group_records(response):
        group.sort(key=lambda r: (not r["id"].startswith("GHSA-"), r["id"]))
        main = group[0]

        cwes = []
        for record in group:
            for cwe in osv.extract_cwes(record):
                if cwe not in cwes:
                    cwes.append(cwe)
        if not cwes:
            for record in group:
                cwes = osv.resolve_cwes(record, known=known, fetch=fetch)
                if cwes:
                    break

        names = set()
        for record in group:
            names.add(record["id"])
            names.update(record.get("aliases", []))
        names.discard(main["id"])

        ranges = [events for record in group for events in _ranges(record, package)]
        result.append(Vulnerability(main["id"], main.get("summary", ""), cwes, sorted(names), ranges))
    return result


def trace(package, version, vuln, tables):
    """Follow one vulnerability to techniques. Returns (findings, dead end or None)."""
    if not vuln.cwes:
        return [], DeadEnd(package, version, NO_CWE, vuln.id)

    findings = []
    for cwe in vuln.cwes:
        links = mapping.techniques_for_cwe(cwe, tables.cwe_to_capec, tables.capec_to_attack, tables.ctid)
        for tid, sources in links.items():
            current, passed = attack.resolve(tables.techniques, tid)
            for source in sources:
                findings.append(Finding(package, version, vuln.id, cwe, source, current, passed))

    if not findings:
        return [], DeadEnd(package, version, NO_ATTACK, vuln.id, list(vuln.cwes))
    return findings, None


def map_packages(packages, tables, query=None, fetch=None):
    """Run every pinned package through the chain.

    packages: Pinned items from requirements_parser (name, val).
    query: function (name, version) -> OSV response; defaults to osv.fetch_osv.
    fetch: function (vuln ID) -> record, for the alias fallback; defaults to osv.fetch_vuln.
    """
    query = query or osv.fetch_osv
    result = Result()
    for pkg in packages:
        vulns = vulnerabilities(query(pkg.name, pkg.val), fetch=fetch, package=pkg.name)
        result.vulnerabilities[pkg.name] = vulns
        if not vulns:
            result.dead_ends.append(DeadEnd(pkg.name, pkg.val, NO_VULNS))
            continue
        for vuln in vulns:
            findings, dead_end = trace(pkg.name, pkg.val, vuln, tables)
            result.findings.extend(findings)
            if dead_end:
                result.dead_ends.append(dead_end)
    return result


def score(findings, techniques):
    """Rank techniques by how many distinct vulnerabilities reach them.

    One vulnerability counts once per technique, however many paths lead there.
    """
    reached = {}
    for f in findings:
        reached.setdefault(f.technique, set()).add(f.vuln_id)

    ranked = []
    for tid, vulns in reached.items():
        info = attack.get_technique(techniques, tid)
        ranked.append({
            "technique": tid,
            "name": info["name"],
            "tactics": info["tactics"],
            "status": info["status"],
            "score": len(vulns),
            "vulnerabilities": sorted(vulns),
        })
    ranked.sort(key=lambda t: (-t["score"], t["technique"]))
    return ranked
