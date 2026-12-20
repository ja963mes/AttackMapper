"""CWE -> ATT&CK links from MITRE CTID's vulnerability-type table (data/ctid_vuln_types.json).

These fill gaps where CAPEC has no ATT&CK link, such as SQL injection and XSS.
"""
import json

ROLES = ("exploitation", "primary", "secondary")


def build_cwe_lookup(data):
    """Turn the file's per-type table into {CWE: entry}.

    Each entry has "type", the three role lists, and "via": the CWE chain the
    link was inferred through, or [] when the CWE matched the type directly.
    """
    lookup = {}
    for type_name, row in data["types"].items():
        for cwe in row["cwes"]:
            entry = {"type": type_name, "via": []}
            for role in ROLES:
                entry[role] = list(row[role])
            lookup[cwe] = entry

    for cwe, inferred in data.get("inferred", {}).items():
        entry = dict(lookup[inferred["via"][-1]])
        entry["via"] = list(inferred["via"])
        lookup[cwe] = entry
    return lookup


def load_cwe_lookup(path):
    with open(path, encoding="utf-8") as f:
        return build_cwe_lookup(json.load(f))


def techniques(entry):
    """All technique IDs in an entry, exploitation first, without repeats."""
    seen = []
    for role in ROLES:
        for tid in entry[role]:
            if tid not in seen:
                seen.append(tid)
    return seen


def label(entry):
    """Where a link came from, for the report: 'CTID: SQL Injection' or '... (via CWE-400)'."""
    text = "CTID: " + entry["type"]
    if entry["via"]:
        text += " (via " + entry["via"][-1] + ")"
    return text
