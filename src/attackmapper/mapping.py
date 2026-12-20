"""Combine every CWE -> ATT&CK source, keeping where each link came from."""
from . import ctid


def techniques_for_cwe(cwe, cwe_to_capec, capec_to_attack, ctid_lookup):
    """Return {technique ID: [sources]} for one CWE.

    A source is a CAPEC ID such as "CAPEC-66", or a CTID label such as
    "CTID: SQL Injection". A technique reached by both keeps both.
    """
    found = {}
    for capec_id in cwe_to_capec.get(cwe, []):
        for tid in capec_to_attack.get(capec_id, []):
            found.setdefault(tid, []).append(capec_id)

    entry = ctid_lookup.get(cwe)
    if entry:
        for tid in ctid.techniques(entry):
            found.setdefault(tid, []).append(ctid.label(entry))
    return found
