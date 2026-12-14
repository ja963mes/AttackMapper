from attack import build_technique_lookup, get_technique


def test_build_technique_lookup():
    stix = {
        "objects": [
            {
                "type": "attack-pattern",
                "name": "Brute Force",
                "external_references": [
                    {"source_name": "mitre-attack", "external_id": "T1110"}
                ],
                "kill_chain_phases": [
                    {"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}
                ],
            },
            {"type": "malware", "name": "Not a technique"},
        ]
    }
    assert build_technique_lookup(stix) == {
        "T1110": {"name": "Brute Force", "tactics": ["credential-access"], "status": "active"}
    }

def test_revoked_technique_is_flagged_retired():
    stix = {
        "objects": [
            {
                "type": "attack-pattern",
                "name": "Old Technique",
                "revoked": True,
                "external_references": [
                    {"source_name": "mitre-attack", "external_id": "T1234"}
                ],
                "kill_chain_phases": [],
            },
        ]
    }
    lookup = build_technique_lookup(stix)
    assert lookup["T1234"]["status"] == "retired"

def test_deprecated_technique_is_flagged_retired():
    stix = {
        "objects": [
            {
                "type": "attack-pattern",
                "name": "Old Technique",
                "revoked": False,
                "x_mitre_deprecated": True,
                "external_references": [
                    {"source_name": "mitre-attack", "external_id": "T1234"}
                ],
                "kill_chain_phases": [],
            },
        ]
    }
    lookup = build_technique_lookup(stix)
    assert lookup["T1234"]["status"] == "retired"

def test_unknown_technique_returns_unknown_status():
    lookup = {}                          # an empty lookup: nothing is known
    entry = get_technique(lookup, "T9999")
    assert entry["status"] == "unknown"
