from attackmapper.attack import build_replacements, build_technique_lookup, get_technique, resolve


def _technique(stix_id, tid, revoked=False):
    obj = {
        "type": "attack-pattern",
        "id": stix_id,
        "name": tid,
        "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
    }
    if revoked:
        obj["revoked"] = True
    return obj


def test_revoked_technique_gets_its_replacement():
    stix = {"objects": [
        _technique("attack-pattern--old", "T1562.001", revoked=True),
        _technique("attack-pattern--new", "T1685"),
        {"type": "relationship", "relationship_type": "revoked-by",
         "source_ref": "attack-pattern--old", "target_ref": "attack-pattern--new"},
    ]}
    assert build_replacements(stix) == {"T1562.001": "T1685"}
    lookup = build_technique_lookup(stix)
    assert lookup["T1562.001"]["replaced_by"] == "T1685"
    assert "replaced_by" not in lookup["T1685"]


def test_resolve_follows_a_chain_of_replacements():
    lookup = {
        "T1": {"status": "retired", "replaced_by": "T2"},
        "T2": {"status": "retired", "replaced_by": "T3"},
        "T3": {"status": "active"},
    }
    assert resolve(lookup, "T1") == ("T3", ["T1", "T2"])
    assert resolve(lookup, "T3") == ("T3", [])
    assert resolve(lookup, "T9") == ("T9", [])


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
