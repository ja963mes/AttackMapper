from pathlib import Path

from attackmapper.ctid import build_cwe_lookup, label, load_cwe_lookup, techniques
from attackmapper.mapping import techniques_for_cwe

DATA_FILE = Path(__file__).parent.parent / "data" / "ctid_vuln_types.json"

SAMPLE = {
    "types": {
        "SQL Injection": {
            "cwes": ["CWE-89"],
            "exploitation": [], "primary": ["T1059"], "secondary": ["T1005", "T1059"],
        },
        "Uncontrolled Resource Consumption": {
            "cwes": ["CWE-400"],
            "exploitation": [], "primary": ["T1499"], "secondary": [],
        },
    },
    "inferred": {
        "CWE-1333": {"type": "Uncontrolled Resource Consumption", "via": ["CWE-407", "CWE-405", "CWE-400"]},
    },
}


def test_direct_match():
    entry = build_cwe_lookup(SAMPLE)["CWE-89"]
    assert entry["type"] == "SQL Injection"
    assert entry["via"] == []
    assert techniques(entry) == ["T1059", "T1005"]
    assert label(entry) == "CTID: SQL Injection"


def test_inferred_match_borrows_parent_and_says_so():
    entry = build_cwe_lookup(SAMPLE)["CWE-1333"]
    assert techniques(entry) == ["T1499"]
    assert label(entry) == "CTID: Uncontrolled Resource Consumption (via CWE-400)"


def test_inferred_entry_does_not_change_parent():
    lookup = build_cwe_lookup(SAMPLE)
    assert lookup["CWE-400"]["via"] == []


def test_unmapped_cwe_is_absent():
    assert "CWE-347" not in build_cwe_lookup(SAMPLE)


def test_combined_keeps_every_source():
    cwe_to_capec = {"CWE-89": ["CAPEC-66"]}
    capec_to_attack = {"CAPEC-66": ["T1005"]}
    result = techniques_for_cwe("CWE-89", cwe_to_capec, capec_to_attack, build_cwe_lookup(SAMPLE))
    assert result == {
        "T1005": ["CAPEC-66", "CTID: SQL Injection"],
        "T1059": ["CTID: SQL Injection"],
    }


def test_combined_with_no_links():
    assert techniques_for_cwe("CWE-347", {}, {}, build_cwe_lookup(SAMPLE)) == {}


def test_real_data_file_loads():
    lookup = load_cwe_lookup(DATA_FILE)
    assert techniques(lookup["CWE-89"])
    assert techniques(lookup["CWE-79"])
    assert lookup["CWE-1333"]["via"][-1] == "CWE-400"
    assert lookup["CWE-407"]["via"][-1] == "CWE-400"
    for entry in lookup.values():
        assert techniques(entry), entry["type"] + " has no techniques"
