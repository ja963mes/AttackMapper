"""Rebuild the lookup tables in data/ from MITRE's source files.

Run from the project root:  python -m attackmapper.build_data
Needs data/1000.csv (CAPEC) and data/enterprise-attack-20.1.json (ATT&CK STIX).
"""
import json

from . import attack
from . import capec
from .chain import DATA_DIR


def main():
    capec_csv = DATA_DIR / "1000.csv"
    capec.save_json(capec.build_cwe_to_capec(capec_csv), DATA_DIR / "cwe_to_capec.json")
    capec.save_json(capec.build_capec_to_attack(capec_csv), DATA_DIR / "capec_to_attack.json")

    with open(DATA_DIR / "enterprise-attack-20.1.json", encoding="utf-8") as f:
        stix = json.load(f)
    capec.save_json(attack.build_technique_lookup(stix), DATA_DIR / "attack_techniques.json")
    print("Rebuilt cwe_to_capec.json, capec_to_attack.json, attack_techniques.json")


if __name__ == "__main__":
    main()
