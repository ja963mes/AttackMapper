"""Quick end-to-end run, until the real command line (milestone 7).

Run from the project root:  python src/main.py path/to/requirements.txt
"""
import sys
from collections import Counter

import chain
from requirements_parser import parse_requirements


def main(path):
    packages, skipped = parse_requirements(path)
    tables = chain.load_tables()
    result = chain.map_packages(packages, tables)
    ranked = chain.score(result.findings, tables.techniques)

    total = sum(len(v) for v in result.vulnerabilities.values())
    reached = len({f.vuln_id for f in result.findings})
    print(f"{len(packages)} packages, {total} vulnerabilities, {reached} reach ATT&CK, {len(ranked)} techniques\n")

    print("Top techniques (score = distinct vulnerabilities):")
    for t in ranked[:15]:
        print(f"  {t['score']:>3}  {t['technique']:<10} {t['name']}")

    print("\nDead ends:")
    for stage, n in Counter(d.stage for d in result.dead_ends).items():
        print(f"  {n:>3}  {stage}")

    if skipped:
        print("\nSkipped lines:")
        for s in skipped:
            print(f"  {s.line}  ({s.reason})")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python src/main.py requirements.txt")
    main(sys.argv[1])
