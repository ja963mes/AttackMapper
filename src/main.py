"""Quick end-to-end run, until the real command line (milestone 7).

Run from the project root:  python src/main.py path/to/requirements.txt
Writes out/<name>_layer.json (ATT&CK Navigator) and out/<name>_report.md.
"""
import sys
from pathlib import Path

import chain
import output
from requirements_parser import parse_requirements


def main(path):
    path = Path(path)
    packages, skipped = parse_requirements(path)
    tables = chain.load_tables()
    result = chain.map_packages(packages, tables)
    ranked = chain.score(result.findings, tables.techniques)

    name = path.stem
    layer = output.build_layer(ranked, result.findings, path.name)
    report = output.build_report(path.name, packages, skipped, result, ranked)
    layer_path, report_path = output.write_outputs(Path("out"), name, layer, report)

    total = sum(len(v) for v in result.vulnerabilities.values())
    reached = len({f.vuln_id for f in result.findings})
    print(f"{len(packages)} packages, {total} vulnerabilities, {reached} reach ATT&CK, {len(ranked)} techniques")
    print(f"Wrote {layer_path}")
    print(f"Wrote {report_path}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python src/main.py requirements.txt")
    main(sys.argv[1])
