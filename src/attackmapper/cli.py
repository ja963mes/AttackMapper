"""Command line: attackmapper requirements.txt -o out/

Writes <name>_layer.json (ATT&CK Navigator) and <name>_report.md to the output folder.
"""
import argparse
import sys
from pathlib import Path

from . import chain
from . import output
from .osv import OSVError
from .requirements_parser import RequirementsError, parse_requirements


class UserError(Exception):
    """Something the user can fix. Printed as one line, no traceback."""


def plural(n, word, many=None):
    return f"{n} {word if n == 1 else (many or word + 's')}"


def build_parser():
    parser = argparse.ArgumentParser(
        prog="attackmapper",
        description="Turn a pinned requirements.txt into an ATT&CK attack map and report.",
    )
    parser.add_argument("requirements", type=Path, help="requirements file with pinned versions (pkg==1.2.3)")
    parser.add_argument("-o", "--out", type=Path, default=Path("out"),
                        help="folder for the Navigator layer and report (default: out)")
    return parser


def read_packages(path):
    if not path.exists():
        raise UserError(f"file not found: {path}")
    if path.is_dir():
        raise UserError(f"{path} is a folder, not a requirements file")
    try:
        packages, skipped = parse_requirements(path)
    except RequirementsError as e:
        raise UserError(f"{e.path}, line {e.line_no}: could not parse {e.line!r}. "
                        "Fix or remove that line and try again.") from None
    except UnicodeDecodeError:
        raise UserError(f"could not read {path}: it isn't UTF-8 or UTF-16 text") from None

    if not packages and not skipped:
        raise UserError(f"{path} is empty: no requirements found")
    if not packages:
        lines = "\n".join(f"  {s.line}  ({s.reason})" for s in skipped)
        raise UserError(f"no pinned packages in {path}. Pin each one with == (for example django==3.2.0).\n"
                        f"Skipped lines:\n{lines}")
    return packages, skipped


def run(path, out_dir):
    packages, skipped = read_packages(path)
    tables = chain.load_tables()
    try:
        result = chain.map_packages(packages, tables)
    except OSVError as e:
        raise UserError(f"{e}. Check your internet connection and try again.") from None
    ranked = chain.score(result.findings, tables.techniques)

    layer = output.build_layer(ranked, result.findings, path.name)
    report = output.build_report(path.name, packages, skipped, result, ranked)
    try:
        layer_path, report_path = output.write_outputs(out_dir, path.stem, layer, report)
    except OSError as e:
        raise UserError(f"could not write to {out_dir}: {e.strerror}") from None

    total = sum(len(v) for v in result.vulnerabilities.values())
    reached = len({f.vuln_id for f in result.findings})
    print(f"{plural(len(packages), 'package')}, {plural(total, 'vulnerability', 'vulnerabilities')}, "
          f"{reached} reach ATT&CK, {plural(len(ranked), 'technique')}")
    if skipped:
        print(f"{plural(len(skipped), 'line')} skipped (listed in the report)")
    print(f"Wrote {layer_path}")
    print(f"Wrote {report_path}")


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        run(args.requirements, args.out)
    except UserError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("stopped", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
