"""Milestone 6: the ATT&CK Navigator layer and the Markdown report."""
import json
from collections import Counter
from datetime import date

from . import chain
from . import upgrade

ATTACK_VERSION = "20"
LAYER_FORMAT = "4.5"
GRADIENT = ["#fbe7e2", "#c8371e"]  # light for low scores, dark red for high
MAX_COMMENT_PATHS = 25


def path_line(f):
    """One finding as text: 'django 3.2.0 > GHSA-... > CWE-89 > CTID: SQL Injection'."""
    line = f"{f.package} {f.version} > {f.vuln_id} > {f.cwe} > {f.source}"
    if f.replaces:
        line += f" (replaces retired {', '.join(f.replaces)})"
    return line


def _paths_by_technique(findings):
    by = {}
    for f in findings:
        lines = by.setdefault(f.technique, [])
        line = path_line(f)
        if line not in lines:
            lines.append(line)
    return by


def build_layer(ranked, findings, name):
    """An ATT&CK Navigator layer: one scored technique per entry, paths in the comment."""
    paths = _paths_by_technique(findings)
    techniques = []
    for t in ranked:
        lines = paths[t["technique"]]
        comment = "\n".join(lines[:MAX_COMMENT_PATHS])
        if len(lines) > MAX_COMMENT_PATHS:
            comment += f"\n...and {len(lines) - MAX_COMMENT_PATHS} more"
        techniques.append({
            "techniqueID": t["technique"],
            "score": t["score"],
            "comment": comment,
            "enabled": True,
        })

    # Expand parent techniques so scored sub-techniques are visible.
    parents = {t["technique"].split(".")[0] for t in ranked if "." in t["technique"]}
    scored = {t["technique"] for t in ranked}
    for parent in sorted(parents):
        if parent in scored:
            next(e for e in techniques if e["techniqueID"] == parent)["showSubtechniques"] = True
        else:
            techniques.append({"techniqueID": parent, "showSubtechniques": True, "enabled": True})

    top = max((t["score"] for t in ranked), default=1)
    return {
        "name": f"AttackMapper: {name}",
        "versions": {"attack": ATTACK_VERSION, "layer": LAYER_FORMAT},
        "domain": "enterprise-attack",
        "description": "Techniques that known vulnerabilities in these dependencies could enable. "
                       "Score = distinct vulnerabilities reaching the technique. Shows exposure, not proof of exploitability.",
        "sorting": 3,
        "techniques": techniques,
        "gradient": {"colors": GRADIENT, "minValue": 0, "maxValue": top},
        "legendItems": [],
        "metadata": [{"name": "generated", "value": date.today().isoformat()}],
    }


def _table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    for row in rows:
        out.append("| " + " | ".join(str(c).replace("|", "\\|") for c in row) + " |")
    return out


def build_report(name, packages, skipped, result, ranked, top_n=10):
    """The Markdown report: summary, upgrade advice, top techniques with paths, dead ends, skipped lines."""
    total = sum(len(v) for v in result.vulnerabilities.values())
    reached = len({f.vuln_id for f in result.findings})
    paths = _paths_by_technique(result.findings)
    lines = [
        f"# AttackMapper report: {name}",
        "",
        f"Generated {date.today().isoformat()}. Data: Enterprise ATT&CK 20.1, CAPEC 3.9, "
        "MITRE CTID vulnerability-type mappings, OSV.",
        "",
        "## Summary",
        "",
        f"- **{len(packages)}** pinned package{'' if len(packages) == 1 else 's'}, **{total}** known vulnerabilities",
        f"- **{reached}** of those reach at least one ATT&CK technique",
        f"- **{len(ranked)}** techniques on the map",
        "",
        "This shows exposure, not proof: a technique is listed because a known vulnerability "
        "in a dependency could enable it, whether or not your code uses the vulnerable feature.",
    ]

    # Upgrade advice
    lines += ["", "## Upgrade advice", ""]
    rows, no_fix = [], []
    for pkg in packages:
        vulns = result.vulnerabilities.get(pkg.name, [])
        if not vulns:
            continue
        advice = upgrade.advise(vulns, pkg.val)
        target = advice["target"] or "no fix listed"
        rows.append([pkg.name, pkg.val, target, f"{len(advice['closes'])} of {len(vulns)}"])
        no_fix += [(pkg.name, v) for v in advice["no_fix"]]
    if rows:
        lines += _table(["Package", "Current", "Upgrade to", "Closes"], rows)
        lines += ["", "The target is the lowest version that closes as many known vulnerabilities as any "
                  "version can. Check it for newer advisories before upgrading."]
        if no_fix:
            lines += ["", "No fixed version listed yet:", ""]
            lines += [f"- {pkg}: {vid}" for pkg, vid in no_fix]
    else:
        lines.append("No known vulnerabilities, so nothing to upgrade.")

    # Techniques
    lines += ["", "## Top techniques", ""]
    if ranked:
        lines += _table(
            ["Score", "Technique", "Name", "Tactics"],
            [[t["score"], t["technique"], t["name"], ", ".join(t["tactics"])] for t in ranked],
        )
        lines += ["", "Score = distinct vulnerabilities that reach the technique.", ""]
        for t in ranked[:top_n]:
            lines += [f"### {t['technique']} {t['name']} (score {t['score']})", ""]
            lines += [f"- {p}" for p in paths[t["technique"]]]
            lines.append("")
    else:
        lines.append("No techniques reached.")

    # Dead ends
    lines += ["## Dead ends", ""]
    counts = Counter(d.stage for d in result.dead_ends)
    if counts:
        lines += _table(["Stopped at", "Count"], [[stage, n] for stage, n in counts.items()])
        no_attack = [d for d in result.dead_ends if d.stage == chain.NO_ATTACK]
        if no_attack:
            lines += ["", "Vulnerabilities whose weakness reaches no technique:", ""]
            lines += [f"- {d.package} {d.version}: {d.vuln_id} ({', '.join(d.cwes)})" for d in no_attack]
    else:
        lines.append("None: every vulnerability reached a technique.")

    # Skipped
    if skipped:
        lines += ["", "## Skipped lines", ""]
        lines += [f"- `{s.line}`: {s.reason}" for s in skipped]

    return "\n".join(lines) + "\n"


def write_outputs(out_dir, name, layer, report):
    out_dir.mkdir(parents=True, exist_ok=True)
    layer_path = out_dir / f"{name}_layer.json"
    report_path = out_dir / f"{name}_report.md"
    with open(layer_path, "w", encoding="utf-8") as f:
        json.dump(layer, f, indent=2)
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(report)
    return layer_path, report_path
