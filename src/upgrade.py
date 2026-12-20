"""Upgrade advice: which version of a package closes its known vulnerabilities.

Uses the ECOSYSTEM version ranges in each OSV record, e.g.
[{"introduced": "3.2"}, {"fixed": "3.2.13"}].
"""
from packaging.version import InvalidVersion, Version


def _version(text):
    try:
        return Version(text)
    except InvalidVersion:
        return None


def _sorted_events(events):
    """Events in version order. OSV doesn't promise any order."""
    keyed = []
    for event in events:
        for kind, text in event.items():
            v = _version(text)
            if v is not None:
                keyed.append((v, kind))
    keyed.sort(key=lambda e: e[0])
    return keyed


def is_affected(ranges, version):
    """True if version falls inside any of the ranges."""
    v = _version(version)
    if v is None:
        return False
    for events in ranges:
        affected = False
        for at, kind in _sorted_events(events):
            if kind == "introduced" and v >= at:
                affected = True
            elif kind == "fixed" and v >= at:
                affected = False
            elif kind == "last_affected" and v > at:
                affected = False
        if affected:
            return True
    return False


def fixed_versions(ranges, after):
    """Every final-release fixed version newer than `after`."""
    start = _version(after)
    found = set()
    for events in ranges:
        for at, kind in _sorted_events(events):
            if kind == "fixed" and not at.is_prerelease and (start is None or at > start):
                found.add(at)
    return found


def advise(vulns, version):
    """Pick the upgrade target for one package.

    vulns: Vulnerability items (each with .id and .ranges).
    Returns {"target", "closes", "still_open", "no_fix"}. The target is the
    lowest fixed version that closes as many of the vulnerabilities as any
    version can. "no_fix" lists those with no fixed version newer than the
    current one.
    """
    candidates = set()
    no_fix = []
    for vuln in vulns:
        fixes = fixed_versions(vuln.ranges, version)
        if fixes:
            candidates |= fixes
        else:
            no_fix.append(vuln.id)

    best, best_closed = None, []
    for candidate in sorted(candidates):
        closed = [v.id for v in vulns if not is_affected(v.ranges, str(candidate))]
        if len(closed) > len(best_closed):
            best, best_closed = candidate, closed

    still_open = [v.id for v in vulns if v.id not in best_closed]
    return {
        "target": str(best) if best else None,
        "closes": best_closed,
        "still_open": still_open,
        "no_fix": no_fix,
    }
