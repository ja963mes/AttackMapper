def technique_id(obj):
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None

def build_replacements(strix):
    """{old technique ID: new technique ID}, from ATT&CK's revoked-by relationships."""
    ids = {}
    for obj in strix["objects"]:
        if obj["type"] == "attack-pattern" and "id" in obj:
            ids[obj["id"]] = technique_id(obj)

    replacements = {}
    for obj in strix["objects"]:
        if obj["type"] != "relationship" or obj.get("relationship_type") != "revoked-by":
            continue
        old = ids.get(obj["source_ref"])
        new = ids.get(obj["target_ref"])
        if old and new:
            replacements[old] = new
    return replacements


def build_technique_lookup(strix):
    replacements = build_replacements(strix)
    lookup = {}
    for obj in strix["objects"]:
        if obj["type"] != 'attack-pattern':
            continue
        tid = technique_id(obj)
        if tid is None:
            continue
        tactics =[]
        for phase in obj.get("kill_chain_phases", []):
            tactics.append(phase["phase_name"])
        if obj.get("revoked", False) or obj.get("x_mitre_deprecated", False):
            status = "retired"
        else:
            status = "active"
        lookup[tid] = {"name": obj["name"], "tactics": tactics, "status": status}
        if status == "retired" and tid in replacements:
            lookup[tid]["replaced_by"] = replacements[tid]

    return lookup


def resolve(lookup, tid):
    """Follow retired techniques to their current replacement.

    Returns (current ID, [retired IDs passed through, oldest first]).
    """
    passed = []
    while tid in lookup and "replaced_by" in lookup[tid] and tid not in passed:
        passed.append(tid)
        tid = lookup[tid]["replaced_by"]
    return tid, passed

def get_technique(lookup, tid):
    if tid in lookup:
        return lookup[tid]
    return {"name": "no value", "tactics": [], "status": "unknown"}