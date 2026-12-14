def technique_id(obj):
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None

def build_technique_lookup(strix):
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

    return lookup

def get_technique(lookup, tid):
    if tid in lookup:
        return lookup[tid]
    return {"name": "no value", "tactics": [], "status": "unknown"}