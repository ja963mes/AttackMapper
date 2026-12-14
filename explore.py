import json
from src import attack

# Load the ATT&CK JSON file into a Python dictionary.
with open("data/enterprise-attack-20.1.json", encoding="utf-8") as f:
    strix = json.load(f)

with open("data/capec_to_attack.json", encoding = "utf-8") as c:
    capec = json.load(c)

# Show the top-level keys. The "objects" key holds the list we'll loop over.
print(strix.keys())

# Count objects by type. A type starts at zero the first time we see it.
counts = {}
results = 0
ids = set()
ctids = set()
retired = 0
missing = 0

for obj in capec.values():
    for rec in obj:
        ctids.add(rec)


for obj in strix["objects"]:
    counts[obj["type"]] = counts.get(obj["type"], 0)+1

# Print each type alongside its total.
for obj_type,  count in counts.items():
    print(obj_type, count)


# Count retired techniques and collect their ATT&CK IDs.
for obj in strix["objects"]:
    if obj["type"] != "attack-pattern":
        continue
    if obj.get("revoked", False) or obj.get("x_mitre_deprecated", False):
        results += 1
        tid = attack.technique_id(obj)
        if tid is not None:
            ids.add(tid)

# Check each distinct CAPEC reference against the lookup from the same STIX file.
lookup = attack.build_technique_lookup(strix)
for tid in ctids:
    if tid not in lookup:
        missing += 1
    elif tid in ids:
        retired += 1

print(f'{results}/{counts["attack-pattern"]}')          
print(f"Of {len(ctids)} unique technique IDs referenced by CAPEC:")
print(f"  Retired: {retired}")
print(f"  Missing: {missing}")

for tid in ctids:
    entry = attack.get_technique(lookup, tid)
    if entry["status"] == "unknown":
        missing += 1
    elif entry["status"] == "retired":
        retired += 1
