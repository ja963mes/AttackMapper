# AttackMapper
a tool that turns your dependencies into an attack map

## Limitations

### Not every weakness maps to ATT&CK
AttackMapper links weaknesses (CWE) to attacker techniques (ATT&CK) from two sources:

1. **MITRE's attack patterns (CAPEC).** In CAPEC 3.9, only **149 of 336 CWEs (about 44%)** reach an ATT&CK technique, and common web flaws such as SQL injection and XSS have no link at all.
2. **MITRE CTID's vulnerability-type table** ([Mapping ATT&CK to CVE for Impact](https://github.com/center-for-threat-informed-defense/attack_to_cve), Apache-2.0). It covers SQL injection, XSS, path traversal, SSRF, deserialization and other common types. That table names vulnerability types rather than CWE IDs, so AttackMapper matches each type to its CWE by name. Two links are inferred through the CWE family tree: ReDoS (CWE-1333) and Inefficient Algorithmic Complexity (CWE-407) are treated as Uncontrolled Resource Consumption (CWE-400). The report labels every link with its source.

On django 3.2.0, CAPEC alone maps **16 of 38** advisories. With both sources, **32 of 38** are mapped. The rest have uncommon weaknesses that neither source covers. The report counts them as "no ATT&CK" dead ends, so they are not lost silently.
