def map_mitre_attack(assessment: dict) -> list[dict]:
    """Return MITRE ATT&CK candidates supported by detection findings."""
    rule_ids = {finding["rule_id"] for finding in assessment["findings"]}
    supporting_rules = ("R001", "R003")

    if not rule_ids.issuperset(supporting_rules):
        return []

    return [
        {
            "technique_id": "T1566.002",
            "name": "Spearphishing Link",
            "status": "candidate",
            "evidence_rule_ids": list(supporting_rules),
        }
    ]