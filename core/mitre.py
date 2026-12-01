TECHNIQUE_CATALOG = {
    "T1059": "Command and Scripting Interpreter",
    "T1059.001": "PowerShell",
    "T1059.006": "Python",
    "T1105": "Ingress Tool Transfer",
    "T1055": "Process Injection",
    "T1505.003": "Server Software Component: Web Shell",
    "T1092": "External Remote Services",
    "T1200": "Hardware Additions",
}


def resolve_mitre_technique(technique_id: str):
    if not technique_id:
        return None
    name = TECHNIQUE_CATALOG.get(technique_id)
    if not name:
        return {"id": technique_id, "name": technique_id}
    return {"id": technique_id, "name": name}


def map_to_mitre(event):
    mapping = {
        "Untrusted USB Blocked": ["T1092"],
        "Device Approved": ["T1200"],
    }

    ids = mapping.get(event, [])
    return [resolve_mitre_technique(tid) for tid in ids if resolve_mitre_technique(tid)]
