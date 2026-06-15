"""Minimal offline MITRE ATT&CK technique reference.

A tiny embedded lookup table keeps reports human-readable without any network
dependency on the ATT&CK STIX bundle. Only techniques referenced by the
built-in rule pack are included.
"""

from __future__ import annotations

#: Technique ID -> short human-readable name.
TECHNIQUES: dict[str, str] = {
    "T1003": "OS Credential Dumping",
    "T1027": "Obfuscated Files or Information",
    "T1033": "System Owner/User Discovery",
    "T1036": "Masquerading",
    "T1053": "Scheduled Task/Job",
    "T1059": "Command and Scripting Interpreter",
    "T1070": "Indicator Removal",
    "T1071": "Application Layer Protocol",
    "T1078": "Valid Accounts",
    "T1082": "System Information Discovery",
    "T1098": "Account Manipulation",
    "T1105": "Ingress Tool Transfer",
    "T1110": "Brute Force",
    "T1136": "Create Account",
    "T1190": "Exploit Public-Facing Application",
    "T1505": "Server Software Component",
    "T1543": "Create or Modify System Process",
    "T1548": "Abuse Elevation Control Mechanism",
    "T1552": "Unsecured Credentials",
    "T1562": "Impair Defenses",
    "T1571": "Non-Standard Port",
    "T1595": "Active Scanning",
}


def technique_name(technique_id: str) -> str:
    """Return the human-readable name for ``technique_id`` (sub-technique aware)."""
    base = technique_id.split(".", 1)[0]
    return TECHNIQUES.get(base, "Unknown Technique")
