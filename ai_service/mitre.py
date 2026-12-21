"""Verified MITRE ATT&CK and MITRE ATLAS mappings for Phase 4 rules."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MitreTechnique:
    """Verified MITRE technique reference."""

    mitre_id: str
    mitre_name: str
    tactic: str
    framework: str = "MITRE ATT&CK"


MITRE_TECHNIQUES: dict[str, MitreTechnique] = {
    "brute_force": MitreTechnique(
        mitre_id="T1110",
        mitre_name="Brute Force",
        tactic="Credential Access",
    ),
    "credential_stuffing": MitreTechnique(
        mitre_id="T1110.004",
        mitre_name="Brute Force: Credential Stuffing",
        tactic="Credential Access",
    ),
    "scanning": MitreTechnique(
        mitre_id="T1595",
        mitre_name="Active Scanning",
        tactic="Reconnaissance",
    ),
    "sql_injection": MitreTechnique(
        mitre_id="T1190",
        mitre_name="Exploit Public-Facing Application",
        tactic="Initial Access",
    ),
    "command_injection": MitreTechnique(
        mitre_id="T1059",
        mitre_name="Command and Scripting Interpreter",
        tactic="Execution",
    ),
    "path_traversal": MitreTechnique(
        mitre_id="T1083",
        mitre_name="File and Directory Discovery",
        tactic="Discovery",
    ),
    "metadata_probing": MitreTechnique(
        mitre_id="T1552.005",
        mitre_name="Unsecured Credentials: Cloud Instance Metadata API",
        tactic="Credential Access",
    ),
    "download_attempt": MitreTechnique(
        mitre_id="T1105",
        mitre_name="Ingress Tool Transfer",
        tactic="Command and Control",
    ),
    "suspicious_upload": MitreTechnique(
        mitre_id="T1105",
        mitre_name="Ingress Tool Transfer",
        tactic="Command and Control",
    ),
    "prompt_injection": MitreTechnique(
        mitre_id="AML.T0051.001",
        mitre_name="LLM Prompt Injection: Indirect",
        tactic="Initial Access",
        framework="MITRE ATLAS",
    ),
}


def get_mitre_technique(detection_type: str) -> MitreTechnique:
    """Return the verified MITRE mapping for a detection type."""
    if detection_type not in MITRE_TECHNIQUES:
        raise KeyError(f"Unknown detection_type for MITRE mapping: {detection_type}")
    return MITRE_TECHNIQUES[detection_type]
