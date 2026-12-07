"""MITRE ATT&CK enrichment for findings.

Only technique IDs we are sure are real are used here:
- T1078 Valid Accounts (incl. T1078.004 SSH)
- T1580 Cloud Infrastructure Discovery
- T1526 Cloud Service Discovery
- T1552 Unsecured Credentials
- T1530 Data from Cloud Storage
- T1110 Brute Force

The provider interface (ThreatIntelProvider) is a real Python class with a
documented interface so a live feed can be plugged in later; the default
implementation is the static mapping below — no network calls, no fake
"live feed" data.
"""
from __future__ import annotations

from abc import ABC, abstractmethod

TECHNIQUES: dict[str, dict] = {
    "T1078": {"id": "T1078", "name": "Valid Accounts", "tactic": "Initial Access",
              "description": "Adversaries may obtain and abuse credentials of existing accounts."},
    "T1078.004": {"id": "T1078.004", "name": "Valid Accounts: SSH", "tactic": "Initial Access",
                  "description": "Adversaries may use SSH with valid credentials to gain remote access."},
    "T1580": {"id": "T1580", "name": "Cloud Infrastructure Discovery", "tactic": "Discovery",
              "description": "Adversaries may attempt to discover cloud infrastructure and services."},
    "T1526": {"id": "T1526", "name": "Cloud Service Discovery", "tactic": "Discovery",
              "description": "Adversaries may attempt to discover cloud services and resources."},
    "T1552": {"id": "T1552", "name": "Unsecured Credentials", "tactic": "Credential Access",
              "description": "Adversaries may search for unsecured credentials in the environment."},
    "T1530": {"id": "T1530", "name": "Data from Cloud Storage", "tactic": "Collection",
              "description": "Adversaries may access data from cloud storage objects."},
    "T1110": {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access",
              "description": "Adversaries may use brute force to guess credentials."},
}


class ThreatIntelProvider(ABC):
    """Interface for threat-intel enrichment. Implementations must return
    only technique IDs present in TECHNIQUES (or an empty list) — unknown
    IDs are dropped by enrich_finding, never passed through."""

    @abstractmethod
    def lookup_technique(self, technique_id: str) -> dict | None:
        """Return {id, name, tactic, description} for a technique, or None."""

    @abstractmethod
    def enrich_finding(self, finding) -> list[dict]:
        """Return the finding's ATT&CK technique refs (id, name, tactic)."""

    @abstractmethod
    def list_techniques(self) -> list[dict]:
        """All techniques this provider knows about."""


class StaticMitreProvider(ThreatIntelProvider):
    """Static, offline MITRE ATT&CK mapping (the default provider)."""

    def lookup_technique(self, technique_id: str) -> dict | None:
        return dict(TECHNIQUES[technique_id]) if technique_id in TECHNIQUES else None

    def enrich_finding(self, finding) -> list[dict]:
        if isinstance(finding, dict):
            ids = finding.get("mitre_techniques") or []
        else:
            ids = getattr(finding, "mitre_techniques", None) or []
        refs = []
        for tid in ids:
            tech = self.lookup_technique(str(tid))
            if tech is not None:
                refs.append({"id": tech["id"], "name": tech["name"], "tactic": tech["tactic"]})
        return refs

    def list_techniques(self) -> list[dict]:
        return [dict(v) for v in TECHNIQUES.values()]


DEFAULT_PROVIDER = StaticMitreProvider()


def enrich_finding(finding, provider: ThreatIntelProvider | None = None) -> list[dict]:
    """Technique refs for one finding (dict or SecurityFinding ORM object)."""
    return (provider or DEFAULT_PROVIDER).enrich_finding(finding)


def lookup_technique(technique_id: str) -> dict | None:
    return DEFAULT_PROVIDER.lookup_technique(technique_id)
