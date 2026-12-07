"""Threat-intel layer: MITRE ATT&CK enrichment (static mapping + provider interface)."""
from app.threat_intel.mitre import (
    DEFAULT_PROVIDER,
    TECHNIQUES,
    StaticMitreProvider,
    ThreatIntelProvider,
    enrich_finding,
    lookup_technique,
)

__all__ = [
    "DEFAULT_PROVIDER",
    "TECHNIQUES",
    "StaticMitreProvider",
    "ThreatIntelProvider",
    "enrich_finding",
    "lookup_technique",
]
