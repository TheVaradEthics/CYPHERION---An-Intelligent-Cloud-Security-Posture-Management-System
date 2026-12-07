"""Rules layer — re-export of the canonical catalogue.

The catalogue itself lives in app/services/rule_catalog.py (plain data,
42 rules). This package is the import surface for the rules layer so new
code imports from app.rules instead of reaching into services.
"""
from app.services.rule_catalog import (
    CIS_BENCHMARK_VERSION,
    CIS_UNVERIFIED_NOTE,
    RULE_CATALOG,
    SEVERITY_WEIGHTS,
    get_rule,
)

__all__ = [
    "CIS_BENCHMARK_VERSION",
    "CIS_UNVERIFIED_NOTE",
    "RULE_CATALOG",
    "SEVERITY_WEIGHTS",
    "get_rule",
    "get_rules_by_service",
    "rules_for_service",
]


def get_rules_by_service(service: str) -> list[dict]:
    """All enabled rules for one service (e.g. "S3")."""
    return [r for r in RULE_CATALOG if r["service"] == service]


def rules_for_service(service: str, rules: list[dict] | None = None) -> list[dict]:
    """Filter a caller-supplied rule list (defaults to the catalogue) by service."""
    return [r for r in (rules if rules is not None else RULE_CATALOG) if r["service"] == service]
