"""The rule catalog and the completeness of its tests.

The first tests check the catalog itself: forty rules, each with a severity,
an evidence status, plain-language texts, remediation, verification steps, and
references, and each owned by exactly one check group.

The last test is the ledger check. Every group test declares, with
`@covers(rule_id, "fires" | "silent")`, which rule it exercises with the rule
firing and with the rule staying silent. The ledger is compared with the
catalog, so a rule cannot lose its positive or its negative case without this
test failing.
"""

from __future__ import annotations

import re

import pytest

from app.scanner.checks import CHECKS, GROUP_ORDER
from app.scanner.checks.base import GroupResult
from app.scanner.models import FindingCandidate
from app.scanner.rules import (
    CATALOG_VERSION,
    EVIDENCE_MEANING,
    RULES_BY_GROUP,
    SEVERITY_MEANING,
    all_rules,
    get_rule,
)

# Importing the group tests registers what they declare.
from tests.scanner import (  # noqa: F401  (imported for the side effect)
    test_content_group,
    test_cookies_group,
    test_dns_group,
    test_headers_group,
    test_https_group,
    test_tls_group,
)
from tests.support.scanner import DECLARED

RULE_ID = re.compile(r"^(TLS|HTTP|HDR|CKI|DNS|CFG)-\d{3}$")


def test_the_catalog_has_forty_rules_with_unique_ids() -> None:
    rules = all_rules()

    assert len(rules) == 40
    assert len({rule.id for rule in rules}) == 40
    assert all(RULE_ID.match(rule.id) for rule in rules)


def test_every_rule_belongs_to_exactly_one_check_group() -> None:
    catalog_groups = {group: {rule.id for rule in rules} for group, rules in RULES_BY_GROUP.items()}
    assert sum(len(rule_ids) for rule_ids in catalog_groups.values()) == 40

    for group, rule_ids in catalog_groups.items():
        assert group in CHECKS
        assert set(CHECKS[group].rules) == rule_ids
    for group in GROUP_ORDER:
        # The metadata group owns no rule: it reports components, never findings.
        assert (group in catalog_groups) == bool(CHECKS[group].rules), group


def test_every_rule_has_complete_texts() -> None:
    for rule in all_rules():
        assert rule.severity in SEVERITY_MEANING, rule.id
        assert rule.evidence_status in EVIDENCE_MEANING, rule.id
        assert rule.evidence_status != "version_indicator", rule.id  # not produced in Phase 1
        for text in (rule.title, rule.description, rule.rationale, rule.remediation, rule.verification_steps):
            assert text.strip(), rule.id
        assert rule.references, rule.id
        assert all(reference.name and reference.url.startswith("https://") for reference in rule.references), rule.id
        assert re.match(r"^\d+\.\d+\.\d+$", rule.version), rule.id


def test_the_catalog_version_is_recorded() -> None:
    assert re.match(r"^\d+\.\d+\.\d+$", CATALOG_VERSION)


def test_the_severity_legend_explains_every_severity() -> None:
    assert set(SEVERITY_MEANING) == {"critical", "high", "medium", "low", "info"}
    assert all(text.strip() for text in SEVERITY_MEANING.values())


def test_the_spf_and_dmarc_texts_match_the_apex_only_lookup() -> None:
    """SPF and DMARC are read at the zone apex only, so the finding text must not promise a walk."""
    for rule_id in ("DNS-001", "DNS-004"):
        description = get_rule(rule_id).description
        assert "zone apex" in description, rule_id
        assert "parent domain" not in description, rule_id


def test_the_cookie_rules_are_informational() -> None:
    """A cookie's name is never proof of its purpose, so no cookie rule is more than informational."""
    for rule_id in CHECKS["cookies"].rules:
        assert get_rule(rule_id).severity == "info"


def test_a_finding_carries_a_rule_id_and_evidence_and_no_text() -> None:
    fields = {field.name for field in FindingCandidate.__dataclass_fields__.values()}

    assert fields == {"rule_id", "host", "discriminator", "evidence", "url"}


def test_a_check_cannot_emit_a_rule_that_is_not_in_the_catalog() -> None:
    result = GroupResult()

    with pytest.raises(KeyError):
        result.add_finding("TLS-999", "example.com", "", {})


def test_every_rule_has_a_test_where_it_fires_and_a_test_where_it_stays_silent() -> None:
    catalog = {rule.id for rule in all_rules()}

    assert set(DECLARED) <= catalog, f"declared rules that are not in the catalog: {sorted(set(DECLARED) - catalog)}"
    missing_positive = sorted(rule_id for rule_id in catalog if not DECLARED.get(rule_id, {}).get("fires"))
    missing_negative = sorted(rule_id for rule_id in catalog if not DECLARED.get(rule_id, {}).get("silent"))

    assert not missing_positive, f"rules without a test where the rule fires: {missing_positive}"
    assert not missing_negative, f"rules without a test where the rule stays silent: {missing_negative}"
