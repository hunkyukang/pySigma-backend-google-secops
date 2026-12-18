"""A YARA-L rule longer than SecOps accepts is rejected (#55, T3).

A tenant rejected a rule of 2,908,030 characters: "provided string is too long: 2908030, max rule characters:
1000000". The backend checks the finished rule's length, in YARA-L only; UDM search has no known limit.
"""

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.yara_l_sections import MAX_RULE_CHARACTERS

RULE = """
title: Long
logsource:
    product: nosuchproduct
detection:
    sel:
        principal.hostname: '{value}'
    condition: sel
"""

# The rule text without the value: everything the backend writes around it.
FRAME = len('rule sigma_long {\n  meta:\n    rule_name = "Long"\n\n  events:\n') + len(
    '    $event1.principal.hostname = "" nocase\n\n  condition:\n    $event1\n}'
)


def _rule(length: int) -> SigmaCollection:
    return SigmaCollection.from_yaml(RULE.format(value="a" * (length - FRAME)))


def test_the_limit_is_one_million_characters():
    assert MAX_RULE_CHARACTERS == 1_000_000


def test_a_rule_of_exactly_the_limit_is_written():
    value = "a" * (MAX_RULE_CHARACTERS - FRAME)
    assert SecOpsBackend(secops_udm_pipeline()).convert(_rule(MAX_RULE_CHARACTERS), "yara_l") == [
        'rule sigma_long {\n  meta:\n    rule_name = "Long"\n\n  events:\n'
        f'    $event1.principal.hostname = "{value}" nocase\n\n  condition:\n    $event1\n}}'
    ]


def test_a_rule_one_character_over_the_limit_is_rejected():
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(secops_udm_pipeline()).convert(_rule(MAX_RULE_CHARACTERS + 1), "yara_l")
    assert str(error.value) == (
        "The YARA-L rule is 1,000,001 characters long, more than the 1,000,000 characters SecOps accepts in a rule"
    )


def test_a_rule_over_the_limit_is_collected_with_collect_errors():
    backend = SecOpsBackend(secops_udm_pipeline(), collect_errors=True)
    assert backend.convert(_rule(MAX_RULE_CHARACTERS + 1), "yara_l") == []
    assert [str(error) for _, error in backend.errors] == [
        "The YARA-L rule is 1,000,001 characters long, more than the 1,000,000 characters SecOps accepts in a rule"
    ]


def test_the_default_format_has_no_limit():
    value = "a" * (MAX_RULE_CHARACTERS + 1 - FRAME)
    assert SecOpsBackend(secops_udm_pipeline()).convert(_rule(MAX_RULE_CHARACTERS + 1)) == [
        f'principal.hostname = "{value}" nocase'
    ]
