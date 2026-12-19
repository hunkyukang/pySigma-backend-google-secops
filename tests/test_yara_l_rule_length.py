"""A YARA-L rule longer than SecOps accepts is rejected (#55, M3).

A tenant rejected a rule of 2,908,030 characters: "provided string is too long: 2908030, max rule characters:
1000000". The backend checks the finished rule's length, in YARA-L only; UDM search has no known limit.
"""

from pathlib import Path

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
        "The YARA-L rule is 1,000,001 characters long, more than the 1,000,000 characters SecOps accepts in a rule. "
        "Put long value lists in a SecOps data table and look them up with `in %table.column` instead"
    )


def test_a_rule_over_the_limit_is_collected_with_collect_errors():
    backend = SecOpsBackend(secops_udm_pipeline(), collect_errors=True)
    assert backend.convert(_rule(MAX_RULE_CHARACTERS + 1), "yara_l") == []
    assert [str(error) for _, error in backend.errors] == [
        "The YARA-L rule is 1,000,001 characters long, more than the 1,000,000 characters SecOps accepts in a rule. "
        "Put long value lists in a SecOps data table and look them up with `in %table.column` instead"
    ]


def test_the_default_format_has_no_limit():
    value = "a" * (MAX_RULE_CHARACTERS + 1 - FRAME)
    assert SecOpsBackend(secops_udm_pipeline()).convert(_rule(MAX_RULE_CHARACTERS + 1)) == [
        f'principal.hostname = "{value}" nocase'
    ]


def test_the_limit_counts_characters_not_bytes():
    # SecOps's message says "max rule characters", but whether it counts characters or UTF-8 bytes is unverified
    # (#55, M7). The backend counts characters, so a rule of the limit in characters is written even when it is
    # longer in UTF-8 bytes. If SecOps counts bytes, such a rule could pass here and be rejected by SecOps.
    value = "\u00e9" * (MAX_RULE_CHARACTERS - FRAME)
    collection = SigmaCollection.from_yaml(RULE.format(value=value))
    assert SecOpsBackend(secops_udm_pipeline()).convert(collection, "yara_l") == [
        'rule sigma_long {\n  meta:\n    rule_name = "Long"\n\n  events:\n'
        f'    $event1.principal.hostname = "{value}" nocase\n\n  condition:\n    $event1\n}}'
    ]


def test_a_rule_over_the_limit_names_the_rule_file(tmp_path: Path):
    # The backend passes the rule's location, which holds only the file. pySigma 2.5.0 fills in the same file for an
    # error raised without one, so this test passes either way; it guards against an error that names no file.
    path = tmp_path / "rule.yml"
    path.write_text(RULE.format(value="a" * (MAX_RULE_CHARACTERS + 1 - FRAME)), encoding="utf-8")
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.load_ruleset([path]), "yara_l")
    assert error.value.source is not None
    assert error.value.source.path == path
