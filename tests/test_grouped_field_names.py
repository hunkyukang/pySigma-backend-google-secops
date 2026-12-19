"""A rule that writes ``grouped.<alias>`` is treated as writing ``<alias>`` (#148).

On a SecOps tenant, ``grouped.hash = "<hash>"`` is accepted in UDM search and in a YARA-L rule but finds no events,
while ``hash`` and the member fields find them (#55, U5, G8 and G9). The ``secops_udm`` pipeline renames the eight
aliases Google lists under ``grouped`` before the UDM field check, so every later step, the hash step included, sees
the alias. ``grouped.namespace`` isn't one of them and stays an unknown UDM field.
"""

import copy

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.secops import postprocessing, secops_udm_pipeline
from sigma.pipelines.secops.errors import InvalidUDMFieldError
from sigma.pipelines.secops.transformations import GroupedAliasFieldNameTransformation
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation

RULE = """
title: Grouped names
status: test
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        {field}: {value}
    condition: sel
"""

PREFIX = 'metadata.event_type = "PROCESS_LAUNCH" AND '


def _convert(rule: str, output_format: str = "default") -> str:
    queries = SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_yaml(rule), output_format)
    assert len(queries) == 1
    return queries[0]


@pytest.mark.parametrize("alias", ["ip", "domain", "hostname", "user", "email", "file_path", "hash", "process_id"])
def test_grouped_alias_is_written_as_the_alias(alias: str):
    assert _convert(RULE.format(field=f"grouped.{alias}", value="abc")) == f'{PREFIX}{alias} = "abc" nocase'


def test_grouped_hash_loses_its_algorithm_prefix_like_hash():
    assert _convert(RULE.format(field="grouped.hash", value="'MD5|abc'")) == f'{PREFIX}hash = "abc" nocase'


def test_grouped_namespace_is_still_not_a_udm_field():
    with pytest.raises(InvalidUDMFieldError) as error:
        _convert(RULE.format(field="grouped.namespace", value="abc"))
    assert str(error.value) == (
        "Field 'grouped.namespace' isn't a UDM field, and the secops_udm pipeline didn't map it to one"
    )


def test_grouped_names_in_fields_are_renamed_and_get_no_outcome_line():
    rule = RULE.format(field="principal.hostname", value="h") + "fields:\n    - grouped.hash\n    - grouped.ip\n"
    assert _convert(rule, "yara_l") == (
        "rule grouped_names {\n"
        "  meta:\n"
        '    rule_name = "Grouped names"\n'
        '    status = "test"\n'
        '    fields = "$event1.hash, $event1.ip"\n'
        "\n  events:\n"
        '    $event1.metadata.event_type = "PROCESS_LAUNCH"\n'
        '    $event1.principal.hostname = "h" nocase\n'
        "\n  condition:\n"
        "    $event1\n"
        "}"
    )


def test_grouped_name_in_fields_gets_no_outcome_line_without_the_secops_pipeline():
    # A pipeline of its own, which doesn't rename grouped.hash: the outcome step still leaves it out, because
    # grouped.<alias> finds no events (#55, G9). principal.hostname shows that other fields still get a line.
    pipeline = ProcessingPipeline(items=[ProcessingItem(FieldMappingTransformation({"Host": "principal.hostname"}))])
    rule = RULE.format(field="principal.hostname", value="h") + "fields:\n    - grouped.hash\n    - Host\n"
    queries = SecOpsBackend(pipeline).convert(SigmaCollection.from_yaml(rule), "yara_l")
    assert queries == [
        "rule grouped_names {\n"
        "  meta:\n"
        '    rule_name = "Grouped names"\n'
        '    status = "test"\n'
        '    fields = "$event1.grouped.hash, $event1.principal.hostname"\n'
        "\n  events:\n"
        '    $event1.principal.hostname = "h" nocase\n'
        "\n  outcome:\n"
        "    $field_principal_hostname = array_distinct($event1.principal.hostname)\n"
        "\n  condition:\n"
        "    $event1\n"
        "}"
    ]


def test_only_names_that_are_also_grouped_aliases_are_renamed():
    # A name the schema lists under grouped but not in GroupedFields isn't an alias the backend knows, so it isn't
    # renamed. The bundled schema has no such name and the backend can't be given another schema for the pipeline,
    # so no converted query can show this; the mapping is what the pipeline step applies.
    schema = {"TopLevelFields": {"grouped": {"hash": {}, "extra": {}}}, "GroupedFields": {"hash": [], "namespace": []}}
    assert GroupedAliasFieldNameTransformation(schema).mapping == {"grouped.hash": "hash"}


def test_a_grouped_name_that_isnt_an_alias_keeps_its_outcome_line(monkeypatch: pytest.MonkeyPatch):
    # The outcome step leaves out grouped.<name> only for a name in GroupedFields. With hash taken out of that list,
    # grouped.hash is an ordinary string field of the schema and gets its line.
    schema = copy.deepcopy(postprocessing._UDM_SCHEMA)
    del schema["GroupedFields"]["hash"]
    monkeypatch.setattr(postprocessing, "_UDM_SCHEMA", schema)
    pipeline = ProcessingPipeline(items=[ProcessingItem(FieldMappingTransformation({"Host": "principal.hostname"}))])
    rule = RULE.format(field="principal.hostname", value="h") + "fields:\n    - grouped.hash\n"
    queries = SecOpsBackend(pipeline).convert(SigmaCollection.from_yaml(rule), "yara_l")
    assert queries == [
        "rule grouped_names {\n"
        "  meta:\n"
        '    rule_name = "Grouped names"\n'
        '    status = "test"\n'
        '    fields = "$event1.grouped.hash"\n'
        "\n  events:\n"
        '    $event1.principal.hostname = "h" nocase\n'
        "\n  outcome:\n"
        "    $field_grouped_hash = array_distinct($event1.grouped.hash)\n"
        "\n  condition:\n"
        "    $event1\n"
        "}"
    ]
