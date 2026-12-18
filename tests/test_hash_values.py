"""Algorithm prefixes on hash values, and where an import hash goes (#110, #15, #87, #95).

Sigma rules write Sysmon's Hashes values as ``ALGO=value`` and sometimes ``ALGO|value``. UDM keeps each digest alone,
so the pipeline's hash step removes the prefix, keeping the value's wildcards, and records MD5, SHA1, SHA256 or
IMPHASH on the value. An IMPHASH value goes to ``target.process.file.file_metadata.pe.import_hash``, the field
Google's WINDOWS_SYSMON parser writes it to. Any other ``ALGO=`` prefix is rejected. Values that aren't strings are
left for the backend.
"""

import pytest

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.pipelines.secops import secops_udm_pipeline
from sigma.pipelines.secops.hashes import hash_algorithm
from sigma.rule import SigmaDetectionItem, SigmaRule

RULE = """
title: Hash values
status: test
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        {detection}
    condition: {condition}
"""

PREFIX = 'metadata.event_type = "PROCESS_LAUNCH" AND '
IMPORT_HASH = "target.process.file.file_metadata.pe.import_hash"


def _convert(detection: str, condition: str = "sel", output_format: str = "default") -> str:
    rule = RULE.format(detection=detection, condition=condition)
    queries = SecOpsBackend(secops_udm_pipeline()).convert(SigmaCollection.from_yaml(rule), output_format)
    assert len(queries) == 1
    return queries[0]


@pytest.mark.parametrize(
    ("detection", "query"),
    [
        ("Hashes: 'MD5=0123abcd'", 'hash = "0123abcd" nocase'),
        ("Hashes: 'sha1=0123abcd'", 'hash = "0123abcd" nocase'),
        ("Hashes: 'Sha256=0123abcd'", 'hash = "0123abcd" nocase'),
        ("Hashes: 'IMPHASH=0123abcd'", f'{IMPORT_HASH} = "0123abcd" nocase'),
        ("Hashes|contains: 'MD5=0123abcd'", "hash = /0123abcd/ nocase"),
        ("Hashes|contains: 'IMPHASH=0123abcd'", f"{IMPORT_HASH} = /0123abcd/ nocase"),
        ("Hashes|startswith: 'SHA1=0123'", "hash = /^0123/ nocase"),
        ("Hashes|endswith: 'SHA256=abcd'", "hash = /abcd$/ nocase"),
        ("Hashes|contains: 'MD5=ab\\*c'", "hash = /ab\\*c/ nocase"),
        ("Hashes|cased: 'MD5=AbCd'", 'hash = "AbCd"'),
        ("md5: '0123abcd'", 'hash = "0123abcd" nocase'),
        ("Hashes: ['MD5=aa', 'SHA1=bb']", "hash = /aa|bb/ nocase"),
        ("Hashes: ['MD5=aa', 'IMPHASH=bb']", f'(hash = "aa" nocase OR {IMPORT_HASH} = "bb" nocase)'),
        (
            "Hashes|contains: ['MD5=aa', 'SHA1=cc', 'IMPHASH=bb']",
            f"(hash = /aa|cc/ nocase OR {IMPORT_HASH} = /bb/ nocase)",
        ),
        (
            "Hashes|contains|all: ['MD5=aa', 'IMPHASH=bb']",
            f"hash = /aa/ nocase AND {IMPORT_HASH} = /bb/ nocase",
        ),
        ("Hashes|neq: ['MD5=aa', 'IMPHASH=bb']", f'hash != "aa" nocase AND {IMPORT_HASH} != "bb" nocase'),
    ],
)
def test_algorithm_prefix_is_removed_and_imphash_goes_to_its_field(detection: str, query: str):
    assert _convert(detection) == PREFIX + query


@pytest.mark.parametrize(
    ("condition", "query"),
    [
        ("not sel", f'hash != "aa" nocase AND {IMPORT_HASH} != "bb" nocase'),
        ("sel and not other", f'(hash = "aa" nocase OR {IMPORT_HASH} = "bb" nocase) AND hash != "cc" nocase'),
    ],
)
def test_a_split_imphash_condition_is_negated_by_de_morgan(condition: str, query: str):
    detection = "Hashes: ['MD5=aa', 'IMPHASH=bb']\n    other:\n        Hashes: 'SHA1=cc'"
    assert _convert(detection, condition) == PREFIX + query


@pytest.mark.parametrize(
    ("detection", "query"),
    [
        # #15: the wildcards that |contains adds are kept around the value after the prefix.
        ("Hashes|contains: 'SHA256|abc'", "hash = /abc/ nocase"),
        ("Hashes: 'MD5|abc'", 'hash = "abc" nocase'),
        ("Hashes: 'SHA512|abc'", 'hash = "abc" nocase'),
        # #87: a regular expression is left as it is, and written as one.
        ("Hashes|re: 'MD5=[a-f0-9]{32}|x'", "hash = /MD5=[a-f0-9]{32}|x/"),
        # #95: a number, null and exists reach the backend unchanged.
        ("Hashes: 12345678", 'hash = "12345678" nocase'),
        ("Hashes: null", 'hash = ""'),
        ("Hashes|exists: true", 'hash != ""'),
    ],
)
def test_other_values_keep_their_meaning(detection: str, query: str):
    assert _convert(detection) == PREFIX + query


@pytest.mark.parametrize(
    ("value", "algorithm"),
    [
        ("'MD5=aa'", "md5"),
        ("'sha1=aa'", "sha1"),
        ("'SHA256=aa'", "sha256"),
        ("'Imphash=aa'", "imphash"),
        ("'MD5|aa'", "md5"),
        ("'sha256|aa'", "sha256"),
        ("'IMPHASH|aa'", "imphash"),
        ("'SHA512|aa'", None),
        ("'aa'", None),
    ],
)
def test_the_algorithm_is_recorded_on_the_value(value: str, algorithm: str | None):
    rule = SigmaRule.from_yaml(RULE.format(detection=f"Hashes: {value}", condition="sel"))
    secops_udm_pipeline().apply(rule)
    item = rule.detection.detections["sel"].detection_items[0]
    assert isinstance(item, SigmaDetectionItem)
    assert [str(v) for v in item.value] == ["aa"]
    assert hash_algorithm(item.value[0]) == algorithm


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
@pytest.mark.parametrize(
    ("value", "message"),
    [
        (
            "'SHA512=aa'",
            "The hash value 'SHA512=aa' names the algorithm 'SHA512', which the SecOps backend can't search for: UDM "
            "keeps MD5, SHA1 and SHA256 digests in the hash fields and the import hash (IMPHASH) in "
            "target.process.file.file_metadata.pe.import_hash",
        ),
        (
            "'foo=aa'",
            "The hash value 'foo=aa' names the algorithm 'foo', which the SecOps backend can't search for: UDM "
            "keeps MD5, SHA1 and SHA256 digests in the hash fields and the import hash (IMPHASH) in "
            "target.process.file.file_metadata.pe.import_hash",
        ),
        (
            "'MD5='",
            "The hash value 'MD5=' has nothing after its algorithm prefix, so it can't be searched for",
        ),
    ],
)
def test_an_unknown_or_empty_prefix_is_rejected(value: str, message: str, output_format: str):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError) as error:
        _convert(f"Hashes: {value}", output_format=output_format)
    assert str(error.value) == message


@pytest.mark.parametrize("output_format", ["default", "yara_l"])
def test_an_unknown_prefix_is_collected_with_collect_errors(output_format: str):
    backend = SecOpsBackend(secops_udm_pipeline(), collect_errors=True)
    rule = RULE.format(detection="Hashes|contains: 'SHA512=aa'", condition="sel")
    assert backend.convert(SigmaCollection.from_yaml(rule), output_format) == []
    assert [(type(error), str(error)) for _, error in backend.errors] == [
        (
            SigmaFeatureNotSupportedByBackendError,
            "The hash value '*SHA512=aa*' names the algorithm 'SHA512', which the SecOps backend can't search for: "
            "UDM keeps MD5, SHA1 and SHA256 digests in the hash fields and the import hash (IMPHASH) in "
            "target.process.file.file_metadata.pe.import_hash",
        )
    ]
