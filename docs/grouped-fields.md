# Grouped fields

UDM search has grouped fields: names such as `hash`, `ip` or `user` that search several UDM fields of a similar type
at once. Google's [YARA-L functions page](https://docs.cloud.google.com/chronicle/docs/yara-l/functions) says "In UDM
search, grouped fields are used to search across multiple fields of a similar type". The member fields of each come
from the "Types of grouped UDM fields" table in Google's
[search syntax reference](https://docs.cloud.google.com/chronicle/docs/investigation/search-syntax-reference), as
the bundled schema lists them:

| Grouped field | Member fields |
| --- | --- |
| `domain` | `about.administrative_domain`, `about.asset.network_domain`, `network.dns.questions.name`, `network.dns_domain`, `principal.administrative_domain`, `principal.asset.network_domain`, `target.administrative_domain`, `target.asset.hostname`, `target.asset.network_domain`, `target.hostname` |
| `email` | `intermediary.user.email_addresses`, `network.email.from`, `network.email.to`, `principal.user.email_addresses`, `security_result.about.user.email_addresses`, `target.user.email_addresses` |
| `file_path` | `principal.file.full_path`, `principal.process.file.full_path`, `principal.process.parent_process.file.full_path`, `target.file.full_path`, `target.process.file.full_path`, `target.process.parent_process.file.full_path` |
| `hash` | `about.file.md5`, `about.file.sha1`, `about.file.sha256`, `principal.process.file.md5`, `principal.process.file.sha1`, `principal.process.file.sha256`, `security_result.about.file.sha256`, `target.file.md5`, `target.file.sha1`, `target.file.sha256`, `target.process.file.md5`, `target.process.file.sha1`, `target.process.file.sha256` |
| `hostname` | `intermediary.hostname`, `observer.hostname`, `principal.asset.hostname`, `principal.hostname`, `src.asset.hostname`, `src.hostname`, `target.asset.hostname`, `target.hostname` |
| `ip` | `intermediary.ip`, `observer.ip`, `principal.artifact.ip`, `principal.asset.ip`, `principal.ip`, `src.artifact.ip`, `src.asset.ip`, `src.ip`, `target.artifact.ip`, `target.asset.ip`, `target.ip` |
| `namespace` | `principal.namespace`, `src.namespace`, `target.namespace` |
| `process_id` | `principal.process.parent_process.pid`, `principal.process.parent_process.product_specific_process_id`, `principal.process.pid`, `principal.process.product_specific_process_id`, `target.process.parent_process.pid`, `target.process.parent_process.product_specific_process_id`, `target.process.pid`, `target.process.product_specific_process_id` |
| `user` | `about.user.userid`, `observer.user.userid`, `principal.user.user_display_name`, `principal.user.userid`, `principal.user.windows_sid`, `src.user.userid`, `target.user.user_display_name`, `target.user.userid`, `target.user.windows_sid` |

The common field mappings send several Sigma fields to a grouped field, for example `Hashes`, `md5`, `sha1`,
`sha256` and `sha512` to `hash`, and `ComputerName`, `User` and `IpAddress` to `hostname`, `user` and
`ip` (see [Field mappings](field-mappings.md)).

## The default format (UDM search)

A query writes the grouped field as it is: `hash = "abc" nocase`. UDM search accepts it, and a test on a SecOps
tenant ([#55](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/55)) found that it finds the same
events as an `OR` of its member fields, that `user != "A"` finds the events where no member equals `A`, and that
`hostname = ""` finds the events where every member is empty.

Google's UDM field list also names eight of the grouped fields (all but `namespace`) as fields of `grouped`, such as
`grouped.hash`. On the tenant, `grouped.hash = "<hash>"` was accepted but found no events, in UDM search and in a
YARA-L rule. So the pipeline treats a rule that writes `grouped.<name>` as if it wrote `<name>`, in both formats
([#148](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/148)). `grouped.namespace` isn't a UDM
field and is rejected.

## YARA-L

A YARA-L rule has no field for a grouped field: on the tenant, `$event1.hash` doesn't compile. So in YARA-L the
backend writes a condition on a grouped field as the same condition on each of its member fields
([#145](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/145)), with the meaning UDM search gives
it:

| Rule (`namespace`) | `events:` line |
| --- | --- |
| `namespace: abc` | `($event1.principal.namespace = "abc" nocase OR $event1.src.namespace = "abc" nocase OR $event1.target.namespace = "abc" nocase)` |
| the same under `not` | `$event1.principal.namespace != "abc" nocase AND $event1.src.namespace != "abc" nocase AND $event1.target.namespace != "abc" nocase` |
| `namespace: null` | `($event1.principal.namespace = "" AND $event1.src.namespace = "" AND $event1.target.namespace = "")` |
| `namespace\|exists: true` | `($event1.principal.namespace != "" OR $event1.src.namespace != "" OR $event1.target.namespace != "")` |
| `namespace\|contains: [a, b]` | `($event1.principal.namespace = /a\|b/ nocase OR $event1.src.namespace = /a\|b/ nocase OR $event1.target.namespace = /a\|b/ nocase)` |

- A value that any member may match (a string, a wildcard, `|re`, a number, `|cidr`, `|exists: true`) is an `OR` of
  the members. Negated, no member may match: an `AND` of the opposite conditions.
- `null`, an empty string and `|exists: false` hold when every member is empty: an `AND` of the members. Negated, some
  member is set: an `OR`.
- A value list that stays one list is written as one list per member, joined with `OR`, and matches as it does in
  the default format, with the same limits (see
  [#18](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/18) and
  [#28](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/28)). Two kinds of list are written
  value by value instead, so each value gets its own condition, written as it would be alone (an exact match for a
  string without wildcards): a list on a grouped field with a member that holds numbers, an enum or true/false, which
  can't take a regular expression; and a list with a value that the backend writes by itself, decided from the value
  as written, without running a regular expression:
  - an empty value, or a wildcard value made only of `*`, such as `''`, `'*'` or `|contains: ''`. In one regular
    expression such a value would match every value, and on `hash` a member could be left with an empty pattern;
  - a value without wildcards that contains one of the regular expression characters `.`, `+`, `^`, `$`, `[`, `]`,
    `(`, `)`, `{`, `}` and `|`, which a list leaves unescaped
    ([#28](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/28)), such as a domain name;
  - a value with a placeholder no pipeline replaced, which gets pySigma's placeholder error either way.

  A list with no such value stays one regular expression per member, which keeps the rule short. So the two formats
  differ for a list that is written value by value. For `hostname: ['a', 'b.c']`, the default format writes
  `hostname = /a|b.c/ nocase`, a substring match in which `.` matches any character, while YARA-L writes
  `hostname = "a" nocase` and `hostname = "b.c" nocase` for each member, each an exact match. A list with no such
  value, such as `hostname: ['a', 'b']`, is written as `/a|b/ nocase` in both.
- `|all` is an `AND` of the values, each an `OR` of the members.
- A value the backend rejects on the grouped field is rejected in both formats, with the same error. The error for
  a comparison such as `|gt` names the grouped field; the errors for a field reference and a boolean, which come from
  pySigma, name no field.
- In a rule, `!=` on a member that can hold several values may match an event where only some of its values differ
  ([#75](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/75)).
- A grouped field gets no line in `outcome:`; it stays in the `meta:` `fields` line (see [Usage](usage.md)).

### Hash values

On `hash`, a value whose algorithm the backend can tell goes only to the members for that algorithm: four `md5`, four
`sha1` and five `sha256` fields. The algorithm comes from the value's `MD5=`, `SHA1=` or `SHA256=` prefix, or, for a
value of only hexadecimal digits without wildcards, from its length (32, 40 or 64). Any other value goes to all 13
members. An `IMPHASH=` value, and the Sigma fields `imphash` and `Imphash`, go to
`target.process.file.file_metadata.pe.import_hash` in both formats. The
[Hashes section of Field values](field-values.md#hashes) has the details. This assumes a digest of one algorithm is
never stored in another algorithm's field.

### Rule size

Writing every member makes a rule longer: a condition on `hash` repeats its value up to 13 times. SecOps rejects a
rule longer than 1,000,000 characters, so the backend rejects one too (see
[Google SecOps limitations](limitations.md)). SigmaHQ's longest converted rule, `driver_load_win_vuln_drivers.yml`,
is about 82% of that limit. For a longer list, put the values in a SecOps data table and look them up with
`in %table.column`, as Google's
[reference lists and data tables page](https://docs.cloud.google.com/chronicle/docs/yara-l/reference-list-syntax)
describes.
