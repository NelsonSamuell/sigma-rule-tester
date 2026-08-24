# sigma-test

## What it does

This is a test harness for Sigma detection rules. It evaluates rules directly
against log events in Python, with no SIEM in the loop, and reports whether
each rule fires on the attack telemetry it claims to detect and stays silent on
clean baseline telemetry. It runs in CI and fails the build when a rule change
breaks either half of that.

## Why untested detection rules are a problem

Sigma rules are normally converted to a SIEM query and shipped. The conversion
succeeds, the query is valid, the rule appears in the console, and nobody ever
runs it against the telemetry it claims to detect. A rule can reference
`OriginalFileName` in an environment whose Sysmon configuration does not
collect it, and it will fail silently forever: no error, no alert, no signal
that anything is wrong. The same is true of a rule whose field names came from
a different log pipeline, or whose exclusion filter is broad enough to exclude
the attack as well.

An untested rule is an assumption. Running it against known-bad and known-good
events turns it into an assertion, and the unmapped field list tells you which
rules cannot possibly fire against the telemetry you actually have.

## Install and run

```
pip install -e .
sigma-test match --rule tests/fixtures/rules/simple_match.yml --events tests/fixtures/events/positive.jsonl --mapping sysmon_evtx
sigma-test run --cases cases/
```

`match` is the debugging command: it prints the matching events, or, when
nothing matches, which search identifier failed and on which field. `run`
executes a directory of test cases and exits non-zero on failures. `check
--rule PATH` prints the compiled form of one rule, and `coverage` compares the
techniques in your corpus against the rules that fire on it.

Paths inside case files are resolved against the directory you run the command
in, so run from the repository root.

## Test case format

A case binds a rule to evidence:

```yaml
rule: rules/windows/process_creation/proc_creation_win_whoami.yml
mapping: sysmon_evtx
positives:
  - corpus/atomic/T1033/whoami_sysmon.jsonl
negatives:
  - corpus/baseline/workstation_7d.jsonl
expect:
  min_matches: 1
  max_false_positives: 0
```

- `rule` is the Sigma rule under test.
- `mapping` names a file in `mappings/`, and `--mapping` on the command line
  overrides it for every case in a run.
- `positives` are files the rule must fire on, `negatives` files it must not.
- `expect` is optional. The defaults are `min_matches: 1` and
  `max_false_positives: 0`.
- `max_false_positives` is a count, or a rate such as `5/1M`, meaning at most
  five matches per million baseline events. Rules for noisy techniques need a
  rate, not a count.
- `expect: {status: unsupported}` asserts that the rule is outside the
  supported subset. The case passes while the rule stays unsupported, which
  keeps the suite green without pretending the rule is covered.

One file may hold several cases, separated by `---`. A case reports one of
`PASS`, `FAIL_NO_MATCH`, `FAIL_FALSE_POSITIVE`, `UNSUPPORTED`, or `ERROR`, and
any rule slower than 100 microseconds per event is flagged `SLOW` without
failing.

## Supported Sigma subset

Anything outside this subset is reported as `UNSUPPORTED`, never as a pass.

Supported:

- Search identifiers whose value is a map of field/value pairs, ANDed.
- Search identifiers whose value is a list of maps, ORed.
- A field whose value is a list, ORed.
- A field whose value is `null`, matching when the field is absent or None.
- Keyword lists, matched against all string values in the event.
- Modifiers `contains`, `startswith`, `endswith`, `all`, `re`, `cased`, `cidr`,
  `gt`, `gte`, `lt`, `lte`, chained as in `CommandLine|contains|all`.
- Conditions built from `and`, `or`, `not`, parentheses, `1 of x*`,
  `any of x*`, `all of x*`, and `them`.
- Matching is case-insensitive unless `cased` is used. `*` and `?` are
  wildcards in plain values; `re` values are regular expressions with no
  wildcard translation.

Not supported:

- Aggregations: `| count() by`, `| near`, and anything else after a pipe. These
  need state across events, which single-event matching does not have.
- Encoding and transformation modifiers: `base64offset`, `base64`, `windash`,
  `utf16`, `wide`, `expand`, `fieldref`, and any other modifier not listed
  above. The rule is reported unsupported with the modifier named.
- Correlation rules, rule collections (`action: global`), and `timeframe`.

## Field mapping

Sigma rules use normalised field names such as `Image`. Raw event JSON does
not: the same value is at `Event.EventData.Image` in EVTX exported to JSON, at
`winlog.event_data.Image` in winlogbeat, and at `process.executable` in ECS.
The mapping layer sits between the two.

Every event is flattened to dotted paths first, then each Sigma field is
resolved through the mapping's candidate paths in order, falling back to the
field name itself. A field that the mapping does not define and that is not
present in the event is recorded as unmapped and reported at the end of a run,
grouped by field with the number of rules affected. That list is what tells you
which rules cannot fire against this telemetry at all.

To add a mapping, drop a file in `mappings/`:

```yaml
name: sysmon_evtx
description: Sysmon events exported from EVTX to JSON
fields:
  Image:
    - Event.EventData.Image
    - winlog.event_data.Image
  CommandLine:
    - Event.EventData.CommandLine
```

Three are shipped: `sysmon_evtx`, `security_evtx`, and `ecs`. Each covers the
fields common rules actually use, not the full schema.

## CI use

```yaml
name: detection tests
on: [push, pull_request]

jobs:
  sigma-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - run: pip install -e .
      - run: sigma-test run --cases cases/ --fail-on fail
```

`--fail-on error` exits non-zero only on broken rules, `fail` also on assertion
failures, and `slow` also on rules over the 100 microsecond budget.

## Limits

- This is single-event matching. A rule matches or does not match one event at
  a time.
- Correlation and aggregation rules are not evaluated at all. They are reported
  as unsupported so they cannot be mistaken for tested.
- Results depend entirely on whether the corpus resembles the target
  environment. A rule that passes against Atomic Red Team telemetry from a
  clean lab says nothing about a domain controller under real load.
- A passing suite is evidence about the rules, not about the environment. It
  says the logic fires on these events and stays quiet on those. It does not
  say the environment produces the fields, that the collection is deployed
  where it matters, or that the SIEM query the rule converts to behaves the
  same way.
