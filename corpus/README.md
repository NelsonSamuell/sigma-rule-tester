# Corpus

Event data lives here. Nothing in this directory is required to run the test
suite, and none of it is shipped with the repository.

## Layout

Attack telemetry goes under a directory named for the technique it exercises,
because `sigma-test coverage` reads technique IDs from directory names:

```
corpus/
  atomic/T1033/whoami_sysmon.jsonl
  atomic/T1087.001/net_user_sysmon.jsonl
  baseline/workstation_7d.jsonl
  private/            # never committed, see below
```

Use `.jsonl` for anything large. It is read one line at a time, so a baseline
of a million events does not need a million events worth of memory. A `.json`
array is read in full and is only suitable for small samples.

## Where to get telemetry

- Atomic Red Team (`redcanaryco/atomic-red-team`) generates attack telemetry
  yourself in a lab. Run one atomic test, export the log, and you have positive
  evidence tied to a technique ID.
- EVTX-ATTACK-SAMPLES (`sbousseaden/EVTX-ATTACK-SAMPLES`) is real Windows event
  logs already captured, one EVTX file per technique. Useful when you have no
  lab to run against.
- The Security Datasets project (formerly Mordor) publishes pre-recorded
  datasets tagged by technique, already in JSON, with the attack described.
- Splunk's attack data repository (`splunk/attack_data`) holds larger
  multi-host captures, closer in shape to a real environment than a single
  workstation.
- The Sigma repository (`SigmaHQ/sigma`) supplies the rules under test.

## Converting EVTX to JSON

```
evtx_dump -o jsonl Security.evtx > corpus/atomic/T1033/security.jsonl
```

`evtx_dump` comes from the `evtx` crate (`cargo install evtx`). The harness can
read `.evtx` directly when the optional `evtx` extra is installed, but
converting once is faster than parsing EVTX on every run.

## Baseline telemetry from client environments

Baseline telemetry from a client environment never gets committed to this
repository. It contains usernames, hostnames, share paths, internal addresses,
and process command lines that frequently include credentials. A repository is
copied, forked, and backed up in places the engagement agreement does not
cover, and a corpus is not something you can redact after the fact.

Keep it in `corpus/private/`, which is in `.gitignore`, or outside the
repository entirely and point cases at an absolute path.
