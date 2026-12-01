# Contributing to Sentinel

Start with a small, reproducible issue or a focused pull request. Describe the current
behavior, expected behavior, Python and OS versions, and a minimal example. Remove real
scan targets and private reports from examples.

## Local development

Python 3.10+ is all you need; there are no dependencies.

```sh
python -m unittest discover -p "test_*.py"
python -m sentinel scan 127.0.0.1 -p 22,80,443
```

The tests use loopback listeners, local HTTP servers and in-memory binaries. They never
contact external hosts.

## Guidelines

- Keep the standard-library-only rule.
- Keep measured results separate from guesses, and label heuristics as heuristics.
- New checks need tests, including a false-positive case where practical.
- Active exploitation, payload injection and credential attacks are out of scope.
- Reports must never overwrite existing files.
- Scan only authorized systems.
