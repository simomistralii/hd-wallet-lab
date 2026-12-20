## What changes

<!-- One or two sentences: what a reader of the code or a user of `hdw` will see differently. -->

## How it is checked

<!-- The vector, test or independent implementation that would have caught a mistake here. -->

## Checklist

- [ ] `ruff check hdw tests examples tools` and `ruff format --check hdw tests examples tools`
- [ ] `mypy hdw`
- [ ] `pytest -q` (unit, README and end-to-end tests)
- [ ] `hdw selftest`
- [ ] Any new expected value comes from a published vector or a named independent implementation, not from this code's own output
- [ ] No seed phrase other than a published test vector appears anywhere in this PR
