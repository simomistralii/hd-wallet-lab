# Contributing

Thanks for looking. This is a teaching repository, so the bar is "a reader can
follow it" as much as "it works".

## Ground rules

* Every behaviour change needs a vector or a test that would have caught it.
  Prefer a published vector over a value produced by this code.
* Do not add a dependency that reimplements something a maintained library
  already does correctly. The repository's own code is the derivation standard
  and the address encodings; the curve arithmetic is not.
* Comments explain *why*, especially where a standard makes a choice that looks
  arbitrary (the `\x19` prefix, the hardened bit, the leading zero in an xprv).

## Before opening a pull request

```console
$ pip install -e ".[dev]"
$ ruff check hdw tests examples tools
$ ruff format --check hdw tests examples tools
$ mypy hdw
$ pytest -q
$ hdw selftest
```

## Adding a chain

See `docs/adding-a-chain.md`. A chain needs a known-address vector with its
source recorded, and a line in `hdw chains`.

## Good first issues

The issue tracker labels small, self-contained tasks as `good first issue`: extra
vectors, an address format this lab does not cover yet, and documentation fixes.
