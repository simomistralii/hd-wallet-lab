# Security

## Scope

This project is educational and unaudited. It is not designed to hold value, and
it says so at the top of the README. Do not use a seed phrase that protects
anything real.

## Reporting a problem

If you find a defect in the implementation of a standard (a wrong derivation, a
wrong address encoding, a signature that verifies when it should not), open an
issue with the input that reproduces it, or email the maintainer if the issue is
sensitive.

Please do not test with a phrase that holds funds, and do not include a real seed
phrase in a report. A phrase from the test vectors is enough to reproduce any
derivation bug.

## What counts as a vulnerability here

* A derivation that disagrees with the published vectors.
* An address encoding that disagrees with the chain's specification.
* A signature that verifies against the wrong address, message or chain.
* A malformed extended key, mnemonic or path that is accepted instead of
  rejected.

Timing behaviour, memory zeroing and side channels are documented as out of
scope in `docs/threat-model.md`; reports about them are still welcome, but they
are known limitations rather than surprises.
