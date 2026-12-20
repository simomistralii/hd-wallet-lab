# Security

## Scope

This project is educational and unaudited. It is not designed to hold value, and
it says so at the top of the README. Do not use a seed phrase that protects
anything real.

## Reporting a problem

A defect that disagrees with a standard but puts nobody at risk (a wrong
derivation found with a test vector, say) is welcome as a normal issue with the
input that reproduces it.

For anything sensitive, such as a signature that verifies when it should not,
use GitHub's private vulnerability reporting: the **Security** tab of this
repository, then **Report a vulnerability**. If that button is not shown, email
**iamsimoka@gmail.com** with the subject `[security] hd-wallet-lab`. The
[shared security policy](https://github.com/simomistralii/.github/blob/main/SECURITY.md) says what happens next.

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
