# What this lab does not protect you from

The README says it is educational and unaudited. This page is the specific list,
so nobody has to guess what that sentence covers.

## It is not a wallet

There is no storage layer. Nothing here writes an encrypted keystore, talks to a
chain, builds or signs a transaction, or talks to a hardware wallet. A signature
from `hdw sign` is a signature over a *message* in the format that chain's
wallets use for message signing; it is not a transaction signature and cannot
move funds.

## The seed is in memory, in plain bytes

`Wallet` holds the mnemonic string and the 64-byte seed for as long as the object
lives. Python cannot reliably zero a string, and this code does not try. A
process dump, a debugger, a core file, or swap can contain the seed.

## The command line is not a safe input channel

`--mnemonic` puts the phrase in your shell history, in `ps` output while the
process runs, and in any command log. Use `--stdin` or `--mnemonic-file` if you
must use a phrase that is not a published test vector, and remember that neither
of those makes this code audited.

## No side-channel hardening

The curve arithmetic is libsecp256k1 (via `coincurve`), which is designed to be
constant-time, and ed25519 comes from `cryptography`/OpenSSL. The Python around
them is not: comparisons, string handling, and the branch on the recovery id all
leak timing. That is fine for a lab on a laptop and wrong for a shared machine
with an attacker on it.

## No protection from a compromised machine

If something on the host can read your process memory, watch your keystrokes, or
replace this package, it gets the seed. No pure-Python library can defend
against that; hardware wallets exist because of it.

## What is defended

* Malformed mnemonics: the BIP-39 checksum is enforced before a seed is derived.
* Malformed extended keys: all sixteen invalid cases from BIP-32 vector 5 are
  rejected, including version/key mismatches and out-of-range scalars.
* Wrong addresses: every signature format here is checked against the address,
  not just against the public key, so a signature from the right key on the wrong
  chain fails.
* Silent path errors: a path that does not start at `m`, has an empty segment, or
  has an index above 2³¹−1 is an error rather than a guess.

## If you find a real problem

Open an issue, or see `SECURITY.md`. Please do not test with a phrase that holds
value.
