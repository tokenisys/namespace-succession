# Committed key succession for Canton namespaces

A Canton namespace is the fingerprint of its root key. The key cannot be
replaced, so the namespace and the key share a lifetime. If that key is broken,
and a cryptographically relevant quantum computer would break every
elliptic-curve key Canton supports, the namespace is lost with it, and so is
every party identifier, contract and delegation that names it. Migration is not
a key rotation. It is a new namespace, and everything that referred to the old
one has to be rebuilt.

This repository is a working model of a way out, in DAML on Canton. It is a
reference and an invitation, not a product and not a claim.

## The mechanism

An identity commits in advance to the hash of a secret that only its holder
knows. The commitment is public; the secret is not.

1. **Commit.** The identity carries `successorCommitment`, which is
   `sha256(secret)`. Nothing else on the identity can change it.
2. **Register.** A party that intends to claim the identity first registers
   `sha256(secret || toHex claimant)`. This proves nothing and discloses
   nothing. It fixes an order.
3. **Freeze.** When a key type is known to be broken, the registry declares it
   so, and every action authorised by a key of that type is refused from that
   moment.
4. **Succeed.** The claimant reveals the secret. The earliest registered intent
   that the secret opens names the only party that may succeed, so a secret
   seen in flight cannot be used by whoever saw it. The identity keeps its name,
   its epoch advances, and every contract that referred to it still does.
5. **Sign.** After recovery the identity is governed by a hash-based one-time
   key, Lamport over SHA-256, which Canton verifies on ledger using `sha256`
   and nothing else: 257 calls per signature. Each signature commits to the
   fingerprint of the key that will sign next, so the chain continues without
   ever putting a discrete-logarithm key back on the ledger.

The window between the break and the freeze is real, and the demo loses an asset
in it to show what it costs. What survives the window is the identity itself and
the path to recover it.

## Scope

This is an application-level registry on Canton TestNet. It does not change
Canton's topology layer, where namespaces actually live, and nothing here can
rotate a root key. Doing that is protocol work, and it is the point of
publishing this: the mechanism holds, and what it would take to put it where it
belongs is a conversation for the community.

## Prior art

The commitment and reveal pattern is KERI's pre-rotation, and the credit is
theirs. The one-time signature is Lamport's, from 1979. Neither is new, and
neither is claimed here. What this repository adds is a demonstration that the
combination is expressible in DAML and verifiable by Canton as it stands today.

## Open questions

**Governance, first.** Who may declare a scheme broken? In this model a registry
does it, which is the wrong answer for a network. A real design has to say who
decides, on what evidence, and how fast, because the declaration is what closes
the exposure window and it can also be used to freeze an identity that is not
in trouble.

**The topology layer.** The mechanism is shown on contracts. Namespaces live in
Canton's topology state, and moving it there is protocol work, not application
work.

**Standardised signatures.** The right successor key is a standardised
post-quantum signature such as ML-DSA or SLH-DSA. Canton cannot verify either on
ledger today: `DA.Crypto.Text` offers `sha256`, `keccak256` and secp256k1
verification, and nothing post-quantum. The Lamport key here is what can be checked on
ledger now, not what should be standardised on.

**Statefulness.** A one-time key is safe only if it signs once. Safety therefore
depends on state the signer must not lose, roll back or replay, which is the
same class of risk as XMSS key reuse. This code does not solve it. The tests
show the ledger refusing a reused key, but the ledger can only refuse what it
sees, and a signer that runs twice against one identity can sign twice.

**Namespaces that never commit.** A namespace with no successor commitment has
no recovery path under this scheme. Any real migration has to say what happens
to identities that never opted in.

## The invitation

Tokenisys would welcome someone in the Canton community taking this forward as
a CIP, and will contribute to it. We are not asking to own the idea. The code is
here so the discussion can start from something that runs.

## Verification

The package built from this repository is the one running on Canton TestNet:

```
fec8e52e5d717da3b1caf69474b077ff95072f329bbd879658f32f20579fc718
```

Run the gate to see it for yourself. It needs the Daml SDK (version 3.4.11,
pinned in `daml.yaml`; the package ID depends on the compiler version) and
nothing else, no network and no ledger:

```
./gate.sh
```

It builds the ledger package, builds the evidence package against it as a
data-dependency, runs all 37 scripts, and prints the package id, which should be
the one above. The scripts include an encoding gate that checks DAML and an
independent Python implementation agree on every digest, commitment and
signature the package uses, and a scenario for each thing the registry must
refuse, asserting the message and not merely the failure. The vectors are
generated by `tools/gen_vectors.py` and committed; regenerating them needs
Python 3 and `coincurve`, but the gate does not.

Note that the DAR file's own sha256 is not the package id and will differ
between builds that carry different comments. The package id is computed over
the compiled Daml-LF, and it is the value to compare.

A live demonstration of the whole sequence against Canton TestNet runs at
<https://succession.tokenisys.com>. It is behind a tester gate; access on
request.

## Layout

```
daml/Succession.daml   the registry: Identity, Asset, Directory, SchemeStatus
daml/Encoding.daml     the one definition of every hashed or signed value
tests/                 the Daml Script package: encoding gate, scenarios, demo
tools/gen_vectors.py   the off-ledger side of the encoding gate
gate.sh                the whole check
```

The ledger package does not depend on `daml-script`. The scripts live in a
separate package that takes the first as a data-dependency, so they exercise the
templates across a real package boundary, and so that nothing uploaded to a
participant carries `daml-script` in its closure.

## Licence

Apache-2.0. See `LICENSE` and `NOTICE`.
