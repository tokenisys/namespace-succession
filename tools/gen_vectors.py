#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
gen_vectors.py : the off-ledger side of the encoding gate.

Produces every off-ledger value the demo needs and writes them as a DAML module
(daml/Vectors.daml) that the gate test asserts against. Nothing in the package
may use a digest, a commitment or a signature that did not come through here.

Every hex convention below was proved against DAML on a live ledger before it
was relied on here.

Conventions, all of which the gate test checks in DAML:
  * DA.Crypto.Text.sha256 is BytesHex -> BytesHex: it hashes the DECODED bytes
    of its hex argument. Python: hashlib.sha256(bytes.fromhex(h)).hexdigest().
  * A public key is a secp256k1 SubjectPublicKeyInfo DER blob, 176 hex: the
    46-hex SPKI prefix followed by the uncompressed point 04||X||Y.
  * A signature is DER, low-S canonical. coincurve is libsecp256k1-backed and
    emits low-S, which is what secp256k1WithEcdsaOnly accepts; the `cryptography`
    package can emit high-S signatures that the same verifier rejects.
  * secp256k1WithEcdsaOnly verifies a raw ECDSA signature over the 32-byte
    digest with NO re-hash, so the digest is signed as a prehashed message
    (identity hasher).
  * toHex on Text (DAML: HasToHex Text) is UTF-8 encoding. toHex on Int is an
    8-byte big-endian integer, 16 hex. toHex on Party is toHex of its text.

Deterministic: every private key and every secret is derived from a fixed
label, so the vectors are stable and the whole file is reproducible.

Setup:  python3.13 -m venv .venv && .venv/bin/pip install coincurve
        (coincurve needs a prebuilt wheel; 3.13 has one, 3.15 does not)
Run:    .venv/bin/python tools/gen_vectors.py          # writes daml/Vectors.daml
        .venv/bin/python tools/gen_vectors.py --print   # stdout only
"""
import hashlib
import sys
from pathlib import Path

from coincurve import PrivateKey, PublicKey

# ── hex conventions ──────────────────────────────────────────────────────────

SPKI_PREFIX = bytes.fromhex("3056301006072a8648ce3d020106052b8104000a034200")


def spki_hex(priv: PrivateKey) -> str:
    """The DER public key DAML's secp256k1WithEcdsaOnly expects: 176 hex."""
    point = priv.public_key.format(compressed=False)   # 65 bytes: 04 || X || Y
    return (SPKI_PREFIX + point).hex()


def sha256_of_hex(hexstr: str) -> str:
    """DA.Crypto.Text.sha256: hash the DECODED bytes of a hex string."""
    return hashlib.sha256(bytes.fromhex(hexstr)).hexdigest()


def to_hex_text(s: str) -> str:
    """DAML: toHex (t : Text) : UTF-8 encoding of the text."""
    return s.encode("utf-8").hex()


def to_hex_int(v: int) -> str:
    """DAML: toHex (n : Int) : 8-byte big-endian, 16 hex. Non-negative only."""
    if v < 0 or v > 0xFFFFFFFFFFFFFFFF:
        raise ValueError(f"out of 8-byte range: {v}")
    return format(v, "016x")


def key_from_label(label: str) -> PrivateKey:
    return PrivateKey(hashlib.sha256(label.encode("utf-8")).digest())


def secret_from_label(label: str) -> str:
    """Deterministic 32-byte successor secret, as 64 hex."""
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


# ── the classical action digest ─────────────────────────────────────────────
#
# A classical action is authorised by a signature over a digest binding:
#   identityId          so a signature cannot be moved to another identity;
#   epoch               so it cannot be replayed across a succession;
#   actionNonce         so it cannot be replayed at all, even within an epoch;
#   newControllerLabel  the action itself, which re-points the controller.
#
# The action names a Directory LABEL rather than a party, because a Canton
# party identifier is allocated at run time and so cannot be signed off ledger.
# The registry's Directory resolves the label to a party on ledger. This is
# what lets a stolen classical key carry real authority, as a broken Canton
# root key does: it can re-point the controller, and so move assets, until a
# break is declared.

ACT_TAG = "succession-act"
ACT_TAG_HEX = to_hex_text(ACT_TAG)


def act_digest(identity_id: str, epoch: int, nonce: int, label: str) -> str:
    return sha256_of_hex(
        ACT_TAG_HEX
        + to_hex_text(identity_id)
        + to_hex_int(epoch)
        + to_hex_int(nonce)
        + to_hex_text(label)
    )


# ── the claim intent binding ────────────────────────────────────────────────
#
# A claimant registers sha256(secret || toHex claimant) before revealing. The
# earliest registered intent the revealed secret opens names the only party
# that may succeed, so a secret seen in flight cannot be turned into a claim by
# whoever saw it.
#
# A real binding is over a Party, whose identifier is allocated at run time and
# so cannot be computed here. The vector below uses a fixed TEXT stand-in, and
# the gate asserts separately that DAML's toHex on a Party equals toHex of that
# party's text, which is what makes the two equivalent.

def intent_binding(secret_hex: str, claimant_text: str) -> str:
    return sha256_of_hex(secret_hex + to_hex_text(claimant_text))


# ── the quantum-safe key: Lamport over SHA-256 ──────────────────────────────
#
# A private key is 256 pairs of 32-byte secrets; the public key is their 512
# hashes; the fingerprint is sha256 over those hashes in a fixed order, and the
# fingerprint is the only part the ledger stores. To sign a 256-bit digest the
# signer reveals, for each bit, the secret of that bit's side, and supplies the
# hash of the other side so a verifier can rebuild the whole public key and
# hash it back to the fingerprint.
#
# Each key signs ONCE: revealing half the secrets makes a second signature over
# a different digest forgeable. So every signature names the fingerprint of the
# key that will sign next, and the ledger installs it in the same transaction.
#
# Nothing here needs a curve, a pairing or a lattice. SHA-256 is the whole of
# it, which is why Canton can verify it on ledger today with the alpha
# DA.Crypto.Text and nothing else, and why a quantum computer does not help: a
# hash does not run backwards.
#
# A test key is DERIVED from a seed rather than drawn at random, so the vectors
# stay small and reproducible: a literal signature would be 512 values of 64
# hex each, 32 kB, which has no place in a file anybody reads. The service
# draws real keys from the OS entropy pool.

QS_PAIRS = 256                      # one pair per bit of a sha256 digest
# Two tags, not one: a signature for an action must not be presentable as a
# signature for a transfer, and the rest of the digest's shape is identical.
QS_ACT_TAG_HEX = to_hex_text("succession-qs-act")
QS_TRANSFER_TAG_HEX = to_hex_text("succession-qs-transfer")


def qs_secret(seed_hex: str, i: int, b: int) -> str:
    """One of the 512 secrets of a derived test key."""
    return sha256_of_hex(seed_hex + to_hex_int(i) + to_hex_int(b))


def qs_private(seed_hex: str) -> list:
    return [(qs_secret(seed_hex, i, 0), qs_secret(seed_hex, i, 1))
            for i in range(QS_PAIRS)]


def qs_public(priv: list) -> list:
    return [(sha256_of_hex(a), sha256_of_hex(b)) for a, b in priv]


def qs_fingerprint(pub: list) -> str:
    """sha256 over the 512 hashes in a fixed order: pair 0 side 0, pair 0 side
    1, pair 1 side 0, and so on. The order is part of the scheme: two keys with
    the same hashes in a different order must not share a fingerprint."""
    return sha256_of_hex("".join(a + b for a, b in pub))


def qs_digest_with(tag_hex: str, identity_id: str, epoch: int,
                   action: str, next_fp: str) -> str:
    """What a quantum-safe signature commits to.

    It binds the next key's fingerprint as well as the action, so a signature
    cannot be lifted out of the chain it belongs to: accepting it is the same
    act as installing the key that follows it.
    """
    return sha256_of_hex(
        tag_hex + to_hex_text(identity_id) + to_hex_int(epoch)
        + to_hex_text(action) + next_fp)


def qs_action_digest(identity_id: str, epoch: int, action: str, next_fp: str) -> str:
    return qs_digest_with(QS_ACT_TAG_HEX, identity_id, epoch, action, next_fp)


def qs_transfer_digest(identity_id: str, epoch: int, action: str, next_fp: str) -> str:
    return qs_digest_with(QS_TRANSFER_TAG_HEX, identity_id, epoch, action, next_fp)


def qs_transfer_action(asset_id: str, recipient_identity_id: str) -> str:
    """Built on ledger from the fetched contracts; mirrored here for the gate."""
    return f"transfer {asset_id} to {recipient_identity_id}"


def qs_bits(digest_hex: str) -> list:
    """The 256 bits of a digest, most significant first within each hex digit."""
    out = []
    for ch in digest_hex:
        v = int(ch, 16)
        out.extend([(v >> 3) & 1, (v >> 2) & 1, (v >> 1) & 1, v & 1])
    return out


def qs_sign(priv: list, digest_hex: str) -> tuple:
    """(revealed, others): the secret for each bit, and the hash of the side
    left unrevealed, which is what lets a verifier rebuild the public key."""
    bits = qs_bits(digest_hex)
    revealed, others = [], []
    for i, bit in enumerate(bits):
        revealed.append(priv[i][bit])
        others.append(sha256_of_hex(priv[i][1 - bit]))
    return revealed, others


def qs_verify(digest_hex: str, revealed: list, others: list, fingerprint: str) -> bool:
    if len(revealed) != QS_PAIRS or len(others) != QS_PAIRS:
        return False
    bits = qs_bits(digest_hex)
    flat = []
    for i, bit in enumerate(bits):
        h = sha256_of_hex(revealed[i])
        flat.append(h if bit == 0 else others[i])
        flat.append(others[i] if bit == 0 else h)
    return sha256_of_hex("".join(flat)) == fingerprint


def sign_digest(priv: PrivateKey, digest_hex: str) -> str:
    """Raw ECDSA over the 32-byte digest, no re-hash. DER, low-S canonical."""
    return priv.sign(bytes.fromhex(digest_hex), hasher=lambda m: m).hex()


def verify(pub_hex: str, sig_hex: str, digest_hex: str) -> bool:
    point = bytes.fromhex(pub_hex)[len(SPKI_PREFIX):]
    return PublicKey(point).verify(
        bytes.fromhex(sig_hex), bytes.fromhex(digest_hex), hasher=lambda m: m
    )


def tamper(sig_hex: str) -> str:
    """Flip the last byte: still DER-shaped, no longer a valid signature."""
    return sig_hex[:-2] + ("00" if sig_hex[-2:] != "00" else "01")


# ── the vector set ──────────────────────────────────────────────────────────

IDENTITY_ID = "NS-DEMO-001"
IDENTITY_ID_B = "NS-DEMO-002"

SCHEME_CLASSICAL = "secp256k1"
# The scheme a successor moves to. The ledger cannot verify it, which is the
# point: after a break the successor acts through its controller party alone.
SCHEME_SUCCESSOR = "ml-dsa-65"

LABEL_OWNER = "owner"
LABEL_OWNER_STANDBY = "owner-standby"
LABEL_ATTACKER = "attacker"
LABEL_SUCCESSOR = "successor"
LABEL_RECIPIENT = "recipient"
LABEL_GHOST = "ghost"          # deliberately absent from the Directory

INTENT_CLAIMANT_TEXT = "claimant-party-stand-in"
INTENT_OTHER_TEXT = "another-party-stand-in"


def build():
    v = {}

    classical = key_from_label("namespace-succession-demo-classical-key-epoch0")
    successor = key_from_label("namespace-succession-demo-successor-key-epoch1")
    identity_b = key_from_label("namespace-succession-demo-identity-b-key")

    v["classicalPubKey"] = spki_hex(classical)
    v["successorPubKey"] = spki_hex(successor)
    v["classicalPubKeyB"] = spki_hex(identity_b)

    v["secret0"] = secret_from_label("namespace-succession-demo-secret-0")
    v["commit0"] = sha256_of_hex(v["secret0"])
    v["secret1"] = secret_from_label("namespace-succession-demo-secret-1")
    v["commit1"] = sha256_of_hex(v["secret1"])
    v["wrongSecret"] = secret_from_label("namespace-succession-demo-wrong-guess")
    v["wrongSecretHash"] = sha256_of_hex(v["wrongSecret"])
    v["commitB"] = sha256_of_hex(secret_from_label("namespace-succession-demo-secret-b"))

    v["identityId"] = IDENTITY_ID
    v["identityIdB"] = IDENTITY_ID_B
    v["identityIdHex"] = to_hex_text(IDENTITY_ID)
    v["actTagHexExpected"] = ACT_TAG_HEX
    v["epoch0Hex"] = to_hex_int(0)
    v["epoch1Hex"] = to_hex_int(1)
    v["nonce0Hex"] = to_hex_int(0)
    v["nonce1Hex"] = to_hex_int(1)

    v["schemeClassical"] = SCHEME_CLASSICAL
    v["schemeSuccessor"] = SCHEME_SUCCESSOR

    v["labelOwner"] = LABEL_OWNER
    v["labelOwnerStandby"] = LABEL_OWNER_STANDBY
    v["labelAttacker"] = LABEL_ATTACKER
    v["labelSuccessor"] = LABEL_SUCCESSOR
    v["labelRecipient"] = LABEL_RECIPIENT
    v["labelGhost"] = LABEL_GHOST

    # 1. The owner's lawful action at epoch 0, nonce 0: re-point to its standby.
    v["ownerActDigest"] = act_digest(IDENTITY_ID, 0, 0, LABEL_OWNER_STANDBY)
    v["ownerActSig"] = sign_digest(classical, v["ownerActDigest"])

    # 2. The same key acting again at nonce 1, re-pointing back. Shows the nonce
    #    chain continuing, and that nonce 0's signature is spent.
    v["ownerActDigestN1"] = act_digest(IDENTITY_ID, 0, 1, LABEL_OWNER)
    v["ownerActSigN1"] = sign_digest(classical, v["ownerActDigestN1"])

    # 3. The exposure: the attacker holds the recovered private key and
    #    re-points the controller to itself. Valid, because it is the same key.
    v["attackerActDigest"] = act_digest(IDENTITY_ID, 0, 0, LABEL_ATTACKER)
    v["attackerActSig"] = sign_digest(classical, v["attackerActDigest"])

    # 3b. The same theft one nonce later, so the demo can show a lawful action
    #     first and the theft after it.
    v["attackerActDigestN1"] = act_digest(IDENTITY_ID, 0, 1, LABEL_ATTACKER)
    v["attackerActSigN1"] = sign_digest(classical, v["attackerActDigestN1"])

    # 4. A valid signature over a label the Directory does not carry.
    v["ghostActDigest"] = act_digest(IDENTITY_ID, 0, 0, LABEL_GHOST)
    v["ghostActSig"] = sign_digest(classical, v["ghostActDigest"])

    # 5. A tampered signature over the owner's own digest.
    v["tamperedActSig"] = tamper(v["ownerActSig"])

    # 6. A successor that does hold a classical key, acting at epoch 1 nonce 0.
    v["successorActDigest"] = act_digest(IDENTITY_ID, 1, 0, LABEL_RECIPIENT)
    v["successorActSig"] = sign_digest(successor, v["successorActDigest"])

    # 7. The owner's action as it would be replayed at the next nonce and at the
    #    next epoch: same action, different digest, so the signature is dead.
    v["ownerActDigestAtNonce1"] = act_digest(IDENTITY_ID, 0, 1, LABEL_OWNER_STANDBY)
    v["ownerActDigestAtEpoch1"] = act_digest(IDENTITY_ID, 1, 0, LABEL_OWNER_STANDBY)

    # 8. The quantum-safe key. Two derived keys: the one installed at recovery
    #    and the one its first signature names as its successor. The vectors
    #    carry the seeds, not the signatures: a literal signature is 512 values
    #    of 64 hex, and DAML derives the same key from the same seed.
    v["qsSeedA"] = secret_from_label("namespace-succession-demo-qs-key-a")
    v["qsSeedB"] = secret_from_label("namespace-succession-demo-qs-key-b")
    privA = qs_private(v["qsSeedA"])
    pubA = qs_public(privA)
    v["qsFingerprintA"] = qs_fingerprint(pubA)
    v["qsFingerprintB"] = qs_fingerprint(qs_public(qs_private(v["qsSeedB"])))
    v["qsAction"] = LABEL_RECIPIENT
    v["qsEpochHex"] = to_hex_int(1)
    v["qsDigestA"] = qs_action_digest(IDENTITY_ID, 1, LABEL_RECIPIENT, v["qsFingerprintB"])
    # The same key signing a different action: a different digest, so the
    # signature below must not verify against it.
    v["qsDigestTampered"] = qs_action_digest(IDENTITY_ID, 1, LABEL_ATTACKER, v["qsFingerprintB"])
    # The SAME identity, epoch, action text and next key, under the transfer
    # tag: a different digest, so an action signature is not a transfer
    # signature and the reverse.
    v["qsDigestSameAsTransfer"] = qs_transfer_digest(
        IDENTITY_ID, 1, LABEL_RECIPIENT, v["qsFingerprintB"])
    v["qsTransferAction"] = qs_transfer_action("ASSET-0002", IDENTITY_ID_B)
    v["qsTransferDigestA"] = qs_transfer_digest(
        IDENTITY_ID, 1, v["qsTransferAction"], v["qsFingerprintB"])
    assert v["qsDigestA"] != v["qsDigestSameAsTransfer"], \
        "the two tags produce the same digest; they are not separating anything"
    revealed, others = qs_sign(privA, v["qsDigestA"])
    # One concrete value from each half, so DAML is checked against Python's
    # own bytes and not only against its own derivation.
    v["qsRevealed0"] = revealed[0]
    v["qsOther0"] = others[0]
    v["qsBit0"] = str(qs_bits(v["qsDigestA"])[0])
    v["qsSigBytes"] = str((len(revealed) + len(others)) * 32)

    assert not qs_verify(v["qsDigestSameAsTransfer"], revealed, others, v["qsFingerprintA"]), \
        "an action signature verified as a transfer signature"
    assert qs_verify(v["qsDigestA"], revealed, others, v["qsFingerprintA"]), \
        "the quantum-safe signature does not verify against its own key"
    assert not qs_verify(v["qsDigestTampered"], revealed, others, v["qsFingerprintA"]), \
        "the signature verified against a tampered action"
    assert not qs_verify(v["qsDigestA"], revealed, others, v["qsFingerprintB"]), \
        "the signature verified against the wrong key"
    flipped = list(revealed)
    flipped[7] = qs_secret(v["qsSeedA"], 7, 1 - qs_bits(v["qsDigestA"])[7])
    assert not qs_verify(v["qsDigestA"], flipped, others, v["qsFingerprintA"]), \
        "the signature verified with a secret from the wrong side of a bit"

    # 9. Intent bindings, over text stand-ins for parties.
    v["intentClaimantText"] = INTENT_CLAIMANT_TEXT
    v["intentOtherText"] = INTENT_OTHER_TEXT
    v["intentBinding0"] = intent_binding(v["secret0"], INTENT_CLAIMANT_TEXT)
    v["intentBindingOther"] = intent_binding(v["secret0"], INTENT_OTHER_TEXT)
    v["intentBindingWrongSecret"] = intent_binding(v["wrongSecret"], INTENT_CLAIMANT_TEXT)

    # ── self-verify before emitting anything ────────────────────────────────
    for name in ("classicalPubKey", "successorPubKey", "classicalPubKeyB"):
        assert len(v[name]) == 176, f"{name} not 176 hex"
    assert len({v["classicalPubKey"], v["successorPubKey"], v["classicalPubKeyB"]}) == 3, \
        "public keys collide"
    assert len(v["secret0"]) == 64 and len(v["secret1"]) == 64, "secret not 32 bytes"
    assert len({v["commit0"], v["commit1"], v["commitB"], v["wrongSecretHash"]}) == 4, \
        "commitments collide"
    assert sha256_of_hex(v["secret0"]) != v["commit1"], \
        "revealed secret satisfies the next commitment"

    assert verify(v["classicalPubKey"], v["ownerActSig"], v["ownerActDigest"]), \
        "owner action signature self-verify FAILED"
    assert verify(v["classicalPubKey"], v["ownerActSigN1"], v["ownerActDigestN1"]), \
        "owner nonce-1 signature self-verify FAILED"
    assert verify(v["classicalPubKey"], v["attackerActSig"], v["attackerActDigest"]), \
        "attacker action signature self-verify FAILED"
    assert verify(v["classicalPubKey"], v["attackerActSigN1"], v["attackerActDigestN1"]), \
        "attacker nonce-1 signature self-verify FAILED"
    assert not verify(v["classicalPubKey"], v["attackerActSig"], v["attackerActDigestN1"]), \
        "attacker nonce-0 signature verified at nonce 1"
    assert verify(v["classicalPubKey"], v["ghostActSig"], v["ghostActDigest"]), \
        "ghost-label signature self-verify FAILED"
    assert verify(v["successorPubKey"], v["successorActSig"], v["successorActDigest"]), \
        "successor action signature self-verify FAILED"

    assert not verify(v["classicalPubKey"], v["tamperedActSig"], v["ownerActDigest"]), \
        "tampered signature unexpectedly verified"
    assert not verify(v["classicalPubKey"], v["ownerActSig"], v["ownerActDigestAtNonce1"]), \
        "nonce-0 signature verified against the nonce-1 digest"
    assert not verify(v["classicalPubKey"], v["ownerActSig"], v["ownerActDigestAtEpoch1"]), \
        "epoch-0 signature verified against the epoch-1 digest"
    assert not verify(v["successorPubKey"], v["ownerActSig"], v["ownerActDigest"]), \
        "owner signature verified under the successor key"

    # The nonce really is bound: same identity, epoch and action, different digest.
    assert v["ownerActDigest"] != v["ownerActDigestAtNonce1"], "the nonce is not bound"
    assert v["ownerActDigest"] != v["ownerActDigestAtEpoch1"], "the epoch is not bound"
    assert v["ownerActDigest"] != v["attackerActDigest"], "the action is not bound"

    # Intent bindings separate claimants and secrets.
    assert len({v["intentBinding0"], v["intentBindingOther"],
                v["intentBindingWrongSecret"]}) == 3, "intent bindings collide"

    return v


# ── emit the DAML module ────────────────────────────────────────────────────

HEADER = '''-- SPDX-License-Identifier: Apache-2.0
-- Vectors.daml : GENERATED. Do not edit by hand.
--
-- Written by tools/gen_vectors.py, which self-verifies every signature with
-- coincurve (libsecp256k1) before emitting. Regenerate with:
--
--   .venv/bin/python tools/gen_vectors.py
--
-- These are the only digests, commitments and signatures the package uses.
-- TestEncodingGate asserts that DAML reproduces each of them; if it does not,
-- DAML and Python disagree about the encoding, and work stops there. Read the
-- mismatch. Never adjust a value here to reach green.

module Vectors where
'''


def daml_text(name: str, value: str, comment: str = "") -> str:
    c = f"   -- {comment}" if comment else ""
    return f'{name} : Text\n{name} = "{value}"{c}\n'


def emit(v: dict) -> str:
    o = [HEADER]

    o.append("""
-- ── identities, schemes and the pinned hex encodings ────────────────────────
-- Each *Hex value is what DAML's toHex must produce for the value beside it,
-- so the encoding itself is under test and not only the hashing.
""")
    o.append(daml_text("identityId", v["identityId"]))
    o.append(daml_text("identityIdB", v["identityIdB"], "the transfer target"))
    o.append(daml_text("identityIdHex", v["identityIdHex"], "toHex identityId"))
    o.append(daml_text("actTagHexExpected", v["actTagHexExpected"],
                       f'toHex "{ACT_TAG}"; Encoding.actTagHex must equal this'))
    o.append(daml_text("epoch0Hex", v["epoch0Hex"], "toHex (0 : Int), 8-byte BE"))
    o.append(daml_text("epoch1Hex", v["epoch1Hex"], "toHex (1 : Int), 8-byte BE"))
    o.append(daml_text("nonce0Hex", v["nonce0Hex"]))
    o.append(daml_text("nonce1Hex", v["nonce1Hex"]))
    o.append(daml_text("schemeClassical", v["schemeClassical"]))
    o.append(daml_text("schemeSuccessor", v["schemeSuccessor"],
                       "the ledger cannot verify this one; that is the point"))

    o.append("""
-- ── Directory labels ────────────────────────────────────────────────────────
-- A classical action signs a LABEL, not a party: a Canton party identifier is
-- allocated at run time and cannot be signed off ledger. The registry's
-- Directory resolves the label on ledger.
""")
    o.append(daml_text("labelOwner", v["labelOwner"]))
    o.append(daml_text("labelOwnerStandby", v["labelOwnerStandby"]))
    o.append(daml_text("labelAttacker", v["labelAttacker"]))
    o.append(daml_text("labelSuccessor", v["labelSuccessor"]))
    o.append(daml_text("labelRecipient", v["labelRecipient"]))
    o.append(daml_text("labelGhost", v["labelGhost"], "deliberately not in the Directory"))

    o.append("""
-- ── keys ────────────────────────────────────────────────────────────────────
-- 176-hex secp256k1 SubjectPublicKeyInfo DER. classicalPubKey is the key the
-- identity is created with and the key the attacker is assumed to have
-- recovered: there is one private key behind it, which is why no signature
-- check can separate the owner from the attacker.
""")
    o.append(daml_text("classicalPubKey", v["classicalPubKey"]))
    o.append(daml_text("successorPubKey", v["successorPubKey"]))
    o.append(daml_text("classicalPubKeyB", v["classicalPubKeyB"]))

    o.append("""
-- ── successor secrets and commitments ───────────────────────────────────────
-- commitN = sha256 secretN, over the decoded bytes of the 64-hex secret.
""")
    o.append(daml_text("secret0", v["secret0"]))
    o.append(daml_text("commit0", v["commit0"], "sha256 secret0"))
    o.append(daml_text("secret1", v["secret1"]))
    o.append(daml_text("commit1", v["commit1"], "sha256 secret1"))
    o.append(daml_text("wrongSecret", v["wrongSecret"]))
    o.append(daml_text("wrongSecretHash", v["wrongSecretHash"], "not commit0"))
    o.append(daml_text("commitB", v["commitB"]))

    o.append("""
-- ── action digests and signatures ───────────────────────────────────────────
-- digest = sha256 (actTagHex <> toHex identityId <> toHex epoch
--                            <> toHex actionNonce <> toHex newControllerLabel)
""")
    o.append(daml_text("ownerActDigest", v["ownerActDigest"],
                       "epoch 0, nonce 0, labelOwnerStandby"))
    o.append(daml_text("ownerActSig", v["ownerActSig"], "by classicalPubKey"))
    o.append(daml_text("ownerActDigestN1", v["ownerActDigestN1"],
                       "epoch 0, nonce 1, labelOwner"))
    o.append(daml_text("ownerActSigN1", v["ownerActSigN1"], "by classicalPubKey"))
    o.append(daml_text("attackerActDigest", v["attackerActDigest"],
                       "epoch 0, nonce 0, labelAttacker"))
    o.append(daml_text("attackerActSig", v["attackerActSig"],
                       "by the SAME classical key"))
    o.append(daml_text("attackerActDigestN1", v["attackerActDigestN1"],
                       "epoch 0, nonce 1, labelAttacker"))
    o.append(daml_text("attackerActSigN1", v["attackerActSigN1"],
                       "the same theft, one nonce later"))
    o.append(daml_text("ghostActDigest", v["ghostActDigest"],
                       "epoch 0, nonce 0, labelGhost"))
    o.append(daml_text("ghostActSig", v["ghostActSig"],
                       "valid signature over a label the Directory lacks"))
    o.append(daml_text("tamperedActSig", v["tamperedActSig"],
                       "ownerActSig, last byte flipped"))
    o.append(daml_text("successorActDigest", v["successorActDigest"],
                       "epoch 1, nonce 0, labelRecipient"))
    o.append(daml_text("successorActSig", v["successorActSig"], "by successorPubKey"))
    o.append(daml_text("ownerActDigestAtNonce1", v["ownerActDigestAtNonce1"],
                       "same action, nonce 1: ownerActSig is dead here"))
    o.append(daml_text("ownerActDigestAtEpoch1", v["ownerActDigestAtEpoch1"],
                       "same action, epoch 1: ownerActSig is dead here"))

    o.append("""
-- ── claim intent bindings ───────────────────────────────────────────────────
-- binding = sha256 (secret <> toHex claimant). A real claimant is a Party,
-- whose identifier is allocated at run time, so these vectors use a fixed TEXT
-- stand-in; the gate asserts that DAML's toHex on a Party equals toHex of that
-- party's text, which is what makes the two equivalent.
""")
    o.append("""
-- ── the quantum-safe key (Lamport over SHA-256) ─────────────────────────────
-- The seeds, not the signatures: a signature is 512 values of 64 hex, and the
-- test derives the same key from the same seed on both sides. The service
-- draws real keys from the OS entropy pool; only these test keys are derived.
""")
    o.append(daml_text("qsSeedA", v["qsSeedA"]))
    o.append(daml_text("qsSeedB", v["qsSeedB"], "the key the first signature names as next"))
    o.append(daml_text("qsFingerprintA", v["qsFingerprintA"]))
    o.append(daml_text("qsFingerprintB", v["qsFingerprintB"]))
    o.append(daml_text("qsAction", v["qsAction"]))
    o.append(daml_text("qsEpochHex", v["qsEpochHex"], "toHex (1 : Int)"))
    o.append(daml_text("qsDigestA", v["qsDigestA"], "identity, epoch 1, qsAction, next = B"))
    o.append(daml_text("qsDigestTampered", v["qsDigestTampered"], "the same key, another action"))
    o.append(daml_text("qsDigestSameAsTransfer", v["qsDigestSameAsTransfer"],
                       "everything the same but the tag: must not verify"))
    o.append(daml_text("qsTransferActionExpected", v["qsTransferAction"],
                       "Encoding.qsTransferAction must build this"))
    o.append(daml_text("qsTransferDigestA", v["qsTransferDigestA"]))
    o.append(daml_text("qsRevealed0", v["qsRevealed0"], "the secret revealed for bit 0"))
    o.append(daml_text("qsOther0", v["qsOther0"], "the hash of bit 0's unrevealed side"))
    o.append(daml_text("qsBit0", v["qsBit0"]))
    o.append(daml_text("qsSigBytes", v["qsSigBytes"], "bytes on the wire per signature"))

    o.append("""
-- ── claim intent bindings ───────────────────────────────────────────────────
""")
    o.append(daml_text("intentClaimantText", v["intentClaimantText"]))
    o.append(daml_text("intentOtherText", v["intentOtherText"]))
    o.append(daml_text("intentBinding0", v["intentBinding0"],
                       "secret0 bound to intentClaimantText"))
    o.append(daml_text("intentBindingOther", v["intentBindingOther"],
                       "secret0 bound to a different claimant"))
    o.append(daml_text("intentBindingWrongSecret", v["intentBindingWrongSecret"],
                       "a different secret, same claimant"))
    return "".join(o)


def main() -> int:
    v = build()
    text = emit(v)
    if "--print" in sys.argv:
        print(text, end="")
        return 0
    target = Path(__file__).resolve().parent.parent / "tests" / "daml" / "Vectors.daml"
    target.write_text(text)
    print(f"wrote {target}")
    print(f"  commit0           {v['commit0']}")
    print(f"  ownerActDigest    {v['ownerActDigest']}")
    print(f"  attackerActDigest {v['attackerActDigest']}")
    print(f"  intentBinding0    {v['intentBinding0']}")
    print(f"  qsFingerprintA    {v['qsFingerprintA']}")
    print(f"  qsDigestA         {v['qsDigestA']}")
    print(f"  signature bytes   {v['qsSigBytes']}")
    print("  self-verify (coincurve): owner, owner@nonce1, attacker, ghost,")
    print("  successor all OK; tampered, nonce-replay, epoch-replay and")
    print("  wrong-key all rejected")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
