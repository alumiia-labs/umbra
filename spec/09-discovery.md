# UMBRA Protocol Specification — Part 9: Discovery, Handles, and Key Transparency

**Status:** Draft
**Version:** 0.63.0
**Date:** 2027-01-01

---

## 9.1 The result that shapes this part

Key transparency has real deployments. WhatsApp shipped it in April 2023. Apple
shipped iMessage Contact Key Verification in iOS 17.2. Meta Messenger shipped it
in November 2025. Signal shipped Automatic Key Verification in August 2026. The
IETF KEYTRANS working group agreed on a combined tree design, and UMBRA adopts
that design.

But the most important finding is **negative**, and the design has to accept it:

> **Each deployed key-transparency system gets its enumeration resistance from
> server-side access control and from rate limiting. No such system gets that
> resistance from cryptography.**

The SoK of KT security goals (eprint 2024/1938) calls this property "Privacy via
Access Control". That paper shows that CONIKS, SEEMless, OPTIKS, and the
KEYTRANS architecture all depend on it. Parakeet states directly that anonymous
lookups operate "counter to our privacy requirement."

The consequences are measured, and they are not hypothetical:

- Gegenhuber and others (NDSS 2026) enumerated **3.5 billion WhatsApp accounts
  at 7 000 accounts each second, from one university IP address**. **No party
  blocked them.** They collected X25519 identity keys and 77 million profile
  photos.
- Hagen and others (NDSS 2021) showed that a hash of a phone number gives no
  protection. They used 24 GB of custom rainbow tables at 52 ms for each hash.
  The success rate was more than 99.99 % over 118 billion numbers.

A human-readable handle has low entropy by definition. **UMBRA cannot make its
handle directory unenumerable.** Thus UMBRA does the one honest thing that is
available:

> **Bound what a crawl gives.** The directory contains only ephemeral,
> single-purpose, and rotatable values. A full crawl gives the list of the
> handles and sufficient data to send a contact request to each one. It gives
> nothing that names a person, and Part 15 §15.2.5 states the residual.

## 9.2 Scope: opted-in entries only

**The transparency log covers opted-in handles and opted-in Public Addresses
only. It does not cover pairwise contacts.** §9.3.3 gives the address entry.

A contact from a QR code or from a shared link received the key on an
authenticated out-of-band channel. Thus key transparency adds nothing for such a
contact. The inclusion of such contacts also builds the global directory that
UMBRA exists to prevent.

This reduction of the scope is the largest one available, and it gives four
concrete benefits. The tree holds 10⁵ to 10⁷ entries and not 10⁹. A snapshot for
each epoch becomes affordable. Parakeet-style compaction is not necessary. The
dangerous liveness assumption disappears, which is the assumption that a user
comes online between two tombstone epochs.

## 9.3 What the directory contains

A directory entry holds **only** these fields:

```
DirectoryEntry {
    handle          UTF-8, ≤ 32 bytes + discriminator
    HK_pub          X25519 + ML-KEM-768 public keys      (the L2 handle key)
    rendezvous      queue address, rotatable at any time
    version         u32
}
```

**[DIS-140]** A `DirectoryEntry` on the wire MUST be `handle_len u8 ||
handle || HK_pub [1216]u8 || rendezvous [129]u8 || version u32`, with the
canonical handle of §9.3.2 in `handle` and the `QueueAddress` of Part 6 §6.6.10
in `rendezvous`. A tombstone of §9.9.2 holds zero bytes in `HK_pub` and in
`rendezvous`, and no other entry holds a zero byte in either field.

An entry contains **no** profile name, **no** avatar, **no** status text, **no**
key-rotation timestamp, and **no** long-lived value.

`HK_pub` is the public half of `HandleKey_{j,r}` of Part 4 §4.2.4. That key is
separate from the Public Address key, thus a crawl does not link a handle to a
Public Address. The user rotates it with one tap, and the rotation counter `r`
makes the new key.

A full crawl of the directory gives the existing handle strings, the rotatable
handle public keys, and the rotatable rendezvous addresses. That data is
sufficient to spam a request queue. That data is not sufficient to deanonymize,
to locate, or to link a person. The user rotates each value with one tap.

**Part 2 states this residual leak, and this part does not hide it.** UMBRA does
not claim enumeration resistance for the handle directory.

### 9.3.1 Rich profile data lives in an encrypted blob

The profile name, the avatar, and the welcome message travel in a **blob that
the client encrypts**. The key for that blob is in the fragment of the shared
link, and the directory does not hold it:

```
umbra://h/<handle>#<128-bit fragment>

directory index = VOPRF over <handle> only
blob key        = HKDF-SHA3-256( salt = "", ikm = fragment,
                                 info = "umbra/v1/profile-blob" || <handle>, L = 32 )
```

Part 5 §5.11 holds the label `"umbra/v1/profile-blob"`. **[DIS-141]** A client
MUST seal the profile blob as `0x01 || nonce [24]u8 || XChaCha20-Poly1305(blob
key, nonce, profile, ad = <handle>)`, with the canonical handle as the
associated data and the nonce from the device CSPRNG.

A person that types a bare handle gets the rendezvous queue only, and that
person has to ask for permission. A person that receives the full link gets the
profile directly.

- **[DIS-175]** The directory MUST keep the sealed blob of a live label beside
  it, and the log MUST NOT commit the blob. The holder writes the blob under a
  blob challenge (purpose `0x03` of §9.10) whose answer binds the blob bytes,
  and §9.9.3 gives its derivation. An empty blob drops it. A lookup MUST
  return the blob of the label that it proves, and no blob for a tombstone.
- **[DIS-176]** The plaintext of the blob MUST be `0x01 || name_len u8 ||
  name || welcome_len u16 || welcome || picture_len u16 || picture`: UTF-8 of
  at most 32 bytes, UTF-8 of at most `WELCOME_MAX` bytes, and a JPEG of at most
  `PICTURE_MAX` bytes or nothing.

  `PICTURE_MAX` bounds the bytes of a JPEG and not its canvas (Part 14 rule
  `IMP-166`). Thus the picture has these rules:

  - A client MUST read the pixel size of the picture before it decodes it.
  - A client MUST take the pixel size from the frame header of the JPEG, with
    no decoder.
  - A client MUST decode the picture to at most 1 024 pixels on each side.
  - A client MUST treat each of two pictures as another form. The first is a
    picture that holds no baseline, extended, or progressive frame header
    before its first scan. The second is a picture whose frame header names a
    side of zero or a side above 1 024 pixels. The re-encode of `DIS-001`
    writes no such picture.

  **[DIS-177]** A client MUST reject each other form, and a blob that does not
  open under the fragment shows no profile.
- **[DIS-178]** A tombstone MUST take the blob with it, whether the holder
  wrote it or the lease lapsed.
- **[DIS-179]** The link MUST be `umbra://h/<name>%23<discriminator>#<fragment>`,
  with the fragment in the base32 of Part 4 §4.2.3. The `%23` keeps the `#` of
  the handle out of the fragment of the URI. A client MUST also read a `#` in
  its place, because the last `#` starts the fragment. A client MUST read the
  last `%23` before the fragment as that `#`, and no other one. A client MUST
  keep one fragment for a handle until the handle goes.

> *Cause.* The sealed blob needs a place that a lookup reaches. The directory
> holds the label already, and it answers each lookup through OHTTP, thus it
> adds no party. It learns the length of a sealed blob and the time of a
> write, and it holds no key. The answer binds the blob, thus a replay of an
> answer writes no other blob.

This design prevents the outcome of 77 million scraped profile photos.

The blob holds the selected picture of a Profile (Part 4 §4.2.5). Three rules
apply to that picture.

1. **[DIS-001]** A client MUST re-encode a selected picture before it stores
   that picture in the blob. **[DIS-002]** The re-encode MUST remove each
   metadata field. **[DIS-003]** The re-encode MUST hold the result inside the
   `B2` bucket of 8 KiB.
2. **[DIS-004]** If the user selects one picture for two Profiles, the client
   MUST warn. **[DIS-005]** The client MUST get an explicit confirmation. Part 4
   §4.2.5 gives the cross-Profile rules and the rule for a reused name.
3. **[DIS-006]** A client MUST NOT put a pet-avatar (§9.8) in the blob. A
   pet-avatar is local state, and no party receives it.

> *Cause.* Image metadata carries GPS coordinates. A picture above `B2` becomes
> a Part 12 attachment, and an attachment has a different metadata profile. A
> size fingerprint is not a cause here, because Part 3 §3.3 pads each cell to
> one of four sizes. Thus each picture inside `B2` looks the same on the wire.

### 9.3.2 The canonical form of a handle

Two strings that render as one string have to name one entry. The profile
below fixes one form of the `name` part, and each use of a handle in this part
starts from that form.

- **[DIS-088]** A client MUST apply the `UsernameCaseMapped` profile of RFC 8265
  to the `name` part before each use of a handle. That profile applies the
  `IdentifierClass` of RFC 8264, the width mapping, the case mapping, NFC, and
  the bidi rule. **[DIS-089]** A client MUST reject a `name` part that the
  profile rejects, and a `name` part whose profile output holds `#`, `%`,
  `@`, or `/`. The `IdentifierClass` passes those four marks. A `#` in a
  name gives a handle two readings, and a `%23` in a name reads as the `#`
  of another handle in the link of `DIS-179`.
- **[DIS-090]** A client MUST measure the 32-byte limit of §9.3 on the output
  of the profile. The discriminator is ASCII digits, and the profile does not
  change it.
- **[DIS-091]** A directory MUST reject a registration whose `name` part
  changes under the profile. The four marks of `DIS-089` bind a
  registration. A label that a directory registered before that rule can hold
  one of them. The directory MUST still take three writes for such a label. The
  first is the write of its holder that moves the label to a new queue or a new
  key. The second is the tombstone of `DIS-171`. The third is the renewal of
  its lease. The directory MUST NOT take a registration of such a label again.
  Without that, the holder of such a handle could not retire it.
- The **canonical handle** is `@`, the profile output, `#`, and the
  discriminator. **[DIS-092]** A client MUST use the canonical handle at each
  use of `<handle>` in this part. That use includes the VOPRF input of §9.3.1
  and the blob key of §9.3.1.

> *Cause.* A handle with no normalization gives the VOPRF the bytes that the
> user typed. A `name` in NFD and the same `name` in NFC then give two
> directory indexes, and a lookup of the one misses the other. Signal avoids
> the problem with an ASCII grammar, and UMBRA keeps a Unicode `name`. The
> profile maps two renderings to one string, and it rejects a control character.
> A confusable pair stays, because no profile removes it. DIS-016 makes a handle
> no verified identity, and §9.8 gives the petname that the user trusts instead.

### 9.3.3 The address index

Part 4 §4.2.3 gives a Public Address a wire form, which is 20 bytes of the hash
of `PublicAddressKey_j.pk`. A person that holds that string, or the reusable
link of Part 4 §4.3.2, needs a rendezvous queue and an encapsulation key. The
address index gives both. It is a second label space in the tree of §9.5, and
the handle index is the first.

```
AddressEntry {
    address         [20]u8         // SHA3-256(PublicAddressKey_j.pk)[0..20], Part 4 §4.2.3
    address_pk      [1216]u8       // the public half of PublicAddressKey_j, X25519 then ML-KEM-768
    rendezvous      QueueAddress   // 129 bytes, Part 6 §6.6.10, rotatable at any time
    version         u32
}

label = VOPRF over ( "umbra/v1/address-index" || address )
```

An `AddressEntry` is 1 369 bytes. The label prefix keeps the address label
space apart from the handle label space of §9.3.1 under one VOPRF key. Part 5
§5.11 holds that label. A handle label is the VOPRF over the canonical handle
alone, thus no address label equals a handle label.

- **[DIS-103]** A client MUST NOT publish an `AddressEntry` without an explicit
  act of the user for that Public Address. Part 4 §4.2.3 makes a publication an
  explicit, informed, and revocable act, and this index does not change it.
- **[DIS-104]** A client MUST set `address_pk` to the public half of the
  `PublicAddressKey_j` whose hash is `address`. **[DIS-105]** A client that
  reads an `AddressEntry` MUST compute `SHA3-256(address_pk)[0..20]`.
  **[DIS-128]** The client MUST NOT use an entry whose result differs from
  `address`.
- **[DIS-106]** A client MUST NOT name one rendezvous queue in an
  `AddressEntry` and in a `DirectoryEntry`. **[DIS-107]** A client MUST poll the
  rendezvous queue of an `AddressEntry` under `DIS-014` and `DIS-015`. That is
  the poll of a handle queue.
- **[DIS-108]** An `AddressEntry` MUST use the registration, the lease, the
  tombstone, the renewal, and the write authorization of §9.9. In each of those
  constructions, `address_pk` takes the place of `HK_pub`, and the 20 bytes of
  `address` take the place of `handle`.
- **[DIS-109]** A directory MUST NOT serve a list of the address labels.
  **[DIS-129]** A directory MUST NOT answer a query that names a prefix of an
  address.

> *Cause.* Part 4 §4.3.3 lets a stranger paste an `umbra:pub:` string, and an
> index has to resolve that string. The handle index of §9.3 holds `HK_pub`,
> which Part 4 rule `IDN-105` keeps apart from `PublicAddressKey_j`, thus that
> index cannot serve the address. The address is a 160-bit value, thus a crawl
> that enumerates the handle index finds no address entry. Part 15 §15.2.5
> states that difference. `DIS-106` keeps the two entries of one Profile apart
> at the rendezvous queue, because one shared queue address links the handle to
> the address under a crawl. Part 4 §4.2.4 gives the cause of that separation.
> Part 2 §2.4.2 goal S1 names this index.

## 9.4 Lookup: blind the query, meter the chokepoint

```
1. Client blinds the handle with a VOPRF (RFC 9497, ristretto255-SHA512).
2. Directory evaluates under its key, returning a DLEQ proof of correct evaluation.
3. Client unblinds to obtain the search key.
4. Client fetches the KEYTRANS inclusion or absence proof for that key.
```

An address lookup blinds `"umbra/v1/address-index" || address` in step 1, and
steps 2 to 4 do not change.

The evaluation **does not show the plaintext handle** to the directory. The
lookup that follows sends the search key, and the directory holds the label
of each registered handle under that key, thus it maps the lookup of a
registered handle to that handle. OHTTP hides who asked, and Part 15 §15.3
records the residual. An anonymous crawler has to pass one chokepoint. That
chokepoint is one operation that a party can meter, and it shows nothing
about the handle in the query.

### 9.4.1 Metering with anonymous tokens

The rate limit applies to the **OPRF evaluations** and not to the tree lookups.
The rate limit uses the first-party token of Part 13 §13.3.2 and not accounts.
There is one token for each evaluation. The issuer of Part 13 §13.9 issues the
tokens, and its key is separate from the key of the directory.

Obey the warning in RFC 9576. **Each bit of token metadata decreases the
anonymity set exponentially, and a key rotation divides the users.** Thus UMBRA
uses one token type, one issuer configuration, and one slow globally
synchronized rotation schedule (Part 13 §13.6).

A cheap proof-of-work on the client is the layer below. It is a fallback with no
dependency. Thus the directory degrades gracefully, and it does not fail closed,
if the issuer is unavailable. Part 13 §13.8 rule `ABU-070` gives the directory
an effort floor of `POW_LOOKUP_FLOOR`, thus a lookup with no token is not free.

## 9.5 The transparency log

### 9.5.1 Structure

UMBRA uses the KEYTRANS **combined tree**. That structure is a VRF-blinded
Merkle prefix tree. A snapshot of that tree goes into a left-balanced
append-only log tree, with HMAC commitments and a binary-ladder search.

**[DIS-007]** **The VRF inputs MUST be `(label || version)`, and not `label`
alone.** This rule is not negotiable. A fixed tree position for each user gives
the CONIKS tracing vulnerability. In that vulnerability, the sibling in your own
inclusion proof shows when your neighbor rotates a key. That leak continues
forever, and it continues after that neighbor removes you.

More requirements:

- **[DIS-008]** The tree MUST use a **fresh tree-wide nonce at each epoch**
  (CONIKS §3.1).
- **[DIS-009]** The leaf MUST commit to the **handle string** and not to the
  index. Thus a VRF key that an attacker chooses cannot collide two handles.
- **[DIS-010]** There MUST be a maximum of **one update for each label in each
  epoch**.

**The layout.** The KEYTRANS draft leaves the byte layout to its profile, and
this section gives the profile of UMBRA. Each hash is SHA3-256.

```
search_key   = the VOPRF output of §9.4 step 3, 64 bytes
index(v)     = ECVRF_hash( search_key || BE32(v) )[0..32]          // version v
commitment   = HMAC-SHA3-256( key = opening, "umbra/v1/log-commit" || entry )

empty(d)     = H( 0x10 || nonce_e || prefix(index, d) || BE16(d) )
leaf(d)      = H( 0x11 || nonce_e || index || BE16(d) || commitment )
interior     = H( 0x12 || left || right )

log_leaf_e   = H( 0x00 || nonce_e || prefix_root_e )
log_node     = H( 0x01 || left || right )
```

The terms of the layout:

- The **prefix tree** is a binary tree over the bits of `index`, the most
  significant bit first. A leaf sits at the first depth `d` where no other
  leaf shares its first `d` bits. The prefix tree holds each version of each
  label that the log ever took, thus it only grows.
- `prefix(index, d)` is `index` with each bit from position `d` on cleared.
- The **log tree** is the left-balanced tree of Part 10 §10.5.3 over one
  `log_leaf_e` for each epoch `e`. `tree_size` of §9.5.2 counts those leaves.
- `opening` is 32 bytes from the CSPRNG of the log operator.
- `entry` is the encoded `DirectoryEntry`, `AddressEntry`, or
  `IssuerKeyEntry` of Part 13 §13.5.
- Part 5 §5.11 holds the label `"umbra/v1/log-commit"`.

- **[DIS-145]** The VRF input of a version MUST be `search_key || BE32(version)`,
  where `search_key` is the VOPRF output over the label input. Thus the
  directory reads no handle at a lookup, and `DIS-007` holds. **[DIS-146]** The
  first version of a label MUST be 0, and each next version MUST be one above
  the version before it.
- **[DIS-147]** The log operator MUST compute each hash of the prefix tree
  under the nonce of the epoch, and it MUST NOT use one nonce in two epochs.
- **[DIS-148]** The log operator MUST NOT change a leaf and MUST NOT remove a
  leaf. A new version of a label takes a new index, thus no update needs
  either act.

**The binary ladder.** The ladder of a label whose newest version is `n` is a
list of versions. It holds `2^k − 1` for `k` = 0, 1, 2, and so on, up to the
first value above `n`. A binary search then runs between the last value at or
below `n` and the first value above it, until the two are `n` and `n + 1`. A
version at or below `n` is present, and a version above `n` is absent. The
ladder of a label with no version is version 0 alone, absent. A ladder holds 65
steps at the most.

```
LookupProof {                     // the answer of §9.4 step 4
    version        u8             // 0x01
    tree_size      u64            // the head that the proof is under
    nonce          [32]u8         // nonce_e of the newest epoch
    prefix_root    [32]u8         // prefix_root_e of the newest epoch
    path_len       u8             // 0 to 64
    log_path       [path_len]{ side u8, sibling [32]u8 }
    found          u8             // 0x00 absent, 0x01 present
    newest         u32            // the newest version, or 0 when absent
    step_count     u8
    steps          [step_count]LadderStep
    opening        [32]u8         // present when found is 0x01
    entry_len      u16            // present when found is 0x01
    entry          [entry_len]u8
}

LadderStep {
    vrf_proof      [80]u8         // ECVRF proof over search_key || BE32(version)
    terminal       u8             // 0x00 the leaf, 0x01 an empty node, 0x02 another leaf
    commitment     [32]u8         // under 0x00
    other_index    [32]u8         // under 0x02
    other_commit   [32]u8         // under 0x02
    sibling_count  u16            // the depth of the terminal, 0 to 256
    siblings       [sibling_count][32]u8   // the root level first
}
```

- **[DIS-149]** A client MUST reject a `LookupProof` whose `tree_size` differs
  from the `tree_size` of the accepted head. **[DIS-150]** A client MUST
  recompute `log_leaf_e` from `nonce` and `prefix_root`, and it MUST verify it
  under the `root` of that head with `log_path`. **[DIS-151]** A client MUST
  reject a `log_path` with a `side` of 0x01. The newest leaf of a left-balanced
  tree has each sibling on its left, thus the proof names the newest epoch
  and no older one.
- **[DIS-152]** A client MUST compute the ladder from `found` and `newest`, and
  it MUST reject a proof whose `steps` differ from that ladder in count.
  **[DIS-153]** For each step, a client MUST verify `vrf_proof` under the VRF
  key of the directory, and it MUST verify the prefix proof at the index that
  the VRF gives. **[DIS-154]** A client MUST reject a proof where a present
  version shows no leaf, or an absent version shows one. **[DIS-155]** Under
  terminal 0x02, a client MUST reject an `other_index` that equals the index
  of the step, or that differs from it in the first `sibling_count` bits.
- **[DIS-156]** A client MUST recompute `commitment` from `opening` and `entry`,
  and it MUST reject a proof whose step at `newest` holds another value.
  **[DIS-157]** A client MUST reject a `DirectoryEntry` whose `handle` differs
  from the canonical handle of the query, or whose `version` differs from
  `newest`.
- **[DIS-158]** A client build MUST ship the ECVRF public key of the directory
  beside the genesis `LogKeySet` of `DIS-066`.

> *Cause of the ladder.* An inclusion proof of one version shows that the
> version exists, and it does not show that no newer one does. A directory
> under an order would then answer with the old key of a label after its
> holder rotated it. The absent step at `n + 1` closes that path, and the
> steps below `n` stop a directory that skips version numbers to hide one.

**The consistency of two heads.**

- **[DIS-159]** A client that retains an accepted head MUST verify a
  consistency proof from that head before it accepts a head with a higher
  `tree_size`. The proof is the list of node hashes of RFC 9162 §2.1.4 over
  the log tree. **[DIS-160]** A client MUST reject a head whose `tree_size`
  equals the `tree_size` of a retained head and whose `root` differs. That
  head and the retained one are the evidence of `DIS-051`.

**What an auditor verifies.** An auditor reads the blinded indexes and the
commitments, and it reads no label. `DIS-050` binds it to the three checks that
such a party can make.

- **[DIS-161]** Before an auditor signs the head of an epoch, it MUST verify
  that the nonce of the epoch is new, that each new leaf sits at an index that
  held no leaf, and that the log tree is the tree it signed last with one leaf
  more. The auditor recomputes the prefix root under the new nonce from the
  leaves that it holds, thus a changed leaf and a removed leaf both fail.
- An auditor cannot verify `DIS-010`, because two versions of one label sit at
  two unlinked indexes. The holder of a label verifies it with the self-check
  of `DIS-137`.

### 9.5.2 Third-party auditing, three jurisdictions

The log operates in `thirdPartyAuditing` mode, with **three independent signers
in three jurisdictions**. The signers are the project and two independent
auditors. Signer index `0` is the project, and signer indexes `1` and `2` are
the two auditors. A client accepts a tree head that two of the three signed.

Against adversary A5 this design means that **no one legal order can make a
split view**. A split view needs two signers, and no one jurisdiction holds two
of them. The freshness bound below limits an equivocation to one week.

**The bootstrap deployment.** A network starts with one operator, as Part 3
`NET-340` states for the relays and Part 10 `REL-126` for the relay
directory. The v1 reference directory is one process that holds the three
signer keys and runs both auditors. It signs each head under signer index `0`.
It makes the two auditor signatures itself after it runs the checks of
`DIS-161` on its own update.

Under that deployment, the claim that no one legal order can make a split view
does not hold. One order to the
operator of that process, or one break-in at its host, signs a split view
under three valid signatures. A client cannot tell that head from an honest
one.

The rules of this section stay as they are:

- A client verifies 2 of 3.
- A client holds each head against the one before it under `DIS-159` and
  `DIS-160`.
- The gossip of §9.5.3 still compares the heads of two clients.

What the deployment lacks is the independence of the signers, and no rule of a
client gives that. The `LogKeySet` carries no count of independent signers,
thus a client shows no provisional state for the log as it does for the relay
directory.

The deployment ends when two auditors under other control do two things:

1. They run the checks of `DIS-049` and `DIS-161` on the update set of the
   operator.
2. They sign with keys that the operator does not hold.

The rotation of `DIS-064` then moves the key set to their keys.

The `contactMonitoring` mode is untenable in UMBRA. The contacts are mutually
pseudonymous, thus no party can depend on them to monitor the labels of each
other.

**The object.** The signed tree head follows the `DirectoryRoot` pattern of
Part 10 §10.5.2. Part 5 §5.1 gives ML-DSA-65 as primitive 3, and the primitive
register holds no threshold scheme. **[DIS-043]** A signer MUST sign a
`SignedTreeHead` with ML-DSA-65. **[DIS-044]** An implementation MUST NOT use a
threshold signature construction for a tree head. **[DIS-142]** Each `sig`
MUST cover `"umbra/v1/tree-head" || version || tree_size || timestamp || root
|| keyset_hash`, which is the label and then each field before `sig_count`.

```
SignedTreeHead {
    version        u8          // 0x01
    tree_size      u64         // the epoch of the log, which is its leaf count
    timestamp      u64         // Unix seconds, set by the log operator
    root           [32]u8      // the root hash of the log tree of §9.5.1
    keyset_hash    [32]u8      // SHA3-256 over the canonical LogKeySet
    sig_count      u8          // 2 or 3
    sigs           [sig_count]SignerSig
}

SignerSig {
    signer_index   u8
    sig            [3309]u8    // ML-DSA-65, label "umbra/v1/tree-head"
}

LogKeySet {
    version        u8          // 0x01
    keyset_epoch   u64         // strictly increasing
    signer_count   u8          // 3
    keys           [signer_count][1952]u8   // ML-DSA-65 public keys
}

SignedLogKeySet {
    keyset         LogKeySet
    sig_count      u8          // 2 or 3
    sigs           [sig_count]SignerSig     // under the PREVIOUS key set
}
```

Each signature covers this preimage:

```
"umbra/v1/tree-head" || version || tree_size || timestamp || root || keyset_hash
```

`keyset_hash` is the SHA3-256 over the canonical `LogKeySet` encoding.
`LogKeySet` carries no signature field, for the cause that Part 10 §10.5.2
states. **[DIS-045]** A signer MUST distribute a key set as a `SignedLogKeySet`.
**[DIS-046]** A client MUST compute `keyset_hash` over the `keyset` field
alone. A `SignedTreeHead` with 2 signatures is 6 702 bytes, and one with 3
signatures is 10 012 bytes. Part 6 §6.9 gives the `B3` `L5 payload` row 32 650
bytes, thus each form fits one `B3` cell.

**The issue of a head.**

1. **[DIS-047]** The log operator MUST make one `SignedTreeHead` for each
   epoch of the log. **[DIS-048]** The log operator MUST sign each head under
   signer index `0`.
2. **[DIS-049]** An auditor MUST verify the consistency proof from the last
   head that it signed before it signs a head. **[DIS-050]** Before an auditor
   signs the head of an epoch, it MUST verify the rules of §9.5.1 over its
   update set.
3. **[DIS-051]** A signer MUST NOT sign two heads that hold one `tree_size`.
   A named signer set makes an equivocation attributable, and this rule makes
   the second signature the evidence.
4. **[DIS-052]** The directory MUST return the newest `SignedTreeHead` with
   each proof of §9.4 step 4. **[DIS-053]** A client MUST verify an inclusion
   proof or an absence proof against the `root` of a head that it accepted.

**The verification rules.**

5. **[DIS-054]** A client MUST reject a `sig_count` that is not 2 or 3.
6. **[DIS-055]** A client MUST reject a repeated `signer_index`. **[DIS-056]**
   A client MUST reject a `signer_index` at or above `signer_count`.
7. **[DIS-057]** A client MUST reject a `sigs` list that is not in ascending
   order of `signer_index`.
8. **[DIS-058]** A client MUST decode each signature and check its
   `signer_index` before it verifies one. It MUST then verify the signatures
   in list order, each against the key at its `signer_index` in the
   `LogKeySet` that the client holds, until 2 of them are valid. It MAY skip
   the verification of the signature after that, as Part 10 `REL-031` allows.
   A signature under a key of the set that does not decode is not valid, and
   the client MUST still count the other signatures.
   **[DIS-059]** A client MUST count 2 or more valid signatures before it
   accepts the head.
9. **[DIS-060]** A client MUST reject a `SignedTreeHead` whose `keyset_hash`
   differs from the hash of the `LogKeySet` that the client holds.
10. **[DIS-061]** A client MUST reject a `SignedTreeHead` whose `tree_size` is
    below the highest `tree_size` that the client accepted.
11. **[DIS-011]** A client MUST reject a `SignedTreeHead` whose `timestamp` is
    more than `TREE_HEAD_FRESHNESS` plus `CLOCK_SKEW` before the device clock.
    **[DIS-062]** A client MUST reject a `SignedTreeHead` whose `timestamp` is
    more than `CLOCK_SKEW` after the device clock. §9.11 gives
    `TREE_HEAD_FRESHNESS` as 7 days, and Part 10 §10.11 gives `CLOCK_SKEW` as 1
    hour. The device clock bounds these two tests only. `DIS-061` holds when
    the clock is wrong, thus a client with a bad clock loses freshness and does
    not lose rollback protection.
12. **[DIS-063]** A client MUST retain each head that it accepted for
    `TREE_HEAD_RETAIN` after the acceptance. §9.5.3 compares a gossiped digest
    against a retained head.

**The self-check.** A compelled directory that inserts a version under a label
shows it in the tree. Only the holder can tell that the version is wrong. No
auditor holds the intent of the holder.

13. **[DIS-137]** A client that holds a published label MUST fetch the inclusion
    proof of its newest version at each head that it accepts. **[DIS-138]** If
    that version differs from the version that the client published, the client
    MUST show the takeover warning of §9.9.2. **[DIS-139]** The client MUST NOT
    publish a new version over a version that it did not publish, without a user
    action.

    The check is one lookup of §9.4 for each published label at each head.
    Part 3 §3.12 does not count it, because a published label is an opt-in
    surface. **[DIS-204]** A client SHOULD hold the search key of each label
    that it publishes, for as long as it holds the VOPRF key of the
    directory. Its check then sends the lookup alone, and the token or the
    proof of work of §9.4.1 pays for the first evaluation alone. The output
    of the VOPRF for one input under one key does not change.

    **[DIS-205]** A client MUST keep a registration or a tombstone of its
    own in its store, with a mark, before the request leaves. The mark names
    a version that the client published under `DIS-138`. At its upkeep the
    client settles each mark against the log:

    - A registration that the log shows holds. A registration that the log
      does not show after two epochs did not reach the directory, and its
      entry leaves the store with its rendezvous queue.
    - A tombstone at the version after the held one retires the entry.
      While the log shows the held version, the client sends the tombstone
      again.
    - A tombstone that the directory refuses as stale keeps its mark, until
      the log shows a tombstone. The directory gives that answer also when it
      lost the challenge at a new start, or when the time of the challenge
      ended (`DIS-194`). The label is then live, and a client that ends its
      queue at that answer leaves a live entry that nobody reads.

    > *Cause.* Without this check, no holder reads its own entry. A directory
    > under an order can then insert a key under a handle. Each stranger
    > reaches the new key, and no alarm fires at the holder. The
    > auditors of §9.5.2 verify the tree and not the intent of a holder, thus
    > the holder is the only monitor of its own label.
    >
    > An answer can go missing after the directory took the request. Without
    > `DIS-205`, the client then holds no entry for a label that the
    > directory registered for it, or it reads its own tombstone as a
    > takeover.

**The key-set rotation.**

14. **[DIS-064]** A client MUST accept a `LogKeySet` only with 2 or more valid
    ML-DSA-65 signatures from the **previous** key set. Each of those
    signatures covers `"umbra/v1/tree-head-keyset" || version ||`
    `keyset_epoch || SHA3-256(the new canonical key set)`. Part 5 §5.11 holds
    that label.
15. **[DIS-065]** A client MUST reject a `LogKeySet` whose `keyset_epoch` is at
    or below the `keyset_epoch` that the client holds. A client MUST also
    reject a `LogKeySet` whose `keyset_epoch` is more than one above that
    value. `keyset_epoch` counts the rotations, thus the step of one is its
    only bound, as Part 10 `REL-037` gives it for a `DirectoryKeySet`. A set
    that names a far value would stand above each honest set after it.
    `DIS-198` sends the sets in a chain, thus a client that is some
    rotations behind takes them one at a time.
16. **[DIS-066]** A client build MUST ship the genesis `LogKeySet`.
17. **[DIS-198]** A directory MUST answer a `KeySet` request of §9.10 with
    each `SignedLogKeySet` whose `keyset_epoch` is above the epoch of the
    request, in ascending order, and with four sets at the most. Each set
    in the answer is signed by the set before it.
    **[DIS-199]** A client that gets a `SignedTreeHead` whose `keyset_hash`
    differs from the hash of the set that it holds MUST send `KeySet`
    requests from the epoch of that set, and MUST take each set of the
    answers under `DIS-064` and `DIS-065` until it holds the set of the head.
    The client MUST keep each set that it took in its store, and it MUST
    reject the head under `DIS-060` when no such set reaches the hash of the
    head.
18. **[DIS-207]** A client MUST keep, beside the set that it took under
    `DIS-199`, the SHA3-256 of the canonical key set that its build ships. At
    a build that ships another set, the client MUST drop the kept set and each
    head that it retained under `DIS-063`, and it MUST start from the shipped
    set. The `keyset_epoch` of a kept set gives it no standing.

> *Cause.* A rotation that no client can fetch makes each head after it fail
> `DIS-060` at each client. Each lookup then fails until a new build ships
> the new set. The chain of signed sets comes from the directory, and the
> signers of each set sign the next one, thus the directory cannot add a set
> of its own.
>
> Two leaked keys of a set sign a chain of any length, and a head of any
> `tree_size`. Without `DIS-207` a device that took them keeps them above the
> set of each later build, and `DIS-061` then rejects each honest head. Part 10
> `REL-200` gives the same rule for a `DirectoryKeySet`. The cost is the
> rollback protection of `DIS-061` for the first head after such a build. A
> build that ships the same set keeps each head.

Two signers rotate the third out when an auditor stops, disputes, or receives
a legal order. Thus the loss of one signer costs one rotation and not the
directory.

**The degraded read.** A client is in the degraded read when it holds no
`SignedTreeHead` that passes rules 5 to 11. The loss of one signer does not put
a client in that state, because two signers suffice. The loss of two does.

19. **[DIS-067]** In the degraded read, a client MUST complete a lookup of
    §9.4. **[DIS-068]** In the degraded read, a client MUST show the result of
    a lookup as unverified. The client verifies the signatures of the head
    under `DIS-058` to `DIS-060` and its proofs under `DIS-053`, and it
    applies `DIS-061`. It MUST NOT retain that head under `DIS-063`, and it
    MUST NOT take the key of an issuer of Part 13 §13.5 under that head.
20. **[DIS-069]** In the degraded read, a client MUST NOT send the hello of
    §9.6 step 2 without an explicit user confirmation.
21. **[DIS-070]** In the degraded read, a client MUST NOT replace a held
    `HK_pub` with a resolved value that differs.
22. **[DIS-071]** In the degraded read, a client MUST NOT show a split-view
    warning under `DIS-034`. The client holds no accepted head to compare
    against.

> *Cause.* A rule that accepts only a tree head that all three signers
> co-signed in 7 days fails closed. One auditor outage, one dispute, or one
> legal order then stops each handle lookup after seven days. §9.4.1 says that
> the directory degrades gracefully and does not fail closed. The deployment of
> Signal runs two auditors in one jurisdiction, which shows how hard three
> funded auditors in three jurisdictions are to keep. A 2-of-3 acceptance keeps
> the property that no one legal order makes a split view, and it survives the
> loss of one signer. The degraded read keeps a lookup available below that
> threshold, and it removes the two automatic actions that a forged entry would
> exploit. `DIS-011` names the object, the field, the measuring party, and the
> skew tolerance, as §1.9 requires.

### 9.5.3 Gossip the tree head in ordinary ciphertext

A client sends the 32-byte `root` of the newest tree head that it accepted to
a contact **inside the AEAD payload of an ordinary record**. That is the design
of Apple CKV.

Part 6 §6.6.4 gives the carrier, which is an `AppMessage` of kind `0x31` with a
`DigestBody`. The `source` byte holds `0x01` for this tree head.

- **[DIS-026]** A client MUST carry a tree head as a `DigestBody` of Part 6
  §6.6.4. **[DIS-027]** A client MUST NOT put a tree head in a field that this
  specification does not define. **[DIS-072]** A client MUST set `epoch` to the
  `tree_size` and `digest` to the `root` of the newest head that it accepted.
- **[DIS-028]** A client MUST emit at most one digest for each `source` in each
  `GOSSIP_INTERVAL`. §9.11 sets that value to 6 hours.
- **[DIS-029]** A client MUST emit a digest in a scheduled cover slot of Part 3
  §3.6.2 only. **[DIS-030]** A client MUST NOT open a session for the only
  purpose of a digest.
- **[DIS-031]** A client MUST select the contact of a digest at random from the
  contacts that hold a live session. **[DIS-032]** A client MUST NOT send one
  digest to more than one contact in one cover slot.
- **[DIS-033]** A receiver MUST compare a digest against the tree head that it
  holds at that `epoch`. **[DIS-136]** If the receiver holds no head at that
  `epoch`, it MUST send a `Head` request of §9.10 with `from_size` set to that
  `epoch`, and it MUST verify the digest under the consistency proof from that
  size to the newest head of the answer. A proof that fails is a difference.
  **[DIS-034]** If the two values differ, a receiver MUST show a
  split-view warning. Rule `DIS-063` retains the fetched head.

This method costs almost nothing. A digest replaces the cover cell of its slot,
thus it adds no cell to the outbound process. It needs no more network contact,
thus it makes no new correlator. It is also the only split-view detector that
survives an adversary that controls the full view of the client of the
directory.

> *Cause.* Part 6 §6.4.2 rule 6 fills the L6 record to a fixed length, thus no
> spare byte of an ordinary message holds a hash. Part 15 §15.4 names this
> gossip as the answer to directory equivocation, and Part 10 rule `REL-008`
> requires the same mechanism for the consensus root. The record of Part 6
> §6.6.4 serves the two.

### 9.5.4 Ciphersuite, and the one place UMBRA is not post-quantum

| Component | Algorithm |
| --- | --- |
| Trees | SHA3-256 |
| Tree-head and update signatures | ML-DSA-65 |
| Commitments | HMAC-SHA3-256 with a random 32-byte opening |
| **Index blinding** | **ECVRF-EDWARDS25519-SHA512-TAI (RFC 9381) — classically secure only** |

**[DIS-012]** **An implementation MUST state this limit in its user-facing
documentation.** Part 15 §15.2.6 records the same limit as a residual risk. A
harvested log and a future cryptographically relevant quantum computer together
**de-blind the full historical directory**.

There are two mitigations. First, rotate the VRF key at a multi-year era
boundary. Second, use the "enumeration is worthless" property of §9.3. The
de-blinded directory shows which handles existed, and that data is close to
public.

The only available post-quantum VRFs are impractical. LB-VRF gives an 84-byte
output with a proof of about 5 KB, and it is a few-time scheme. Examine this
decision again before v2.

## 9.6 Contact through a handle: upgrade immediately and abandon the path

```
1. Initiator looks up @alice → (HK_pub, rendezvous_queue).
2. Initiator sends a hello to the rendezvous queue, encapsulated to HK_pub,
   with the Admission of Part 13 §13.4 at its end.
3. Alice reviews the request and accepts.
4. BOTH sides mint fresh pairwise identities and fresh unidirectional queues on
   INDEPENDENTLY selected relays.
5. The rendezvous path is never used again for that conversation.
```

**What the hello carries.** The hello holds the invitation fields of Part 5
§5.4.1, which the initiator makes for this request, and the profile that the
initiator shows. Thus the initiator of the request is the responder of the
handshake, and its one-time prekey travels inside the hello. No relay and no
directory serves a prekey, and Part 5 §5.4.5 states that rule.

**[DIS-086]** A client MUST put a fresh set of the fields of Part 5 §5.4.1 in
each hello. **[DIS-087]** A client that accepts a request MUST
send flight 1 of Part 5 §5.4.2 to the `queue_address` of those fields.

**[DIS-131]** A client MUST end a hello with one `Admission` of Part 13 §13.2,
inside the AEAD of the hello. **[DIS-132]** That `Admission` MUST hold a
cross-relay token of Part 13 §13.3.1 or a `PowSolution` of Part 13 §13.4. Part
13 §13.4 gives the verification at the addressee, and the queue relay reads a
padded message and nothing more.

**[DIS-182]** An addressee MUST admit a hello under a cross-relay token only
when the key that the token names is the key of the issuer for the epoch of
the addressee or the one before it, as the log of Part 13 §13.5 gives it, when
the challenge digest of the token names that epoch, when the signature
verifies, and when no earlier hello spent its nonce at this device. The
addressee keeps the spent nonces of those two epochs (`ABU-006`). A
first-party token needs the secret of its issuer, thus it admits no hello.

**[DIS-143]** A client MUST seal a hello as `0x01 || ct || nonce [24]u8 ||
XChaCha20-Poly1305(K_hello, nonce, body, ad = ct)`, where `(ct, ss) =
UMBRA-KEM.Encap(entry_pk)`, `K_hello = HKDF-SHA3-256(salt = "", ikm = ss, info
= "umbra/v1/hello" || entry_pk, L = 32)`, and `entry_pk` is the key of the
entry that the initiator resolved. The `body` is `BE16(len) || the five fields
of Part 5 §5.4.1 || BE16(len) || the profile blob plaintext of §9.3.1 ||
Admission`. Part 5 §5.11 holds the label.

**[DIS-180]** The profile in a hello MUST be the plaintext of `DIS-176`: the
name and the picture of the sender, and in the place of the welcome text the
note that the sender wrote with the request. A receiver MUST show the name,
the picture, and the note as claims of the sender (§9.8), and it MUST read a
profile that does not parse as a bare name of at most 32 bytes.

**[DIS-201]** A client MUST reject a profile plaintext whose name holds a
control character (Unicode general category Cc), U+2028, U+2029, or a
bidirectional format character (U+061C, U+200E, U+200F, U+202A to U+202E,
U+2066 to U+2069). The same rule holds for the welcome text and the note,
which can hold U+000A as a line break. A client MUST NOT write such a
plaintext, and a bare name of `DIS-180` passes the same test. Such a character
moves or hides the text around it, thus a stranger could show a name that
reads as another one.

**[DIS-181]** A client MUST seal each hello record in bucket `B3` of Part 6
§6.9, whatever the hello holds. A picture and a note change the length of a
hello, and a relay of the rendezvous queue would read that length. A request
is a rare record, thus the fixed size costs little.

**Contact through a Public Address.** The initiator holds the 20-byte address
from a pasted string or from a reusable link of Part 4 §4.3.2. Step 1 then
looks up the `AddressEntry` of §9.3.3, and it gets `(address_pk, rendezvous)`.
**[DIS-110]** A client MUST encapsulate that hello to `address_pk`. Part 13
§13.4 derives the proof-of-work seed from `address_pk`. Steps 3 to 5 do not
change. Part 8 §8.2.6 gives the drain of the rendezvous queue at the
addressee, and Part 2 §2.4.2 goal S1 sets the latency.

**[DIS-013]** **After the upgrade, a contact from a handle MUST be bit-for-bit
indistinguishable from a contact from a QR code.**

**[DIS-014]** The client MUST poll the rendezvous queue through a **different
relay chain** from the pairwise queues. **[DIS-015]** The client MUST also poll
that queue on a **different schedule**. Thus a relay that sees the polling of a
handle queue cannot correlate that polling with the conversation traffic of
the same user.

> *Implementation note.* The reference client reads its rendezvous queues on
> circuits that carry no other queue, no handshake record, and no group
> command. It builds them at a random delay of 20 s to 120 s after the start of
> a run, and it builds the circuits of the contacts at once. Each rendezvous
> queue has a notification handle of its own (Part 8 `NTF-043`). The watch
> of a locked client in Direct mode starts each session of a rendezvous
> queue at such a delay too (Part 8 `NTF-142`).

## 9.7 A key change propagates in each pairwise session, and no root signs it

This rule is the KISS answer and also the unlinkable answer, and it is easy to
make incorrectly.

**Do not** broadcast a root-signed statement about a new key. One root signature
that arrives at *n* contacts is a **perfect linker**. It proves to two colluding
contacts that they share a correspondent, and it destroys goal G9.

In place of that method, introduce the replacement pairwise key **in each
existing pairwise session**. Part 4 §4.5.1 gives the key-change notice that
carries it. **No party signs that notice.** A `PairwiseIdentity_c` holds an
X25519 keypair and an ML-KEM-768 keypair only, and neither keypair signs data.
The ratchet of the existing session authenticates the notice, in the same manner
as it authenticates an edit (Part 6 §6.6.1).

Each contact receives a different record on a different chain. **[DIS-023]** A
client MUST send one notice for each contact. **[DIS-024]** A client MUST NOT
reuse one authenticated object across two contacts. Part 4 §4.5.1 rule 6 gives
the delay that separates the sends.

A client uses the root identity **only** for recovery after a total loss. That
recovery falls back correctly to out-of-band verification.

## 9.8 UI: a petname system, not a handle display

Each contact has three names:

| Name | Global? | Memorable? | Secure? | Shown |
| --- | --- | --- | --- | --- |
| Key | yes | no | yes | on demand |
| **Handle** | yes | yes | **no** | secondary, always with its origin |
| **Petname** (the user assigns it) | no | yes | yes | **prominently** |

**[DIS-016]** **A handle MUST NOT render as a verified identity.** The
documentation of Signal states that key transparency "does not verify the
identity of the user who controls a particular phone number or username." A
handle proves that *this key is consistently published for this string*. A
handle proves nothing about the party that holds the key.

The user assigns the petname when the user accepts the contact. That moment also
gives the user a natural point to do the out-of-band confirmation.

**The pet-avatar.** **[DIS-017]** The viewer MAY also assign a picture to a
contact. The client shows that picture to the viewer only. **[DIS-018]** **A
client MUST NOT send a pet-avatar to any party.** A pet-avatar is mutable state
under Part 7 §7.5.3, thus the devices of one user converge on one value. §9.3.1
rule 3 keeps a pet-avatar out of the encrypted profile blob.

**[DIS-195]** A client MUST take a pet-avatar from a picker that gives the
client the one picture that the user selected. Then:

1. The client MUST crop that picture to one square: the square that the user
   selects, or the center square when the user selects none.
2. It MUST scale the square to 256 pixels or less on each side.
3. It MUST encode the result anew as a JPEG of at most `PET_AVATAR_MAX` bytes,
   and that encode MUST remove each metadata field.

A client MUST apply the bounds of `DIS-176` to a pet-avatar before it decodes
one.

**[DIS-196]** A client MUST hold a pet-avatar under the record encryption of
Part 14 §14.6.4, and it MUST NOT write the selected picture or the result to a
file outside the store. Part 7 rules `DEV-327` and `DEV-328` give the sync item
and the backup. A contact with no pet-avatar shows a letter on a color, which
the client makes on the device.

> *Cause.* The picture is private data of the viewer: it can show the face of
> the contact. Image metadata carries a place and a time. The bound of
> `PET_AVATAR_MAX` lets one sync record of Part 7 §7.5.3 carry the picture in
> one cell.

The pet-avatar stands beside the petname. The viewer names the contact, and the
viewer pictures the contact. Part 4 §4.2.5 gives the Profile, which holds the
value that the contact selected. **[DIS-019]** The client MUST show the two
values apart.

### 9.8.1 Verification UX

**This subsection covers a handle key in the §9.5 transparency log. It does not
cover a pairwise identity key.** **[DIS-025]** A client MUST apply Part 4
§4.5.1 to a pairwise identity key, and IDN-025 makes that notice blocking.

- **Automatic verification is the default, and it is silent.**
- A **handle** key-change warning fires **only** when the transparency log
  cannot prove that the publication of the change was consistent.
  **[DIS-020]** A warning MUST NOT fire at each rotation of a handle key.
  **[DIS-021]** A warning MUST state the concrete next action. **[DIS-022]** A
  warning MUST NOT show a fingerprint.
- The manual fallback is a **short comparison code in the SAS style**. The
  manual fallback is not a long fingerprint.

> The evidence is clear. In Schröder and Huber (EuroUSEC 2016), 21 of the 28
> participants failed the comparison of a long number. **13 of those
> participants believed that they had succeeded.** A verification UI that
> persons fail while they feel successful is worse than no UI, because it makes
> false confidence.

## 9.9 Handle lifecycle and abuse controls

| Control | Rule |
| --- | --- |
| Registration cost | One first-party token of Part 13 §13.3.2, with no proof-of-work fallback (Part 13 §13.2). **A phone number or an email address is prohibited.** |
| Format | `@name#dddd`. A discriminator of 2 to 9 digits prevents nickname squatting |
| Lease | A handle has a lease of `HANDLE_LEASE`. The user renews the lease with the challenge of §9.9.1. The directory tombstones a handle with no renewal |
| Tombstone | A tombstoned label stays reserved for its last holder for `HANDLE_RESERVE`. A registration after that period is a takeover, and §9.9.2 gives the warning |
| Rendezvous rate limit | A cross-relay token or a proof of work for each request, and `HELLO_INBOUND_LIMIT` hellos in each epoch. Part 13 §13.4 gives both |
| Rotation | A rotation of the handle or of the rendezvous address is **instant and one tap**. §9.9.3 authorizes the write. The client also rotates the rendezvous address at each `RENDEZVOUS_ROTATE` |

A trivial rotation is the objective. It is the real defense of the user against
spam and against a completed crawl. It is also the cause that the directory
holds nothing worth a second crawl.

**The scheduled rendezvous rotation.**

- **[DIS-133]** A client MUST publish a new rendezvous queue for each published
  entry at each `RENDEZVOUS_ROTATE`. **[DIS-134]** The client MUST keep the
  previous queue for `ROTATE_GRACE` of Part 3 §3.2.6 after the write. A
  rotation of Part 7 `DEV-347` ends a queue that is still in its grace.
  **[DIS-135]** The client MUST drain both queues under Part 8 §8.2.6 during
  that period. Thus a stranger that resolved the entry before the write reaches
  the holder, and one queue relay holds the hello count of one period only.

> *Cause.* A published queue address is a public value. The relay that holds
> it reads the hello count and the hello times of the entry for as long as the
> address stands. A rotation that waits for a user action does not bound that
> time. Part 15 §15.3 states that residual, and the schedule bounds it to one
> period. The cost is one `NEW` and one directory write in each period.

### 9.9.1 The lease renewal challenge

The renewal proves that the party holds the private half of `HK_pub`. The
construction uses two primitives of Part 5 §5.1, which are `UMBRA-KEM` and
HMAC-SHA3-256. It adds no primitive to the register.

```
directory:   (ct, ss) <- UMBRA-KEM.Encap( HK_pub )
             nonce    <- 16 bytes from the CSPRNG of the directory
             sends ct || nonce

holder:      ss  <- UMBRA-KEM.Decap( HK_sk, HK_pub, ct )
             k   <- HKDF-SHA3-256( salt = "umbra/v1/handle-renew", ikm = ss,
                                   info = handle || BE64(lease_epoch), L = 32 )
             ans <- HMAC-SHA3-256( k, nonce )
             sends ans
```

- **[DIS-035]** A directory MUST encapsulate to the `HK_pub` that its current
  entry holds. **[DIS-036]** A directory MUST make `nonce` from its own CSPRNG
  for each renewal.
- **[DIS-037]** A holder MUST derive `k` with the label above, and Part 5 §5.11
  holds that label. **[DIS-038]** A holder MUST answer with the HMAC-SHA3-256
  over `nonce` under `k`.
- **[DIS-039]** A directory MUST compare `ans` in constant time. **[DIS-040]** A
  directory MUST NOT renew a lease without a correct `ans`. **[DIS-041]** A
  directory MUST NOT accept an `ans` for a `lease_epoch` that it did not issue.
  **[DIS-144]** A directory MUST NOT accept an `ans` for a `lease_epoch` that
  it issued before the current version of the label was published.
  **[DIS-206]** A directory MUST NOT change the stored state of a label when
  it issues a renewal challenge. It holds the issued `lease_epoch` with the
  challenge, and the label takes it at the renewal. A handle is no secret,
  thus a write at each challenge lets a party that knows many handles grow
  the store at no cost.
- **[DIS-042]** A directory MUST NOT retain `ss`, `k`, or `ans` after the
  renewal.

> *Cause.* A zero-knowledge proof of knowledge of the handle key is the
> alternative. Part 5 §5.1 closes the primitive register and rule `CRY-005`
> forbids a primitive that the register does not hold. `HK_pub` is X25519 with
> ML-KEM-768, and neither half signs data, thus no listed primitive gives that
> proof. A challenge under the KEM proves the same possession, and it is post-
> quantum on the ML-KEM half.
>
> The challenge is not a signature, thus it is not transferable. A directory
> that keeps `ans` proves nothing to a third party, because that directory could
> compute `ans` itself from `ss`. DIS-042 removes the value in any case.

### 9.9.2 The tombstone, the reservation, and the takeover

A tombstone ends the lease, and it does not end the record of the label. A user
that lost each device restores from a backup inside `BACKUP_TTL` of Part 4
§4.8. The restored client derives the handle key again under Part 4 §4.2.4,
and it answers the challenge of §9.9.1. The reservation below keeps the label
for that user.

**The tombstone.**

- **[DIS-073]** A directory MUST publish a tombstone as a version of the label
  whose `HK_pub` and `rendezvous` fields hold zero bytes. **[DIS-074]** A
  directory MUST hold the last `HK_pub` of a tombstoned label for
  `HANDLE_RESERVE` after the tombstone.
- **[DIS-075]** During `HANDLE_RESERVE`, a directory MUST NOT register a
  tombstoned label to a party that fails the challenge of §9.9.1, or the
  write challenge of §9.9.3 that binds the new entry. The challenge uses the
  last `HK_pub` of the label. **[DIS-076]** If the answer is correct, the
  directory MUST publish a new version of the label with the same `HK_pub`.
- **[DIS-077]** After `HANDLE_RESERVE`, a directory MUST publish a registration
  of the label as the next version after the tombstone version. That
  registration runs the challenge of `DIS-197` under the key of the new
  entry, thus no party registers the published key of the last holder with a
  queue of its own.

**The takeover warning.** A registration after the reservation is a consistent
publication, thus the log proves it. `DIS-020` keeps a rotation silent, and a
takeover is not a rotation.

- **[DIS-078]** A client MUST hold the `version` of the entry with each
  `HK_pub` that it holds for a handle.
- **[DIS-079]** Before a client replaces a held `HK_pub`, it MUST fetch each
  label version between the held and the resolved `version`.
  **[DIS-080]** If that count is above `HANDLE_HISTORY_MAX`, the client MUST
  show the takeover warning.
- **[DIS-081]** If a tombstone version lies between the two, the client MUST
  compare the `HK_pub` before it with the `HK_pub` after it.
  **[DIS-082]** If the two differ, the client MUST show the takeover warning.
- **[DIS-083]** A client MUST NOT apply `DIS-020` to the takeover warning.
  **[DIS-084]** The takeover warning MUST state that a different party now
  holds the handle.
- **[DIS-085]** Under the takeover warning, a client MUST NOT send the hello
  of §9.6 step 2 without an explicit user confirmation.

> *Cause.* A tombstone with no reservation lets a second party register the
> label at once. The log proves that publication consistent, thus `DIS-020`
> keeps the client silent. A contact that holds a pet name for the handle then
> sends a hello to the second party. The reservation equals `BACKUP_TTL`,
> because a backup that a relay still holds is a backup that a user can still
> restore. The zero-byte tombstone gives the client a version to find, and the
> version scan is bounded because a rotation is rare.

A lookup opens the newest version alone. The `Version` request of §9.10
opens one older version under the newest head:

```
VersionProof {                    // the answer of a Version request, §9.10
    version        u8             // 0x01
    tree_size      u64            // the head that the proof is under
    nonce          [32]u8         // nonce_e of the newest epoch
    prefix_root    [32]u8         // prefix_root_e of the newest epoch
    path_len       u8             // 0 to 64
    log_path       [path_len]{ side u8, sibling [32]u8 }
    label_version  u32            // the version that the proof shows
    step           LadderStep     // the step at label_version
    opening        [32]u8
    entry_len      u16
    entry          [entry_len]u8
}
```

- **[DIS-183]** A client MUST fetch each version of `DIS-079` with a
  `Version` request under the search key of the label, and it MUST verify the
  `VersionProof` as `DIS-149` to `DIS-151` and `DIS-153` give for a
  `LookupProof`. **[DIS-184]** A client MUST reject a `VersionProof` whose
  `label_version` differs from the version that it asked for, whose step shows
  no leaf, or whose leaf differs from the commitment of `opening` and `entry`.
- **[DIS-185]** A directory MUST answer a `Version` request with the proof of
  that version under its newest head. It MUST answer with status 0x03 for a
  version that the log does not hold.

> *Cause.* A lookup opens the newest version alone. Without the `Version`
> request, a client cannot read the versions between a held key and a
> resolved one, and `DIS-079` needs them.

### 9.9.3 The write authorization

A new version of an existing label is a write, and the renewal of §9.9.1
authorizes no write. The construction below proves that the writer holds the
private half of the current `HK_pub`. It binds the answer to the entry that
the writer sends.

```
directory:   (ct, ss) <- UMBRA-KEM.Encap( HK_pub_current )
             nonce    <- 16 bytes from the CSPRNG of the directory
             sends ct || nonce

holder:      ss  <- UMBRA-KEM.Decap( HK_sk, HK_pub_current, ct )
             k   <- HKDF-SHA3-256( salt = "umbra/v1/handle-write", ikm = ss,
                                   info = handle || BE32(version_new), L = 32 )
             ans <- HMAC-SHA3-256( k, nonce || SHA3-256(entry_new) )
             sends ans || entry_new
```

**The blob challenge.** The write of a profile blob under `DIS-175` runs the
same challenge under a label of its own. The challenge has no version in
`info`, and the answer holds the hash of the sealed blob. An empty blob hashes
as the empty string.

```
holder:      k   <- HKDF-SHA3-256( salt = "umbra/v1/handle-blob", ikm = ss,
                                   info = handle, L = 32 )
             ans <- HMAC-SHA3-256( k, nonce || SHA3-256(blob) )
             sends ans || blob
```

The directory encapsulates to the `HK_pub` of the current version, and it
compares `ans` in constant time. It keeps no `ss`, `k`, or `ans` after the
write. `DIS-094`, `DIS-097` and `DIS-100` give the same for an entry. Part 5
§5.11 holds the label.

- **[DIS-093]** Before a directory publishes a new version of an existing label,
  it MUST run the challenge above. **[DIS-094]** A directory MUST encapsulate to
  the `HK_pub` of the current version.
- **[DIS-095]** A holder MUST derive `k` with the label above, and Part 5 §5.11
  holds that label. **[DIS-096]** A holder MUST compute `ans` over `nonce` and
  `SHA3-256(entry_new)`.
- **[DIS-097]** A directory MUST compare `ans` in constant time. **[DIS-098]** A
  directory MUST NOT publish `entry_new` without a correct `ans`.
  **[DIS-099]** A directory MUST NOT publish an `entry_new` whose `version` is
  not the current version plus one.
- **[DIS-100]** A directory MUST NOT retain `ss`, `k`, or `ans` after the
  write.
- **[DIS-101]** A registration of a label that no version holds MUST carry the
  token of §9.9. §9.9.2 covers a tombstoned label.
- **[DIS-197]** Before a directory publishes a registration, it MUST run the
  challenge above under the key of the entry that registers: `HK_pub` of a
  `DirectoryEntry`, or `address_pk` of an `AddressEntry`. The directory
  encapsulates to that key, `version_new` is the version that the
  registration gives under `DIS-170`, and `ans` covers the entry. A
  `Challenge` request of purpose `0x04` carries the key, and the directory
  answers it with the version after the challenge. The directory MUST refuse
  a registration without a correct `ans`, and it MUST spend the token only
  after each other test of the registration passed. A token that a
  challenge spent under `DIS-203` is such a token.
- **[DIS-203]** A client MUST put the token of a registration in its
  `Challenge` request of purpose `0x04`. A directory MUST verify that token
  before it issues the challenge, and it MUST spend the token when it issues
  the challenge, after each other test of the challenge passed. A
  registration that answers a challenge that a token paid MUST NOT spend a
  second token. A directory MUST refuse such a challenge for a label input
  that a registration cannot take under `DIS-091` or `DIS-169`. A directory
  MAY bound the count of the paid challenges that wait. At that bound it
  MUST drop the oldest paid challenge, and it MUST NOT refuse a paid
  challenge for that count. A directory MAY issue a challenge with no token
  to a client of an earlier build, under a bound of its own that no paid
  challenge counts.
- **[DIS-102]** A directory MUST NOT run the challenge for the tombstone of a
  lapsed lease. The directory publishes that version itself.

> *Cause.* Without a rule about who writes a new version, a party that holds a
> registration token can publish a version of the label of another user.
> Without `DIS-197`, a party with a token registers a lapsed label under the
> published key of its last holder and with a queue of its own. The key is
> the same, thus `DIS-081` shows no takeover, and each contact sends its
> hello to that queue. §9.9.2 then shows that user as a takeover.
>
> The challenge above is the challenge of §9.9.1 under a second label, with
> the entry hash in the answer. Thus a directory that relays a challenge to the
> holder cannot swap the entry after the answer. A lapsed lease needs no
> challenge, because the directory writes the tombstone and no other party
> does.
>
> A challenge with no token costs its requester nothing, and it costs the
> directory one encapsulation and a place of a bound. Without `DIS-203`, a
> party that asks for some challenges each second holds each place, and no
> user registers a handle or a link. Under `DIS-203` each place costs a
> proof of work at `POW_EFFORT_MAX`, and a request with no token holds no
> place of a paid one. A refusal at the bound of paid challenges still fails
> closed for each user while a party pays the bound in tokens in each
> `CHALLENGE_TTL`. A drop of the oldest challenge makes that party pay the
> bound in the seconds between a challenge and its registration.

## 9.10 The directory service

The directory and the issuer of Part 13 §13.9 each answer one request shape
in OHTTP (RFC 9458), through the OHTTP relay role of an ingress relay. Thus
the directory learns the request and that relay alone, and the relay learns
the sender and a length that each request shares.

- **[DIS-162]** A client MUST send each request of this section in OHTTP to
  the gateway of the directory, through the `POST /directory` path of an
  ingress relay. **[DIS-163]** A client build MUST ship the key
  configuration of that gateway beside the genesis `LogKeySet` of `DIS-066`
  and the VRF key of `DIS-158`.

```
DirRequest {                      // padded to DIR_REQUEST_LEN
    version     u8                // 0x01
    kind        u8                // the table below
    body_len    u16
    body        [body_len]u8
    padding     zero bytes
}

DirResponse {                     // padded to the smallest DIR_RESPONSE_SIZES value that holds it
    version     u8                // 0x01
    status      u8                // 0x00 done, 0x01 malformed, 0x02 refused,
                                  // 0x03 not found, 0x04 stale, 0x05 busy:
                                  // also a label with a version staged, DIS-010
    body_len    u32
    body        [body_len]u8
    padding     zero bytes
}
```

| Kind | Request body | Response body |
| --- | --- | --- |
| `0x01` Evaluate | `admission Admission`, `blinded [32]u8` | `element [32]u8`, `proof [64]u8` |
| `0x02` Lookup | `search_key [64]u8` | `head_len u16`, the newest `SignedTreeHead`, `blob_len u16`, the sealed blob of §9.3.1 or nothing, the `LookupProof` |
| `0x03` Head | `from_size u64`, 0 for none | `head_len u16`, the newest `SignedTreeHead`, `count u8`, `count` hashes of the consistency proof from `from_size` |
| `0x04` Register | `token [162]u8`, `label_len u16`, the label input, `entry_len u16`, the entry, `answer [32]u8` of `DIS-197`, and optionally `lease u32` | empty |
| `0x05` Challenge | `purpose u8` (0x01 renew, 0x02 write, 0x03 blob, 0x04 registration), `label_len u16`, the label input, and for a registration the key of the entry `[1216]u8` and the `token [162]u8` of `DIS-203` | the 1 136 bytes of §9.9.1 or §9.9.3, then `lease_epoch u64` for a renewal or `label_version u32` for a registration |
| `0x06` Write | `label_len u16`, the label input, `answer [32]u8`, `entry_len u16`, the entry | empty |
| `0x07` Renew | `label_len u16`, the label input, `answer [32]u8` | empty |
| `0x08` Blob | `label_len u16`, the label input, `answer [32]u8`, `blob_len u16`, the sealed blob of §9.3.1 or nothing | empty |
| `0x09` Version | `search_key [64]u8`, `label_version u32` | `head_len u16`, the newest `SignedTreeHead`, the `VersionProof` of §9.9.2 |
| `0x0A` KeySet | `keyset_epoch u64` that the client holds | `count u8`, then `count` times `len u16` and a `SignedLogKeySet` of §9.5.2 (`DIS-198`) |
| `0x10` Issue | Part 13 §13.9 | Part 13 §13.9 |

The label input is one of these:

- the canonical handle of §9.3.2 for a handle;
- the input of §9.3.3 for an address;
- the input of Part 13 §13.5 for an issuer key.

The directory computes the search key from it under its own key. Thus each
request of a holder shows its label input to the directory. The directory holds
that input in the record of the label in any case. Only the evaluation of a
lookup hides it.

> *Cause.* The shape follows the Notification Delivery Relay of Part 8 §8.2,
> which already runs one request type through an ingress relay in OHTTP. The
> padding hides the kind of a request from the relay. A lookup shows the search
> key to the directory, which names a registered handle, and a write shows its
> label, because the directory must bind the write to it. OHTTP keeps the
> asking party apart from both.

- **[DIS-164]** A directory MUST evaluate a blinded element for a lookup only
  with an `Admission` of a first-party token of Part 13 §13.3.2 or of a
  `PowSolution` at `POW_LOOKUP_FLOOR` or above. **[DIS-165]** The seed of that
  solution MUST be `SHA3-256("umbra/v1/lookup-pow" || BE32(epoch) ||
  blinded)`, where `epoch` is the epoch of Part 13 §13.6 of the directory or
  the one before it, and its `verifier_id` MUST be
  `SHA3-256("umbra/v1/lookup-pow-verifier" || pk)`, where `pk` is the VOPRF
  key of the directory. A solution thus serves one blinded element, and a
  second request with that element gains nothing, because it gets the same
  element back.
- **[DIS-200]** A directory MUST hold the seed of each solution that it
  took for this epoch and the one before it, under the bound of `DIS-202`,
  and it MUST refuse a solution whose seed it holds before it verifies that
  solution. A second request then costs the directory no Equi-X check, no
  evaluation, and no proof.
- **[DIS-202]** A directory MUST NOT refuse a lookup for the count of the
  seeds that it holds. A directory MAY bound that count, and at its bound it
  MUST drop a seed that it picks at random from the seeds that it holds.

> *Cause.* A refusal at a count fails closed, and §9.4.1 forbids that. A
> party that pays for enough solutions would stop each lookup, each
> registration, and each self-check of `DIS-137` until the epoch ends. A seed
> that the bound drops serves one more evaluation of its blinded element,
> and that evaluation shows nothing new. A drop in a fixed order lets a party
> with one solution more than the bound send its solutions again in that
> order, and each one passes with no new proof of work. A random drop hides
> which of its seeds is free. The party then sends requests that the
> directory refuses before the Equi-X check, and only the share of its
> solutions that the directory does not hold passes. A large bound keeps
> that share low.

- **[DIS-166]** A directory MUST stage a registration, a write, and a renewal
  for the next epoch of the log, and a client MUST read its own version under
  `DIS-137` at the first head after it. **[DIS-167]** A directory MUST close an
  epoch of the log at each `DIRECTORY_EPOCH`, and an epoch with no update
  closes too.
- **[DIS-168]** A directory MUST hold an issued challenge for
  `CHALLENGE_TTL` at the most, and it MUST refuse an answer after that time.
  A right answer ends the challenge. **[DIS-194]** A directory MUST answer a
  `Challenge` request for a label that holds a live challenge of the same
  purpose with that challenge again, and a wrong answer MUST NOT end it. A
  label input is no secret, thus a party that ends the challenge of another
  holder stops each renewal of that holder until its lease lapses.
- **[DIS-169]** A directory MUST refuse a registration whose entry does not
  name the label input: the handle of a `DirectoryEntry`, or the `address`
  of an `AddressEntry` whose `check` passes. **[DIS-170]** The version of a
  registered entry MUST be 0 for a label that no version holds, and the
  version after the tombstone for a label after `HANDLE_RESERVE`
  (`DIS-077`). The version of a written entry MUST be the version of the
  label plus one.
- **[DIS-171]** A holder MAY write the tombstone form of §9.3 under the
  challenge of §9.9.3 to retire its entry before its lease ends.
  `HANDLE_RESERVE` holds for such a tombstone as for a lapsed lease.
- **[DIS-172]** A registration MAY end with `lease`, in seconds. Then:
  - The directory MUST end the lease of the label at the time of the
    registration plus `lease`, and no renewal and no write MUST move that end.
  - The end holds through a tombstone. A write under the reserve challenge of
    `DIS-075` before the end takes a lease that stops at the end. The
    directory MUST refuse such a write after the end.
  - A registration after `HANDLE_RESERVE` is a new one, and it takes no end
    from the label before it.

  At the end, the label takes the tombstone of a lapsed lease under `DIS-073`. A
  reusable link of a limited period is an address that registers so, thus it
  ends while its holder is off.
- **[DIS-173]** A directory MUST refuse a `lease` below `LEASE_MIN` or above
  `HANDLE_LEASE` as malformed.
- **[DIS-174]** A holder MUST drop each hello that reaches the rendezvous
  queue of a timed entry after its end, and it MUST end that queue at its
  next upkeep.

> *Cause.* A timed link that ends by the tombstone write of its holder alone
> depends on the phone of that holder. A phone that is off at the end leaves
> the link open, possibly for days. The directory already writes the
> tombstone of a lapsed lease, and a lease with an end moves that work to it. A
> requester that read the entry before its end still holds its queue, thus the
> holder drops such a hello.

## 9.11 Parameters

| Parameter | Value |
| --- | --- |
| `GOSSIP_INTERVAL` | 6 h for each `source` (§9.5.3) |
| `HANDLE_LEASE` | 180 days, renewed under §9.9.1 |
| `LEASE_MIN` | 1 hour: the shortest `lease` of a registration (`DIS-173`) |
| `WELCOME_MAX` | 280 bytes of UTF-8, the welcome text of a profile blob (`DIS-176`) |
| `PICTURE_MAX` | 6 144 bytes, the JPEG of a profile blob (`DIS-176`) |
| `PET_AVATAR_MAX` | 6 144 bytes, the JPEG of a pet-avatar (`DIS-195`). It equals `PICTURE_MAX` |
| `PROFILE_BLOB_MAX` | 6 503 bytes, the longest sealed profile blob: the version, the nonce, the longest plaintext of `DIS-176`, and the tag |
| `TREE_HEAD_FRESHNESS` | 7 days, measured by the client from the `timestamp` of the head (§9.5.2) |
| `TREE_HEAD_RETAIN` | 14 days, measured by the client from the acceptance of the head (§9.5.2) |
| `HANDLE_RESERVE` | 180 days, measured by the directory from the tombstone, equal to `BACKUP_TTL` of Part 4 §4.8 (§9.9.2) |
| `HANDLE_HISTORY_MAX` | 64 versions, the version scan bound of §9.9.2 |
| `RENDEZVOUS_ROTATE` | 30 days, measured by the client from the write of the current rendezvous version (§9.9) |
| Directory scale | 10⁵ to 10⁷ entries (§9.2) |
| `DIR_REQUEST_LEN` | 8 192 bytes (§9.10) |
| `DIR_RESPONSE_SIZES` | 4 096, 32 768, and 98 304 bytes (§9.10) |
| `DIRECTORY_EPOCH` | 600 s, the interval of the epochs of the log (§9.10) |
| `CHALLENGE_TTL` | 300 s, the life of an issued challenge (§9.10) |

## 9.12 Implementation note

Vendor the ECVRF, and write the rest.

The `akd_core` ECVRF module of `facebook/akd` is the only RFC 9381
implementation in Rust with an NCC audit. Mirror that module, or write it again
against its test vectors. Do **not** take the full `akd` crate. That crate
carries the complexity of SEEMless and Parakeet, together with tombstoning,
compaction, and assumptions with a MySQL shape. An opt-in directory of 10⁶
entries does not need those parts.

Use NCC-E008327 as the test checklist of UMBRA:

- reject identity points from `encode_to_curve`
- reject low-order VRF public keys
- reject non-canonical encodings
- zeroize expanded private keys on drop
- enforce a maximum of one update for each label in each epoch
