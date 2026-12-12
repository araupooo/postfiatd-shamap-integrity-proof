# Postfiatd SHAMap Integrity and Proof Assessment

Pinned postfiatd commit `0085a1ff885d6a446369cf73a4430f75af22be55`
([commit](https://github.com/postfiatorg/postfiatd/commit/0085a1ff885d6a446369cf73a4430f75af22be55)).
Every source claim below links to an exact file/line permalink at
that commit; `shamap-inventory.md` (generated, regeneration diffed
empty in CI) lists 32 files with full SHA-256 digests and 61 located
symbols. `scripts/shamap_harness.py` is a deterministic, stdlib-only
specification model of the pinned hashing, serialization, tree
construction, proof-path, and missing-node rules; it does not run
postfiatd. 84 cases, 0 failures, every case printing its full
64-character SHA-256 in the unedited log.

## 1. Structure and node types

**S1.** A SHAMap is a radix-16 Merkle tree over 256-bit keys:
`branchFactor = 16`
([SHAMapInnerNode.h#L40](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/SHAMapInnerNode.h#L40)),
`leafDepth = 64` nibble levels
([SHAMap.h#L123](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/SHAMap.h#L123)).
Placement is by key nibble, high nibble at even depth and low nibble
at odd depth, in `selectBranch`
([SHAMapNodeID.cpp#L139](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMapNodeID.cpp#L139)).
Node types are inner, transaction-no-metadata, transaction-with-
metadata, and account-state
([SHAMapTreeNode.h#L44](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/SHAMapTreeNode.h#L44));
map types are TRANSACTION, STATE, and FREE
([SHAMapMissingNode.h#L34](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/SHAMapMissingNode.h#L34)),
and map states are Modifying, Immutable, Synching, and Invalid
([SHAMap.h#L49](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/SHAMap.h#L49)).
A node ID is 33 bytes on the wire (32-byte masked key prefix plus a
1-byte depth); deserialization rejects any other length, depth above
64, and non-canonical masks
([SHAMapNodeID.cpp#L119](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMapNodeID.cpp#L119)),
and construction clamps peer-supplied depth above `leafDepth`
([SHAMapNodeID.cpp#L67](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMapNodeID.cpp#L67)).
Harness cases 072-080 cover node-ID round-trips at depths 0, 1, 2,
63, 64 and the three rejections.

## 2. Node hashing

**S2.** Node hashes are SHA-512Half — the first 256 bits of SHA-512 —
with big-endian hash appending
([digest.h#L171](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/digest.h#L171),
[digest.h#L224](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/digest.h#L224)).
Each hash is domain-separated by a 4-byte `HashPrefix` (three ASCII
bytes plus a zero byte)
([HashPrefix.h#L32](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/HashPrefix.h#L32)):
`TXN\0` transactionID
([#L57](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/HashPrefix.h#L57)),
`SND\0` txNode
([#L60](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/HashPrefix.h#L60)),
`MLN\0` leafNode
([#L63](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/HashPrefix.h#L63)),
`MIN\0` innerNode
([#L66](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/HashPrefix.h#L66)).
Harness cases 001-005 pin the prefix bytes and the truncation.

**S3.** Leaf formulas: account-state
`SHA512Half(MLN\0 || slice || key)`
([SHAMapAccountStateLeafNode.h#L71](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/SHAMapAccountStateLeafNode.h#L71));
transaction-with-metadata `SHA512Half(SND\0 || slice || key)`
([SHAMapTxPlusMetaLeafNode.h#L71](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/SHAMapTxPlusMetaLeafNode.h#L71));
transaction-no-metadata `SHA512Half(TXN\0 || slice)` with no key in
the preimage
([SHAMapTxLeafNode.h#L69](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/SHAMapTxLeafNode.h#L69))
— the key is the transaction ID itself by construction when such a
node is parsed from wire data. Harness cases 006-009 check the three
formulas and their domain separation on identical inputs.

**S4.** Inner formula: `SHA512Half(MIN\0 || childHash[0] || ... ||
childHash[15])` over all 16 slots, zero for empty branches, computed
only when at least one branch is set; an empty inner node hashes to
zero
([SHAMapInnerNode.cpp#L202](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMapInnerNode.cpp#L202)).
Inner invariants require nonzero branch hashes, hash zero exactly
when the branch count is zero, and a nonzero hash for every non-root
inner node
([SHAMapInnerNode.cpp#L430](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMapInnerNode.cpp#L430)).

## 3. Serialization

**S5.** Two serializations exist per node. Wire form appends a 1-byte
type (0 transaction, 1 account-state, 2 inner, 3 compressed inner,
4 transaction-with-metadata)
([SHAMapTreeNode.h#L38](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/SHAMapTreeNode.h#L38)):
state and tx+meta leaves are `slice || key || type`, tx leaves are
`slice || type`, a full inner is 16 back-to-back 32-byte child hashes
plus type, and a compressed inner (branch count below 12) is a
sequence of 33-byte `hash || position` chunks plus type
([SHAMapInnerNode.cpp#L238](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMapInnerNode.cpp#L238)).
Prefix form (storage/fetch-pack) replaces the trailing type byte
with the leading 4-byte hash prefix; the inner prefix form always
carries all 16 hashes. Parsing dispatches on the trailing wire type
([SHAMapTreeNode.cpp#L114](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMapTreeNode.cpp#L114))
or the leading prefix
([SHAMapTreeNode.cpp#L146](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMapTreeNode.cpp#L146))
and rejects unknown types, a full inner that is not exactly 512
bytes
([SHAMapInnerNode.cpp#L132](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMapInnerNode.cpp#L132)),
a compressed inner whose size is not a multiple of 33 or exceeds
528 bytes or carries a position of 16 or more
([SHAMapInnerNode.cpp#L166](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMapInnerNode.cpp#L166)),
short state/tx+meta leaves, and a state leaf with a zero key
([SHAMapTreeNode.cpp#L101](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMapTreeNode.cpp#L101)).
Harness cases 028-040 cover round-trips for all leaf kinds, the
11/12-branch compressed/full threshold, and parser edge cases;
cases 062-068 cover the rejections inside proof verification.

## 4. Tree construction

**S6.** A normally constructed map starts with an inner root
([SHAMap.cpp#L55](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMap.cpp#L55)),
so a single-item tree is a root inner with one leaf child and an
empty tree root hashes to zero
([SHAMap.cpp#L891](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMap.cpp#L891);
harness cases 010, 047). A syncing map can instead adopt a leaf
root through `addRootNode`
([SHAMapSync.cpp#L536](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMapSync.cpp#L536)). Insertion walks nibbles toward the key
([SHAMap.cpp#L132](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMap.cpp#L132));
on leaf collision it creates a chain of single-child inner nodes
until the two keys' nibbles diverge
([SHAMap.cpp#L804](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMap.cpp#L804)).
Deletion collapses a non-root inner left with zero children (removed)
or one item below (the leaf is pulled up)
([SHAMap.cpp#L722](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMap.cpp#L722)),
so the shape is canonical for a given item set: insertion order does
not change the root (harness case 045), a value change does (046),
deletion collapses back to the canonical single-item shape and
then to the zero empty root (048-049),
and keys differing only at nibble 63 produce a 65-node proof path
(050). The model reproduces all eight build roots and all eight
reduced-set roots matching the pinned test's tear-down sequence published in the pinned unit test
([SHAMap_test.cpp#L231](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/test/shamap/SHAMap_test.cpp#L231),
[#L249](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/test/shamap/SHAMap_test.cpp#L249))
exactly — harness cases 011-027, e.g. the 8-item root
`DF4220E93ADC6F5569063A01B4DC79F8DB9553B6A3222ADE23DEA02BBE7230E5`.

**S7.** A ledger carries a TRANSACTION map and a STATE map
([Ledger.cpp#L174](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/ledger/Ledger.cpp#L174));
the header `txHash` and `accountHash` are the two map roots
([Ledger.cpp#L363](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/ledger/Ledger.cpp#L363)).
The same construction and hashing therefore commits both trees; only
the leaf kind (and its prefix) differs.

## 5. Missing-node fetch and serve

**S8.** Sync is root-first and hash-checked. `getMissingNodes`
traverses resident inner nodes and returns (node ID, hash) pairs for
children not available locally or through the sync filter, bounded
by a caller maximum
([SHAMapSync.cpp#L319](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMapSync.cpp#L319),
[SHAMap.h#L283](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/SHAMap.h#L283)).
The inbound-ledger driver requests at most 256 missing nodes per
round
([InboundLedger.cpp#L62](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/ledger/detail/InboundLedger.cpp#L62))
in a `TMGetLedger` message typed `liAS_NODE` or `liTX_NODE` carrying
33-byte node IDs
([InboundLedger.cpp#L528](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/ledger/detail/InboundLedger.cpp#L528)).
The serving peer resolves the map by type and answers with
`getNodeFat` — the requested node plus descendants to the query
depth, following single-child chains without decrementing depth —
in a `TMLedgerData` reply
([PeerImp.cpp#L3444](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/overlay/detail/PeerImp.cpp#L3444),
[PeerImp.cpp#L3551](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/overlay/detail/PeerImp.cpp#L3551),
[SHAMapSync.cpp#L435](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMapSync.cpp#L435)),
capped at 8192 soft / 12288 hard reply nodes
([Tuning.h#L39](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/overlay/detail/Tuning.h#L39),
[#L42](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/overlay/detail/Tuning.h#L42)).

**S9.** Received nodes are admitted only against the committed
hashes: `addRootNode` parses the wire node and rejects it unless its
recomputed hash equals the header root hash
([SHAMapSync.cpp#L536](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMapSync.cpp#L536));
`addKnownNode` walks to the requested position, rejects empty
branches, rejects a node whose recomputed hash differs from the
parent branch hash, and additionally rejects a leaf whose key does
not belong at the requested node ID
([SHAMapSync.cpp#L580](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMapSync.cpp#L580),
[#L650](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMapSync.cpp#L650)).
Admitted nodes are handed to the `SHAMapSyncFilter` in prefix form
for storage, and the filter can supply nodes from a fetch pack
([SHAMapSyncFilter.h#L30](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/SHAMapSyncFilter.h#L30),
[AccountStateSF.cpp#L39](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/ledger/AccountStateSF.cpp#L39)).
The receiver dispatches root vs known nodes by node ID and stops on
the first bad batch
([InboundLedger.cpp#L866](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/ledger/detail/InboundLedger.cpp#L866)).
Harness cases 081-084 model the admission checks: root admission
against the committed hash, the root-first fetch loop to completion
(40 leaves, 53 fetched nodes, 3 rounds, each node admitted against
its parent branch hash and node ID), a tampered served node failing
the hash check, and a hash-matching leaf rejected for sitting at
the wrong node ID.

**S10.** Fetch packs are the bulk variant: `populateFetchPack`
serializes, in prefix form, every node of the wanted map not present
in the have map, up to a count cap
([LedgerMaster.cpp#L2087](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/ledger/detail/LedgerMaster.cpp#L2087));
`makeFetchPack` packs the header, up to 16384 state nodes
([LedgerMaster.cpp#L2222](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/ledger/detail/LedgerMaster.cpp#L2222))
and 512 transaction nodes per ledger, walking predecessors and
checking between ledger iterations whether 512 objects or a
1-second budget has been reached (not a hard cap within a ledger)
([LedgerMaster.cpp#L2120](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/ledger/detail/LedgerMaster.cpp#L2120)).

## 6. Proof generation and verification

**S11.** `getProofPath(key)` walks toward the key and returns every
node on the path, leaf first and root last, each in wire form —
sibling hashes ride inside the inner nodes — or nothing if the walk
dead-ends or the reached leaf's key differs
([SHAMapSync.cpp#L827](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMapSync.cpp#L827),
[SHAMap.h#L299](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/SHAMap.h#L299)).
The ledger-replay handler serves these paths for the state or
transaction map after validating request field sizes and map type
([LedgerReplayMsgHandler.cpp#L42](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/ledger/detail/LedgerReplayMsgHandler.cpp#L42)).
Harness cases 051-053 verify inclusion proofs for every item of
seeded 48-item state, tx+meta, and tx trees (path lengths 2-4);
case 069 checks a non-member key yields no proof.

**S12.** `verifyProofPath(rootHash, key, path)` rejects an empty
path or one longer than 65 nodes
([SHAMapSync.cpp#L868](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMapSync.cpp#L868)),
then walks root-first: each blob is parsed from wire form, its hash
recomputed and required to equal the expected hash (the root hash
first, then the child hash selected by the key's nibble at that
depth), and the walk must end exactly on a leaf; parse exceptions
are caught and return false
([SHAMapSync.cpp#L863](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMapSync.cpp#L863),
[SHAMap.h#L309](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/SHAMap.h#L309)).
The replay response path additionally checks the header hash and the
expected key before calling it
([LedgerReplayMsgHandler.cpp#L172](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/ledger/detail/LedgerReplayMsgHandler.cpp#L172)).
Harness cases 054-071: the baseline proof verifies (054) and
negative cases 055-063, 064-068, and 070 each fail verification as
required:
tampered leaf value, tampered sibling hash, wrong root, empty path,
path over 65, extra node, all-inner path, truncated leaf, truncated
inner, unknown wire type, empty blob, compressed position 16,
compressed bad size, zero state key, and wrong key on
another branch; case 069 separately checks that a non-member key
yields no proof, and case 044 that a hash-consistent 65-inner-node
path returns false rather than reaching a leaf in an NDEBUG build
(in an assertion-enabled build the `selectBranch` depth assert
fires first at depth 64
([SHAMapNodeID.cpp#L139](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/shamap/detail/SHAMapNodeID.cpp#L139));
the pinned clamp tests are likewise NDEBUG-only). The pinned unit test exercises the same surface
([SHAMap_test.cpp#L335](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/test/shamap/SHAMap_test.cpp#L335)).

## 7. Observations

**S13.** Three behaviors are worth stating exactly. (a)
`verifyProofPath` never compares the reached leaf's key with the
queried key; it only descends by the key's nibbles and checks hashes.
A wrong key that shares the path nibbles down to a shallow leaf
therefore verifies against that leaf's proof, while `getProofPath`
refuses to produce a proof for it (harness case 071). Callers must
check the leaf key themselves; the replay handler checks the
response envelope key against the expected skip-list key before
verifying, but does not compare the parsed leaf's key afterwards
([LedgerReplayMsgHandler.cpp#L172](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/ledger/detail/LedgerReplayMsgHandler.cpp#L172)). (b)
`makeFromPrefix` trusts the supplied hash without recomputation
(the `hashValid` path), so prefix-form storage integrity rests on
the hash key under which the node was stored, not on rehashing at
load (harness case 034). (c) The compressed-inner parser accepts an
empty chunk sequence (hash zero, so it cannot match a nonzero
commitment) and duplicate positions, last chunk winning — a
duplicate-position encoding can carry exactly the canonical child
hashes and match a valid nonzero root, so wire encodings of an
inner node are not unique (harness cases 039-040, 042). A
nonzero-then-zero duplicate keeps its branch bit and hashes over
the zeroed slots rather than as an empty node (case 041).

## 8. Harness results and boundary

**S14.** `scripts/shamap_harness.py`: 84 deterministic cases, 0
failures — prefix/hash definitions (5), leaf formulas (4), pinned
build/tear root vectors including empty roots (18), wire/prefix
round-trips and parser edges (17), construction properties (6),
inclusion proofs across three leaf kinds (3), baseline plus 17
negative/observation proof cases (18), node-ID encoding (9), and
missing-node sync admission simulation (4). Every case prints the full
64-character SHA-256 of its material in
`scripts/outputs/shamap_harness.log`; the inventory extractor prints
full SHA-256 per pinned file in `scripts/outputs/extract_inventory.log`.
Boundary: the harness is a specification model of the pinned
formulas and semantics, cross-checked against the eight published
root vectors; it does not compile or run postfiatd, does not test
copy-on-write sharing, caches, database storage, or peer transport,
and its sync simulation models the admission checks, not the
asynchronous fetch machinery.
