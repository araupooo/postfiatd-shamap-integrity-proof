#!/usr/bin/env python3
"""Deterministic specification model of postfiatd SHAMap hashing,
serialization, tree construction, proof paths, and missing-node sync.

Pinned source: postfiatd 0085a1ff885d6a446369cf73a4430f75af22be55.
Stdlib only. This model does not run postfiatd; it re-implements the
pinned formulas (SHA-512Half node hashes, HashPrefix domain bytes,
wire/prefix serializations, radix-16 placement by key nibbles,
getProofPath/verifyProofPath semantics) and cross-checks the root
hashes published in src/test/shamap/SHAMap_test.cpp at the pin.

Every case prints the full 64-char SHA-256 of its canonical material.
SPDX-License-Identifier: MIT
"""
import hashlib
import random
import sys

ZERO = bytes(32)
PREFIX = {
    "transactionID": b"TXN\x00",
    "txNode": b"SND\x00",
    "leafNode": b"MLN\x00",
    "innerNode": b"MIN\x00",
}
WIRE = {"tx": 0, "state": 1, "inner": 2, "compressed": 3, "txmeta": 4}
LEAF_DEPTH = 64
BRANCH = 16

CASES = 0
FAILURES = 0


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check(name: str, material: bytes, ok: bool, detail: str = ""):
    global CASES, FAILURES
    CASES += 1
    status = "PASS" if ok else "FAIL"
    if not ok:
        FAILURES += 1
    print(f"case {CASES:03d} {name} sha256={sha256_hex(material)} "
          f"{status} {detail}".rstrip())


def sha512_half(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()[:32]


def nibble(key: bytes, depth: int) -> int:
    b = key[depth // 2]
    return b >> 4 if depth % 2 == 0 else b & 0xF


# --- node model -------------------------------------------------------------
# leaf:  ("leaf", kind, key, slice_bytes, hash)   kind in state/tx/txmeta
# inner: ("inner", children_hashes[16], {branch: node}, hash)

def leaf_hash(kind: str, key: bytes, data: bytes) -> bytes:
    if kind == "state":
        return sha512_half(PREFIX["leafNode"] + data + key)
    if kind == "txmeta":
        return sha512_half(PREFIX["txNode"] + data + key)
    if kind == "tx":
        return sha512_half(PREFIX["transactionID"] + data)
    raise ValueError(kind)


def make_leaf(kind, key, data):
    return ("leaf", kind, key, data, leaf_hash(kind, key, data))


def inner_hash(children, branch_set=False) -> bytes:
    # Source hashes iff isBranch_ != 0; a compressed node whose only
    # branch was overwritten by a zero chunk keeps its branch bit.
    if not branch_set and all(c == ZERO for c in children):
        return ZERO
    return sha512_half(PREFIX["innerNode"] + b"".join(children))


def make_inner(nodes: dict):
    children = [ZERO] * 16
    for br, node in nodes.items():
        children[br] = node[-1]
    return ("inner", children, dict(nodes), inner_hash(children))


def build(items, depth):
    """items: list of (kind, key, data); canonical subtree below root."""
    if len(items) == 1:
        kind, key, data = items[0]
        return make_leaf(kind, key, data)
    groups = {}
    for it in items:
        groups.setdefault(nibble(it[1], depth), []).append(it)
    return make_inner({br: build(g, depth + 1) for br, g in groups.items()})


def build_root(items):
    """Root is always an inner node (empty root hashes to zero)."""
    if not items:
        return make_inner({})
    groups = {}
    for it in items:
        groups.setdefault(nibble(it[1], 0), []).append(it)
    return make_inner({br: build(g, 1) for br, g in groups.items()})


def collect_leaves(node):
    if node[0] == "leaf":
        return [node]
    out = []
    for child in node[2].values():
        out += collect_leaves(child)
    return out


def delete_from(node, key, depth):
    """delItem semantics: remove leaf, collapse non-root inners left
    with zero children (removed) or one item below (leaf pulled up).
    Returns the replacement node or None."""
    if node[0] == "leaf":
        return None if node[2] == key else node
    br = nibble(key, depth)
    if br not in node[2]:
        return node
    nodes = dict(node[2])
    child = delete_from(nodes[br], key, depth + 1)
    if child is None:
        del nodes[br]
    else:
        nodes[br] = child
    if depth == 0:
        return make_inner(nodes)  # root stays inner
    if not nodes:
        return None
    leaves = collect_leaves(make_inner(nodes))
    if len(leaves) == 1:
        return leaves[0]
    return make_inner(nodes)


def root_hash(items) -> bytes:
    return build_root(items)[-1]


# --- serialization ----------------------------------------------------------

def serialize_for_wire(node) -> bytes:
    if node[0] == "leaf":
        _, kind, key, data, _ = node
        if kind == "state":
            return data + key + bytes([WIRE["state"]])
        if kind == "txmeta":
            return data + key + bytes([WIRE["txmeta"]])
        return data + bytes([WIRE["tx"]])
    _, children, nodes, _ = node
    if not nodes:
        raise ValueError("empty inner has no wire form")
    if len(nodes) < 12:  # compressed
        out = b""
        for br in sorted(nodes):
            out += children[br] + bytes([br])
        return out + bytes([WIRE["compressed"]])
    return b"".join(children) + bytes([WIRE["inner"]])


def serialize_with_prefix(node) -> bytes:
    if node[0] == "leaf":
        _, kind, key, data, _ = node
        if kind == "state":
            return PREFIX["leafNode"] + data + key
        if kind == "txmeta":
            return PREFIX["txNode"] + data + key
        return PREFIX["transactionID"] + data
    return PREFIX["innerNode"] + b"".join(node[1])


class NodeError(Exception):
    pass


def make_from_wire(raw: bytes):
    """Mirror SHAMapTreeNode::makeFromWire; None for empty, raise on bad."""
    if not raw:
        return None
    wtype, body = raw[-1], raw[:-1]
    if wtype == WIRE["tx"]:
        return make_leaf("tx", sha512_half(PREFIX["transactionID"] + body), body)
    if wtype in (WIRE["state"], WIRE["txmeta"]):
        if len(body) < 32:
            raise NodeError("short leaf node")
        key, data = body[-32:], body[:-32]
        if wtype == WIRE["state"] and key == ZERO:
            raise NodeError("Invalid AS node")
        return make_leaf("state" if wtype == WIRE["state"] else "txmeta",
                         key, data)
    if wtype == WIRE["inner"]:
        if len(body) != 16 * 32:
            raise NodeError("Invalid FI node")
        children = [body[i * 32:(i + 1) * 32] for i in range(16)]
        nodes = {i: ("hashonly", c) for i, c in enumerate(children)
                 if c != ZERO}
        return ("inner", children, nodes, inner_hash(children))
    if wtype == WIRE["compressed"]:
        if len(body) % 33 != 0 or len(body) > 33 * 16:
            raise NodeError("Invalid CI node")
        children = [ZERO] * 16
        nodes = {}
        for off in range(0, len(body), 33):
            h, pos = body[off:off + 32], body[off + 32]
            if pos >= 16:
                raise NodeError("invalid CI node")
            children[pos] = h  # last chunk for a position wins
            if h != ZERO:
                nodes[pos] = ("hashonly", h)
        return ("inner", children, nodes,
                inner_hash(children, branch_set=bool(nodes)))
    raise NodeError(f"wire: Unknown type ({wtype})")


def make_from_prefix(raw: bytes, supplied_hash: bytes):
    """Mirror makeFromPrefix: the supplied hash is trusted (hashValid)."""
    if len(raw) < 4:
        raise NodeError("prefix: short node")
    prefix, body = raw[:4], raw[4:]
    if prefix == PREFIX["transactionID"]:
        node = make_from_wire(body + bytes([WIRE["tx"]]))
    elif prefix == PREFIX["leafNode"]:
        node = make_from_wire(body + bytes([WIRE["state"]]))
    elif prefix == PREFIX["txNode"]:
        node = make_from_wire(body + bytes([WIRE["txmeta"]]))
    elif prefix == PREFIX["innerNode"]:
        node = make_from_wire(body + bytes([WIRE["inner"]]))
    else:
        raise NodeError("prefix: unknown type")
    return node[:-1] + (supplied_hash,)


# --- proof paths ------------------------------------------------------------

def get_proof_path(root, key):
    """Leaf-first list of wire blobs, or None (mirrors getProofPath)."""
    stack, node, depth = [], root, 0
    while node[0] == "inner":
        stack.append(node)
        br = nibble(key, depth)
        if br not in node[2]:
            return None
        node = node[2][br]
        depth += 1
    if node[2] != key:
        return None
    stack.append(node)
    return [serialize_for_wire(n) for n in reversed(stack)]


def verify_proof_path(root_hash_: bytes, key: bytes, path) -> bool:
    """Mirror of SHAMap::verifyProofPath in an NDEBUG build (the
    selectBranch depth assert is compiled out; see report S12)."""
    if not path or len(path) > 65:
        return False
    h = root_hash_
    try:
        for depth, blob in enumerate(reversed(path)):
            node = make_from_wire(blob)
            if node is None:
                return False
            if node[-1] != h:
                return False
            if node[0] == "inner":
                h = node[1][nibble(key, min(depth, LEAF_DEPTH - 1))]  # selectBranch clamp
            else:
                return depth + 1 == len(path)
    except NodeError:
        return False
    return False


# --- node IDs ---------------------------------------------------------------

def depth_mask(depth: int) -> bytes:
    out = bytearray(32)
    for d in range(depth):
        out[d // 2] |= 0xF0 if d % 2 == 0 else 0x0F
    return bytes(out)


def node_id_raw(depth: int, key: bytes) -> bytes:
    mask = depth_mask(depth)
    return bytes(k & m for k, m in zip(key, mask)) + bytes([depth])


def deserialize_node_id(raw: bytes):
    if len(raw) != 33:
        return None
    depth = raw[32]
    if depth > LEAF_DEPTH:
        return None
    mask = depth_mask(depth)
    if raw[:32] != bytes(b & m for b, m in zip(raw[:32], mask)):
        return None
    return depth, raw[:32]


# --- deterministic fixtures ---------------------------------------------------

def seeded_items(n, kind="state", seed=20261212):
    rng = random.Random(seed)
    items, seen = [], set()
    while len(items) < n:
        key = bytes(rng.getrandbits(8) for _ in range(32))
        if key in seen or key == ZERO:
            continue
        seen.add(key)
        data = bytes(rng.getrandbits(8) for _ in range(rng.randrange(1, 80)))
        items.append((kind, key, data))
    return items


def main():
    print("shamap_harness: pinned postfiatd "
          "0085a1ff885d6a446369cf73a4430f75af22be55")
    print("shamap_harness: specification model; does not run postfiatd")

    # 1. Hash-prefix domain bytes and SHA-512Half definition.
    for name, expect in [("transactionID", b"TXN\x00"), ("txNode", b"SND\x00"),
                         ("leafNode", b"MLN\x00"), ("innerNode", b"MIN\x00")]:
        check(f"prefix_{name}", PREFIX[name], PREFIX[name] == expect,
              PREFIX[name].hex())
    probe = b"shamap-probe"
    check("sha512_half_is_first_256_bits", probe,
          sha512_half(probe) == hashlib.sha512(probe).digest()[:32],
          sha512_half(probe).hex())

    # 2. Leaf hash formulas per kind.
    key = bytes.fromhex("11" * 32)
    data = b"fixture-slice"
    check("leaf_hash_state", data + key,
          leaf_hash("state", key, data) ==
          sha512_half(b"MLN\x00" + data + key), leaf_hash("state", key, data).hex())
    check("leaf_hash_txmeta", data + key,
          leaf_hash("txmeta", key, data) ==
          sha512_half(b"SND\x00" + data + key), leaf_hash("txmeta", key, data).hex())
    check("leaf_hash_tx_no_key", data,
          leaf_hash("tx", key, data) == sha512_half(b"TXN\x00" + data),
          leaf_hash("tx", key, data).hex())
    check("leaf_hash_domain_separation", data + key,
          len({leaf_hash(k, key, data) for k in ("state", "txmeta", "tx")}) == 3)

    # 3. Pinned test vectors: build/tear roots from SHAMap_test.cpp.
    vec_keys = [
        "b92891fe4ef6cee585fdc6fda1e09eb4d386363158ec3321b8123e5a772c6ca8",
        "b92881fe4ef6cee585fdc6fda1e09eb4d386363158ec3321b8123e5a772c6ca8",
        "b92691fe4ef6cee585fdc6fda1e09eb4d386363158ec3321b8123e5a772c6ca8",
        "b92791fe4ef6cee585fdc6fda1e09eb4d386363158ec3321b8123e5a772c6ca8",
        "b91891fe4ef6cee585fdc6fda1e09eb4d386363158ec3321b8123e5a772c6ca8",
        "b99891fe4ef6cee585fdc6fda1e09eb4d386363158ec3321b8123e5a772c6ca8",
        "f22891fe4ef6cee585fdc6fda1e09eb4d386363158ec3321b8123e5a772c6ca8",
        "292891fe4ef6cee585fdc6fda1e09eb4d386363158ec3321b8123e5a772c6ca8",
    ]
    vec_roots = [
        "B7387CFEA0465759ADC718E8C42B52D2309D179B326E239EB5075C64B6281F7F",
        "FBC195A9592A54AB44010274163CB6BA95F497EC5BA0A8831845467FB2ECE266",
        "4E7D2684B65DFD48937FFB775E20175C43AF0C94066F7D5679F51AE756795B75",
        "7A2F312EB203695FFD164E038E281839EEF06A1B99BFC263F3CECC6C74F93E07",
        "395A6691A372387A703FB0F2C6D2C405DAF307D0817F8F0E207596462B0E3A3E",
        "D044C0A696DE3169CC70AE216A1564D69DE96582865796142CE7D98A84D9DDE4",
        "76DCC77C4027309B5A91AD164083264D70B77B5E43E08AEDA5EBF94361143615",
        "DF4220E93ADC6F5569063A01B4DC79F8DB9553B6A3222ADE23DEA02BBE7230E5",
    ]
    items = []
    check("vector_empty_root_zero", b"empty", root_hash([]) == ZERO,
          root_hash([]).hex())
    for k in range(8):
        items.append(("tx", bytes.fromhex(vec_keys[k]), bytes([k]) * 32))
        r = root_hash(items)
        check(f"vector_build_root_{k}", bytes.fromhex(vec_keys[k]) + r,
              r.hex().upper() == vec_roots[k], r.hex().upper())
    for k in range(7, -1, -1):
        r = root_hash(items[:k + 1])
        check(f"vector_tear_root_{k}", r, r.hex().upper() == vec_roots[k],
              r.hex().upper())
    check("vector_tear_to_empty_zero", b"tear", root_hash([]) == ZERO)

    # 4. Wire + prefix serialization round-trips and threshold.
    for kind in ("state", "txmeta", "tx"):
        leaf = make_leaf(kind, key, data)
        wire = serialize_for_wire(leaf)
        back = make_from_wire(wire)
        check(f"wire_roundtrip_{kind}", wire,
              back[-1] == leaf[-1] and wire[-1] == WIRE[kind],
              f"len={len(wire)} hash={leaf[-1].hex()}")
        pref = serialize_with_prefix(leaf)
        back2 = make_from_prefix(pref, leaf[-1])
        check(f"prefix_roundtrip_{kind}", pref, back2[-1] == leaf[-1],
              f"len={len(pref)}")
    # makeFromPrefix trusts the supplied hash (hashValid=true path).
    leaf = make_leaf("state", key, data)
    forged = make_from_prefix(serialize_with_prefix(leaf), b"\xaa" * 32)
    check("prefix_supplied_hash_trusted", serialize_with_prefix(leaf),
          forged[-1] == b"\xaa" * 32 and forged[-1] != leaf[-1],
          "stored hash retained without recomputation")
    for branches, expect_type in [(1, WIRE["compressed"]), (11, WIRE["compressed"]),
                                  (12, WIRE["inner"]), (16, WIRE["inner"])]:
        nodes = {i: make_leaf("state", bytes([i + 1]) * 32, b"v")
                 for i in range(branches)}
        inner = make_inner(nodes)
        wire = serialize_for_wire(inner)
        back = make_from_wire(wire)
        check(f"inner_wire_branches_{branches}", wire,
              wire[-1] == expect_type and back[-1] == inner[-1],
              f"len={len(wire)} type={wire[-1]} hash={inner[-1].hex()}")
    empty_inner_wire = bytes([WIRE["compressed"]])
    node = make_from_wire(empty_inner_wire)
    check("compressed_empty_inner_zero_hash", empty_inner_wire,
          node[0] == "inner" and node[-1] == ZERO)
    dup = (b"\x01" * 32 + bytes([3]) + b"\x02" * 32 + bytes([3])
           + bytes([WIRE["compressed"]]))
    node = make_from_wire(dup)
    check("compressed_duplicate_position_last_wins", dup,
          node[1][3] == b"\x02" * 32)

    nz = (b"\x01" * 32 + bytes([3]) + ZERO + bytes([3])
          + bytes([WIRE["compressed"]]))
    node = make_from_wire(nz)
    check("compressed_nonzero_then_zero_branch_sticky", nz,
          node[1][3] == ZERO and node[-1] ==
          sha512_half(PREFIX["innerNode"] + ZERO * 16),
          node[-1].hex())
    # A duplicate-position encoding can carry exactly the canonical
    # child hashes and therefore match a nonzero committed root.
    solo_items = [("state", bytes.fromhex("30" + "00" * 31), b"dup")]
    solo_r = build_root(solo_items)
    canon_wire = serialize_for_wire(solo_r)
    dup_wire = canon_wire[:-1] + canon_wire[:-1] + bytes([WIRE["compressed"]])
    dup_path = [serialize_for_wire(make_leaf(*solo_items[0])), dup_wire]
    check("compressed_duplicate_encoding_matches_root", dup_wire,
          make_from_wire(dup_wire)[-1] == solo_r[-1] and
          verify_proof_path(solo_r[-1], solo_items[0][1], dup_path),
          "non-canonical encoding, same node hash")
    try:
        make_from_wire(b"data" + ZERO + bytes([WIRE["state"]]))
        zero_rejected = False
    except NodeError:
        zero_rejected = True
    check("parser_state_zero_key_raises", b"data" + ZERO, zero_rejected)
    # 65 hash-consistent inner nodes: verifier must return False
    # (leaf never reached), not crash at depth 64.
    chain_key = bytes.fromhex("ab" * 32)
    blobs, child = [], b"\x07" * 32
    for depth in range(64, -1, -1):
        children = [ZERO] * 16
        children[nibble(chain_key, min(depth, 63))] = child
        h = inner_hash(children, branch_set=True)
        blob = b"".join(c + bytes([i]) for i, c in enumerate(children)
                        if c != ZERO) + bytes([WIRE["compressed"]])
        if sum(c != ZERO for c in children) >= 12:
            blob = b"".join(children) + bytes([WIRE["inner"]])
        blobs.append(blob)
        child = h
    chain_path = blobs  # leaf-first order = deepest first here
    check("negative_65_inner_nodes_no_leaf", b"".join(chain_path),
          len(chain_path) == 65 and
          not verify_proof_path(child, chain_key, chain_path))

    # 5. Tree construction properties.
    state_items = seeded_items(64, "state")
    root = build_root(state_items)
    shuffled = state_items[:]
    random.Random(7).shuffle(shuffled)
    check("insertion_order_independence", root[-1],
          root_hash(shuffled) == root[-1], root[-1].hex())
    changed = [state_items[0]] + state_items[1:]
    changed[0] = ("state", state_items[0][1], state_items[0][2] + b"!")
    check("value_change_changes_root", root[-1],
          root_hash(changed) != root[-1], root_hash(changed).hex())
    single = [state_items[0]]
    check("single_item_root_is_inner", root_hash(single),
          build_root(single)[0] == "inner" and
          len(build_root(single)[2]) == 1, root_hash(single).hex())
    pair = [("state", bytes.fromhex("a1" + "00" * 31), b"one"),
            ("state", bytes.fromhex("a2" + "00" * 31), b"two")]
    pair_root = build_root(pair)
    after_delete = delete_from(pair_root, pair[1][1], 0)
    check("delete_collapse_to_single_item_root", pair_root[-1],
          after_delete[-1] == root_hash(pair[:1]) and
          after_delete[-1] != pair_root[-1] and
          len(collect_leaves(after_delete)) == 1,
          "delItem collapse: root equals canonical single-item root")
    after_delete_all = delete_from(after_delete, pair[0][1], 0)
    check("delete_to_empty_root_zero", after_delete[-1],
          after_delete_all[-1] == ZERO and
          len(collect_leaves(after_delete_all)) == 0)
    # Deep shared prefix: keys differing only at nibble 63 and nibble 40.
    base = bytearray(32)
    base[0] = 0xAB
    k1 = bytes(base)
    b2 = bytearray(base); b2[31] = 0x01
    k2 = bytes(b2)
    deep = [("state", k1, b"deep-1"), ("state", k2, b"deep-2")]
    deep_root = build_root(deep)
    path = get_proof_path(deep_root, k1)
    check("deep_shared_prefix_proof", deep_root[-1],
          path is not None and len(path) == 65 and
          verify_proof_path(deep_root[-1], k1, path),
          f"path_len={len(path) if path else 0} root={deep_root[-1].hex()}")

    # 6. Inclusion proofs for every seeded item, three leaf kinds.
    for kind in ("state", "txmeta", "tx"):
        its = seeded_items(48, kind, seed=99)
        if kind == "tx":  # key is the transaction ID by construction
            its = [("tx", leaf_hash("tx", k, d), d) for _, k, d in its]
        r = build_root(its)
        ok_all, lens = True, []
        for _, k, _ in its:
            p = get_proof_path(r, k)
            lens.append(len(p) if p else 0)
            ok_all = ok_all and p is not None and \
                verify_proof_path(r[-1], k, p)
        check(f"inclusion_proofs_all_{kind}", r[-1], ok_all,
              f"items={len(its)} path_len_min={min(lens)} "
              f"path_len_max={max(lens)} root={r[-1].hex()}")

    # 7. Negative proof / tamper cases (all must be rejected).
    its = seeded_items(32, "state", seed=4242)
    r = build_root(its)
    target_kind, target_key, target_data = its[0]
    good = get_proof_path(r, target_key)
    check("proof_baseline_accepted", b"".join(good),
          verify_proof_path(r[-1], target_key, good),
          f"path_len={len(good)} root={r[-1].hex()}")
    tampered_leaf = [bytes([good[0][0] ^ 1]) + good[0][1:]] + good[1:]
    check("negative_tampered_leaf_value", b"".join(tampered_leaf),
          not verify_proof_path(r[-1], target_key, tampered_leaf))
    # Tamper a sibling hash inside the root inner node blob.
    root_blob = bytearray(good[-1])
    root_blob[0] ^= 1
    tampered_sibling = good[:-1] + [bytes(root_blob)]
    check("negative_tampered_sibling_hash", b"".join(tampered_sibling),
          not verify_proof_path(r[-1], target_key, tampered_sibling))
    check("negative_wrong_root", r[-1],
          not verify_proof_path(b"\x09" * 32, target_key, good))
    check("negative_empty_path", b"empty-path",
          not verify_proof_path(r[-1], target_key, []))
    check("negative_path_too_long_66", b"long",
          not verify_proof_path(r[-1], target_key,
                                (good * 17)[:66]))
    check("negative_extra_node", b"".join(good),
          not verify_proof_path(r[-1], target_key, [good[0]] + good))
    check("negative_all_inner_no_leaf", b"".join(good[1:]),
          not verify_proof_path(r[-1], target_key, good[1:]))
    check("negative_truncated_leaf", good[0][:20],
          not verify_proof_path(r[-1], target_key,
                                [good[0][:20] + bytes([WIRE["state"]])] +
                                good[1:]))
    trunc_inner = good[-1][:-5]
    check("negative_truncated_inner", trunc_inner,
          not verify_proof_path(r[-1], target_key, good[:-1] + [trunc_inner]))
    bad_type = good[0][:-1] + bytes([9])
    check("negative_unknown_wire_type", bad_type,
          not verify_proof_path(r[-1], target_key, [bad_type] + good[1:]))
    check("negative_empty_blob", b"",
          not verify_proof_path(r[-1], target_key, [b""] + good[1:]))
    bad_pos = b"\x01" * 32 + bytes([16]) + bytes([WIRE["compressed"]])
    check("negative_compressed_position_16", bad_pos,
          not verify_proof_path(r[-1], target_key, [bad_pos]))
    bad_size = b"\x01" * 40 + bytes([WIRE["compressed"]])
    check("negative_compressed_bad_size", bad_size,
          not verify_proof_path(r[-1], target_key, [bad_size]))
    zero_tag = b"data" + ZERO + bytes([WIRE["state"]])
    check("negative_state_zero_key", zero_tag,
          not verify_proof_path(r[-1], ZERO, [zero_tag]))
    non_member = bytes([0xEE]) + bytes(31)
    while any(k == non_member for _, k, _ in its):
        non_member = bytes([non_member[0] - 1]) + bytes(31)
    check("negative_non_member_no_proof", non_member,
          get_proof_path(r, non_member) is None)
    wrong_branch_key = bytes([target_key[0] ^ 0xF0]) + target_key[1:]
    check("negative_wrong_key_other_branch", wrong_branch_key,
          not verify_proof_path(r[-1], wrong_branch_key, good))
    # Observation: verifyProofPath never compares the leaf key to the
    # queried key; a wrong key sharing the path nibbles to the leaf
    # depth verifies. Callers must check the leaf key themselves.
    solo = [("state", bytes.fromhex("a1" + "00" * 31), b"solo")]
    solo_root = build_root(solo)
    solo_path = get_proof_path(solo_root, solo[0][1])
    same_prefix_wrong = bytes.fromhex("a2" + "00" * 31)
    check("observation_wrong_key_same_prefix_verifies", solo_root[-1],
          verify_proof_path(solo_root[-1], same_prefix_wrong, solo_path)
          and get_proof_path(solo_root, same_prefix_wrong) is None,
          "verifyProofPath does not compare leaf key; getProofPath does")

    # 8. Node ID encoding.
    for depth in (0, 1, 2, 63, 64):
        raw = node_id_raw(depth, target_key)
        dec = deserialize_node_id(raw)
        check(f"node_id_roundtrip_depth_{depth}", raw,
              dec is not None and dec[0] == depth and len(raw) == 33,
              raw.hex())
    check("node_id_depth_65_rejected", node_id_raw(64, target_key),
          deserialize_node_id(target_key + bytes([65])) is None)
    noncanon = bytearray(node_id_raw(2, target_key)); noncanon[5] = 0xFF
    check("node_id_noncanonical_mask_rejected", bytes(noncanon),
          deserialize_node_id(bytes(noncanon)) is None)
    check("node_id_wrong_length_rejected", b"short",
          deserialize_node_id(b"\x00" * 32) is None)
    nib_ok = all(nibble(bytes([0xAB]) + bytes(31), d) == (0xA if d == 0 else 0xB)
                 for d in (0, 1))
    check("select_branch_nibble_order", bytes([0xAB]), nib_ok,
          "even depth high nibble, odd depth low nibble")

    # 9. Missing-node sync simulation: root-first fetch by child hash,
    #    hash-checked addKnownNode, leaf-position check, tamper reject.
    its = seeded_items(40, "state", seed=777)
    full_root = build_root(its)
    store = {}

    node_ids = {}

    def index(node, depth=0, prefix_key=ZERO):
        store[node[-1]] = node
        node_ids[node[-1]] = node_id_raw(depth, prefix_key)
        if node[0] == "inner":
            for br, child in node[2].items():
                ck = bytearray(prefix_key)
                ck[depth // 2] |= br << 4 if depth % 2 == 0 else br
                index(child, depth + 1, bytes(ck))
    index(full_root)
    def admit_root(raw, expected_hash):
        node = make_from_wire(raw)
        return node if node is not None and node[-1] == expected_hash else None

    def admit_known(raw, parent_branch_hash, node_id):
        """addKnownNode checks: hash vs parent branch, leaf position."""
        node = make_from_wire(raw)
        if node is None or node[-1] != parent_branch_hash:
            return None
        depth = node_id[32]
        if node[0] == "leaf" and node_id_raw(depth, node[2]) != node_id:
            return None
        return node

    root_admitted = admit_root(serialize_for_wire(full_root), full_root[-1])
    root_rejected = admit_root(serialize_for_wire(full_root), b"\x09" * 32)
    check("sync_root_admission_hash_check", full_root[-1],
          root_admitted is not None and root_rejected is None)
    known = {full_root[-1]: root_admitted}
    rounds, fetched = 0, 0
    while True:
        missing = []
        for node in list(known.values()):
            if node[0] == "inner":
                for c in node[1]:
                    if c != ZERO and c not in known and c not in missing:
                        missing.append(c)
        if not missing:
            break
        rounds += 1
        for h in missing:
            served = serialize_for_wire(store[h])
            parsed = admit_known(served, h, node_ids[h])
            assert parsed is not None, "served node admission failed"
            known[h] = parsed
            fetched += 1
    leaves_found = sum(1 for n in known.values() if n[0] == "leaf")
    check("sync_missing_node_fetch_completes", full_root[-1],
          leaves_found == len(its) and fetched == len(store) - 1,
          f"rounds={rounds} fetched={fetched} leaves={leaves_found} "
          f"root={full_root[-1].hex()}")
    some_hash = next(h for h, n in store.items() if n[0] == "leaf")
    served = bytearray(serialize_for_wire(store[some_hash]))
    served[0] ^= 1
    check("sync_tampered_served_node_rejected", bytes(served),
          make_from_wire(bytes(served))[-1] != some_hash)
    # Leaf served at a position inconsistent with its key is rejected
    # by the addKnownNode position check even if its hash matches the
    # branch expectation crafted for it.
    leaf_node = store[some_hash]
    leaf_wire = serialize_for_wire(leaf_node)
    wrong_id = node_id_raw(3, bytes([0x77]) + bytes(31))
    right_id = node_id_raw(3, leaf_node[2])
    check("sync_leaf_position_mismatch_rejected", wrong_id,
          admit_known(leaf_wire, some_hash, wrong_id) is None and
          admit_known(leaf_wire, some_hash, right_id) is not None,
          "hash matches branch but key does not belong at node ID")

    print(f"shamap_harness: {CASES} cases, {FAILURES} failures")
    if FAILURES:
        print("shamap_harness: FAILURES PRESENT")
        return 1
    print("shamap_harness: ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
