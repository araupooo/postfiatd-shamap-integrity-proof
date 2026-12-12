#!/usr/bin/env python3
"""Regenerate the SHAMap source inventory from a pinned postfiatd tree.

Usage: extract_inventory.py --source DIR --out DIR
Writes DIR/shamap-inventory.md and DIR/scripts/outputs/inventory.json.
Every listed file is hashed (full SHA-256) and every curated symbol is
located by regex; a missing file or symbol fails the run.
SPDX-License-Identifier: MIT
"""
import argparse
import hashlib
import json
import os
import re
import sys

PIN = "0085a1ff885d6a446369cf73a4430f75af22be55"
BASE = f"https://github.com/postfiatorg/postfiatd/blob/{PIN}"

FILES = [
    "include/xrpl/protocol/HashPrefix.h",
    "include/xrpl/protocol/digest.h",
    "src/xrpld/shamap/SHAMap.h",
    "src/xrpld/shamap/SHAMapTreeNode.h",
    "src/xrpld/shamap/SHAMapInnerNode.h",
    "src/xrpld/shamap/SHAMapLeafNode.h",
    "src/xrpld/shamap/SHAMapAccountStateLeafNode.h",
    "src/xrpld/shamap/SHAMapTxLeafNode.h",
    "src/xrpld/shamap/SHAMapTxPlusMetaLeafNode.h",
    "src/xrpld/shamap/SHAMapItem.h",
    "src/xrpld/shamap/SHAMapNodeID.h",
    "src/xrpld/shamap/SHAMapSyncFilter.h",
    "src/xrpld/shamap/SHAMapMissingNode.h",
    "src/xrpld/shamap/SHAMapAddNode.h",
    "src/xrpld/shamap/detail/SHAMap.cpp",
    "src/xrpld/shamap/detail/SHAMapInnerNode.cpp",
    "src/xrpld/shamap/detail/SHAMapLeafNode.cpp",
    "src/xrpld/shamap/detail/SHAMapTreeNode.cpp",
    "src/xrpld/shamap/detail/SHAMapNodeID.cpp",
    "src/xrpld/shamap/detail/SHAMapSync.cpp",
    "src/xrpld/shamap/detail/SHAMapDelta.cpp",
    "src/xrpld/app/ledger/Ledger.cpp",
    "src/xrpld/app/ledger/detail/InboundLedger.cpp",
    "src/xrpld/app/ledger/detail/LedgerMaster.cpp",
    "src/xrpld/app/ledger/detail/LedgerReplayMsgHandler.cpp",
    "src/xrpld/app/ledger/AccountStateSF.cpp",
    "src/xrpld/app/ledger/TransactionStateSF.cpp",
    "src/xrpld/overlay/detail/PeerImp.cpp",
    "src/xrpld/overlay/detail/Tuning.h",
    "src/test/shamap/SHAMap_test.cpp",
    "src/test/shamap/SHAMapSync_test.cpp",
    "src/test/shamap/FetchPack_test.cpp",
]

# (label, file, regex) - first match line is recorded.
SYMBOLS = [
    ("make_hash_prefix", "include/xrpl/protocol/HashPrefix.h",
     r"make_hash_prefix\(char"),
    ("HashPrefix::txNode SND", "include/xrpl/protocol/HashPrefix.h",
     r"txNode = detail::make_hash_prefix"),
    ("HashPrefix::leafNode MLN", "include/xrpl/protocol/HashPrefix.h",
     r"leafNode = detail::make_hash_prefix"),
    ("HashPrefix::innerNode MIN", "include/xrpl/protocol/HashPrefix.h",
     r"innerNode = detail::make_hash_prefix"),
    ("HashPrefix::transactionID TXN", "include/xrpl/protocol/HashPrefix.h",
     r"transactionID = detail::make_hash_prefix"),
    ("sha512_half_hasher big-endian", "include/xrpl/protocol/digest.h",
     r"basic_sha512_half_hasher"),
    ("sha512Half()", "include/xrpl/protocol/digest.h", r"^sha512Half\("),
    ("wire type constants", "src/xrpld/shamap/SHAMapTreeNode.h",
     r"wireTypeTransaction = 0"),
    ("SHAMapNodeType enum", "src/xrpld/shamap/SHAMapTreeNode.h",
     r"enum class SHAMapNodeType"),
    ("branchFactor = 16", "src/xrpld/shamap/SHAMapInnerNode.h",
     r"branchFactor = 16"),
    ("leafDepth = 64", "src/xrpld/shamap/SHAMap.h", r"leafDepth = 64"),
    ("SHAMapState enum", "src/xrpld/shamap/SHAMap.h", r"enum class SHAMapState"),
    ("getProofPath declaration", "src/xrpld/shamap/SHAMap.h",
     r"getProofPath\(uint256"),
    ("verifyProofPath declaration", "src/xrpld/shamap/SHAMap.h",
     r"verifyProofPath\("),
    ("getMissingNodes declaration", "src/xrpld/shamap/SHAMap.h",
     r"getMissingNodes\(int"),
    ("state leaf updateHash", "src/xrpld/shamap/SHAMapAccountStateLeafNode.h",
     r"sha512Half\(HashPrefix::leafNode"),
    ("tx leaf updateHash", "src/xrpld/shamap/SHAMapTxLeafNode.h",
     r"sha512Half\(HashPrefix::transactionID"),
    ("tx+meta leaf updateHash", "src/xrpld/shamap/SHAMapTxPlusMetaLeafNode.h",
     r"sha512Half\(HashPrefix::txNode"),
    ("inner updateHash", "src/xrpld/shamap/detail/SHAMapInnerNode.cpp",
     r"SHAMapInnerNode::updateHash\(\)"),
    ("inner serializeForWire compressed threshold",
     "src/xrpld/shamap/detail/SHAMapInnerNode.cpp", r"getBranchCount\(\) < 12"),
    ("makeFullInner", "src/xrpld/shamap/detail/SHAMapInnerNode.cpp",
     r"makeFullInner\("),
    ("makeCompressedInner", "src/xrpld/shamap/detail/SHAMapInnerNode.cpp",
     r"makeCompressedInner\(Slice"),
    ("inner invariants", "src/xrpld/shamap/detail/SHAMapInnerNode.cpp",
     r"SHAMapInnerNode::invariants"),
    ("makeFromWire", "src/xrpld/shamap/detail/SHAMapTreeNode.cpp",
     r"SHAMapTreeNode::makeFromWire"),
    ("makeFromPrefix", "src/xrpld/shamap/detail/SHAMapTreeNode.cpp",
     r"SHAMapTreeNode::makeFromPrefix"),
    ("makeAccountState zero-key reject",
     "src/xrpld/shamap/detail/SHAMapTreeNode.cpp", r"Invalid AS node"),
    ("selectBranch", "src/xrpld/shamap/detail/SHAMapNodeID.cpp",
     r"^selectBranch\(SHAMapNodeID"),
    ("deserializeSHAMapNodeID", "src/xrpld/shamap/detail/SHAMapNodeID.cpp",
     r"^deserializeSHAMapNodeID\(void"),
    ("SHAMapNodeID depth clamp", "src/xrpld/shamap/detail/SHAMapNodeID.cpp",
     r"depth_ > SHAMap::leafDepth"),
    ("addGiveItem split", "src/xrpld/shamap/detail/SHAMap.cpp",
     r"SHAMap::addGiveItem"),
    ("delItem collapse", "src/xrpld/shamap/detail/SHAMap.cpp",
     r"SHAMap::delItem"),
    ("walkTowardsKey", "src/xrpld/shamap/detail/SHAMap.cpp",
     r"SHAMap::walkTowardsKey"),
    ("getHash empty root", "src/xrpld/shamap/detail/SHAMap.cpp",
     r"SHAMap::getHash\(\) const"),
    ("getMissingNodes impl", "src/xrpld/shamap/detail/SHAMapSync.cpp",
     r"SHAMap::getMissingNodes\(int"),
    ("getNodeFat", "src/xrpld/shamap/detail/SHAMapSync.cpp",
     r"SHAMap::getNodeFat"),
    ("addRootNode", "src/xrpld/shamap/detail/SHAMapSync.cpp",
     r"SHAMap::addRootNode"),
    ("addKnownNode", "src/xrpld/shamap/detail/SHAMapSync.cpp",
     r"SHAMap::addKnownNode"),
    ("addKnownNode leaf position check",
     "src/xrpld/shamap/detail/SHAMapSync.cpp", r"Leaf node position mismatch"),
    ("getProofPath impl", "src/xrpld/shamap/detail/SHAMapSync.cpp",
     r"SHAMap::getProofPath"),
    ("verifyProofPath impl", "src/xrpld/shamap/detail/SHAMapSync.cpp",
     r"SHAMap::verifyProofPath"),
    ("verifyProofPath length bound", "src/xrpld/shamap/detail/SHAMapSync.cpp",
     r"path\.size\(\) > 65"),
    ("SHAMapSyncFilter interface", "src/xrpld/shamap/SHAMapSyncFilter.h",
     r"class SHAMapSyncFilter"),
    ("SHAMapType enum", "src/xrpld/shamap/SHAMapMissingNode.h",
     r"enum class SHAMapType"),
    ("ledger tx/state map construction", "src/xrpld/app/ledger/Ledger.cpp",
     r"txMap_\(SHAMapType::TRANSACTION, family\)"),
    ("ledger root hashes from maps", "src/xrpld/app/ledger/Ledger.cpp",
     r"info_\.txHash = txMap_\.getHash"),
    ("inbound TMGetLedger request", "src/xrpld/app/ledger/detail/InboundLedger.cpp",
     r"protocol::TMGetLedger tmGL"),
    ("inbound receiveNode", "src/xrpld/app/ledger/detail/InboundLedger.cpp",
     r"InboundLedger::receiveNode"),
    ("missingNodesFind = 256", "src/xrpld/app/ledger/detail/InboundLedger.cpp",
     r"missingNodesFind = 256"),
    ("populateFetchPack", "src/xrpld/app/ledger/detail/LedgerMaster.cpp",
     r"^populateFetchPack\("),
    ("makeFetchPack", "src/xrpld/app/ledger/detail/LedgerMaster.cpp",
     r"LedgerMaster::makeFetchPack"),
    ("fetch pack state cap 16384", "src/xrpld/app/ledger/detail/LedgerMaster.cpp",
     r"want->stateMap\(\), &have->stateMap\(\), 16384"),
    ("proof path request handler",
     "src/xrpld/app/ledger/detail/LedgerReplayMsgHandler.cpp",
     r"processProofPathRequest"),
    ("proof path response verify",
     "src/xrpld/app/ledger/detail/LedgerReplayMsgHandler.cpp",
     r"verifyProofPath\(info\.accountHash"),
    ("AccountStateSF fetch-pack getNode",
     "src/xrpld/app/ledger/AccountStateSF.cpp", r"getFetchPack\(nodeHash"),
    ("peer processLedgerRequest", "src/xrpld/overlay/detail/PeerImp.cpp",
     r"PeerImp::processLedgerRequest"),
    ("peer getNodeFat serve", "src/xrpld/overlay/detail/PeerImp.cpp",
     r"map->getNodeFat"),
    ("softMaxReplyNodes", "src/xrpld/overlay/detail/Tuning.h",
     r"softMaxReplyNodes = 8192"),
    ("hardMaxReplyNodes", "src/xrpld/overlay/detail/Tuning.h",
     r"hardMaxReplyNodes = 12288"),
    ("build/tear vector keys", "src/test/shamap/SHAMap_test.cpp",
     r"constexpr std::array keys"),
    ("build/tear vector roots", "src/test/shamap/SHAMap_test.cpp",
     r"constexpr std::array hashes"),
    ("proof path test", "src/test/shamap/SHAMap_test.cpp",
     r"class SHAMapPathProof_test"),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    print(f"extract_inventory: pinned postfiatd {PIN}")
    files, symbols, failures = [], [], 0
    cache = {}
    for rel in FILES:
        path = os.path.join(args.source, rel)
        if not os.path.isfile(path):
            print(f"extract_inventory: MISSING FILE {rel}")
            failures += 1
            continue
        data = open(path, "rb").read()
        cache[rel] = data.decode("utf-8", "replace").splitlines()
        digest = hashlib.sha256(data).hexdigest()
        files.append({"path": rel, "bytes": len(data),
                      "lines": len(cache[rel]), "sha256": digest})
        print(f"file {rel} bytes={len(data)} lines={len(cache[rel])} "
              f"sha256={digest}")
    for label, rel, pattern in SYMBOLS:
        lines = cache.get(rel)
        if lines is None:
            print(f"symbol {label} MISSING FILE {rel}")
            failures += 1
            continue
        rx = re.compile(pattern)
        hit = next((i + 1 for i, ln in enumerate(lines) if rx.search(ln)),
                   None)
        if hit is None:
            print(f"symbol {label} NOT FOUND in {rel} pattern={pattern}")
            failures += 1
            continue
        symbols.append({"label": label, "path": rel, "line": hit,
                        "permalink": f"{BASE}/{rel}#L{hit}"})
        print(f"symbol {label} {rel}#L{hit}")
    print(f"extract_inventory: {len(files)} files, {len(symbols)} symbols, "
          f"{failures} failures")
    if failures:
        print("extract_inventory: FAILURES PRESENT")
        return 1

    inv = {"pin": PIN, "files": files, "symbols": symbols}
    out_json = os.path.join(args.out, "scripts", "outputs", "inventory.json")
    os.makedirs(os.path.dirname(out_json), exist_ok=True)
    with open(out_json, "w") as f:
        json.dump(inv, f, indent=2, sort_keys=True)
        f.write("\n")

    md = []
    md.append("# SHAMap Source Inventory\n")
    md.append(f"Pinned postfiatd commit `{PIN}` "
              f"([commit](https://github.com/postfiatorg/postfiatd/commit/{PIN})). "
              "Generated by `scripts/extract_inventory.py` from pinned git "
              "objects by `scripts/run_all.sh`; regeneration must diff empty.\n")
    md.append("## 1. Files\n")
    md.append("| File | Lines | Bytes | SHA-256 |")
    md.append("|---|---|---|---|")
    for fi in files:
        md.append(f"| [{fi['path']}]({BASE}/{fi['path']}) | {fi['lines']} "
                  f"| {fi['bytes']} | `{fi['sha256']}` |")
    md.append("\n## 2. Symbols\n")
    md.append("| Symbol | Location |")
    md.append("|---|---|")
    for s in symbols:
        md.append(f"| {s['label']} | [{s['path']}#L{s['line']}]"
                  f"({s['permalink']}) |")
    md.append("")
    with open(os.path.join(args.out, "shamap-inventory.md"), "w") as f:
        f.write("\n".join(md))
    print("extract_inventory: ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
