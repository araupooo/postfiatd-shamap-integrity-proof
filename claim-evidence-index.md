# Claim-to-Evidence Index

Pinned postfiatd commit `0085a1ff885d6a446369cf73a4430f75af22be55`.
Harness cases are in `scripts/outputs/shamap_harness.log` (unedited);
inventory symbols in `shamap-inventory.md` section 2.

| Claim | Evidence |
|---|---|
| S1 radix-16, leafDepth 64, node/map types, node-ID encoding | SHAMapInnerNode.h#L40, SHAMap.h#L123, SHAMapTreeNode.h#L44, SHAMapMissingNode.h#L34, SHAMapNodeID.cpp#L119/#L139; harness cases 072-080 |
| S2 SHA-512Half + HashPrefix domain bytes | digest.h#L171/#L224, HashPrefix.h#L32/#L57/#L60/#L63/#L66; harness cases 001-005 |
| S3 leaf hash formulas (state/tx+meta/tx) | SHAMapAccountStateLeafNode.h#L71, SHAMapTxPlusMetaLeafNode.h#L71, SHAMapTxLeafNode.h#L69; harness cases 006-009 |
| S4 inner hash formula, empty inner zero, invariants | SHAMapInnerNode.cpp#L202/#L430; harness cases 010, 035-038 |
| S5 wire/prefix serialization, parser rejections | SHAMapTreeNode.h#L38, SHAMapInnerNode.cpp#L132/#L166/#L238, SHAMapTreeNode.cpp#L101/#L114/#L146; harness cases 028-044, 062-068 |
| S6 canonical construction, split/collapse, pinned root vectors | SHAMap.cpp#L132/#L722/#L804/#L891, SHAMap_test.cpp#L231/#L249; harness cases 011-027, 045-050 |
| S7 state vs transaction trees, header roots | Ledger.cpp#L174/#L363; harness cases 051-053 |
| S8 missing-node fetch/serve, TMGetLedger/TMLedgerData, reply caps | SHAMapSync.cpp#L319/#L435, InboundLedger.cpp#L62/#L528, PeerImp.cpp#L3444/#L3551, Tuning.h#L39/#L42; harness cases 081-082 |
| S9 hash-checked admission, leaf-position check, sync filter/fetch pack | SHAMapSync.cpp#L536/#L580/#L650, SHAMapSyncFilter.h#L30, AccountStateSF.cpp#L39, InboundLedger.cpp#L866; harness cases 081-084 |
| S10 fetch-pack construction and caps | LedgerMaster.cpp#L2087/#L2120/#L2222 |
| S11 proof generation (leaf-first wire path) | SHAMapSync.cpp#L827, SHAMap.h#L299, LedgerReplayMsgHandler.cpp#L42; harness cases 051-053, 069 |
| S12 proof verification and negative cases | SHAMapSync.cpp#L863/#L868, SHAMap.h#L309, LedgerReplayMsgHandler.cpp#L172, SHAMap_test.cpp#L335; harness cases 044, 054-071 |
| S13 observations (leaf-key check, trusted prefix hash, compressed parser) | SHAMapSync.cpp#L863, SHAMapTreeNode.cpp#L146, SHAMapInnerNode.cpp#L166; harness cases 034, 039-042, 071 |
| S14 harness totals and boundary | `scripts/outputs/shamap_harness.log` final lines; `scripts/outputs/extract_inventory.log`; SHA256SUMS manifest |
