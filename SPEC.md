# PermaCapsule (.cap) — v1 Spec

A single, self-verifying, offline-first knowledge file for the agent age.
Read this page once. Implement in any language in under 50 lines.

## File Layout
```
[0..8]      MAGIC            "CAPSULE\0"
[8..10]     VERSION          u16 LE (currently 1)
[10..14]    MANIFEST_LEN     u32 LE
[14..14+M]  MANIFEST         UTF-8 canonical JSON (sorted keys, no whitespace)
[14+M..]    SECTION_STREAM   repeated:
                               [name_len u16 LE][name utf-8]
                               [data_len u64 LE][data bytes]
EOF
```
No compression. No encryption. No container framework. Plain bytes.

## Manifest
```json
{
  "id": "sha256:<hex>",
  "title": "string",
  "author_pub": "ed25519:<hex>",
  "created": "RFC3339 UTC",
  "parents": ["sha256:<hex>", "..."],
  "sections": [{"name": "main.md", "hash": "sha256:<hex>", "size": 1234}],
  "merkle_root": "sha256:<hex>",
  "tags": ["string"],
  "lindy_depth": 0,
  "signature": "ed25519:<hex>"
}
```

## Rules
1. **Identity.** `id = sha256(manifest_without_signature_and_id_fields)`. Immutable.
2. **Integrity.** `merkle_root` = sha256 Merkle tree over sorted `(name, section_hash)` pairs.
3. **Authorship.** `signature` = Ed25519 over `manifest_without_signature_and_id_fields`.
4. **Composition.** `parents` is a list of parent capsule ids. `lindy_depth = max(parent.lindy_depth) + 1`.
5. **Verification** (offline):
   - Recompute every section hash.
   - Recompute the Merkle root.
   - Verify the Ed25519 signature against `author_pub`.
   - Recompute the id.
6. **Agent read contract.** Any text section (`*.md`, `*.txt`, `*.json`) is ingestible as context.
7. **Permissionless distribution.** Hash is the address. Share the file by any channel.

## Invariants
- A `.cap` file never mutates; edits produce a new capsule with the old one as parent.
- No capsule may claim a parent it cannot hash-prove.
- No network, no clock sync, no consensus. Trust is cryptographic; truth is content-addressed.
