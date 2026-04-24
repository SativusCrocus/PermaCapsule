<p align="center">
  <img src="logo.svg" width="160" alt="PermaCapsule"/>
</p>

<h1 align="center">PermaCapsule</h1>

<p align="center">
  <strong>The <code>.md</code> file for the agent age.</strong><br/>
  A single, self-verifying, offline-first knowledge file.<br/>
  No accounts. No servers. No gatekeepers.
</p>

<p align="center">
  <a href="SPEC.md">Spec</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#why">Why</a> ·
  <a href="#use-cases">Use cases</a> ·
  <a href="#roadmap">Roadmap</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/spec-v1-1c1c1e" alt="spec v1"/>
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT"/>
  <img src="https://img.shields.io/badge/offline-first-0a7c2f" alt="offline-first"/>
  <img src="https://img.shields.io/badge/zero-servers-0a7c2f" alt="zero servers"/>
</p>

---

## What it is

PermaCapsule is a single-file format (`.cap`) and a ~480-line reference CLI that lets anyone:

- **Seal** notes, datasets, prompts, skills — anything — into one signed, hash-addressed file.
- **Verify** that file completely offline with Ed25519 + a SHA-256 Merkle tree.
- **Fork** and **compose** capsules into a permanent, permissionless provenance graph.
- **Query** capsules with any local LLM via Ollama.

No accounts. No servers. No blockchain. One file. One hash. One signature.

## Why

Markdown won the human knowledge layer because it is one file anyone can read forever.
Agents need the same: a unit of memory that is **verifiable, composable, portable, offline, and permissionless**. PermaCapsule is that unit.

Every `.cap` file is:

- **Content-addressed** — the SHA-256 of its canonical manifest *is* its identity. Immutable.
- **Signed** — Ed25519 over the manifest. Author can be proven, never forged.
- **Self-verifying** — verification needs only the file itself. No chain, no CA, no network.
- **Composable** — parents are referenced by hash. Forks and merges build a permanent graph.
- **Lindy** — the oldest, most-forked capsules accumulate authority over time.

## Quickstart

```bash
pip install cryptography requests     # requests is only needed for `cap query`
ollama pull llama3.2                  # optional, for local Q&A

python cap.py keygen
python cap.py init "My First Capsule"
cd My_First_Capsule && echo "Hello, permanent world." >> main.md
python ../cap.py seal                 # → My_First_Capsule.cap
python ../cap.py verify My_First_Capsule.cap          # OK
python ../cap.py fork   My_First_Capsule.cap          # derivative, parent linked by hash
python ../cap.py compose a.cap b.cap                  # multi-parent merge
python ../cap.py query  My_First_Capsule.cap "what does this capsule say?"
```

Open [`viewer.html`](viewer.html) in a modern browser and drag any `.cap` onto it — it verifies in-browser via WebCrypto. No server, no install, no network.

## CLI reference

| Command | What it does |
|---|---|
| `cap keygen` | Write a local Ed25519 keypair to `~/.cap/`. |
| `cap init <title>` | Create a working directory with a `manifest.json` + `main.md`. |
| `cap seal [-o file.cap]` | Hash, sign, and emit a `.cap` file from the working dir. |
| `cap verify <file.cap>` | Verify signature, Merkle root, and every section hash. |
| `cap inspect <file.cap>` | Print manifest + section tree. |
| `cap fork <file.cap>` | Create a derivative capsule with the parent linked by hash. |
| `cap compose a.cap b.cap ...` | Multi-parent merge into a new capsule. |
| `cap query <file.cap> "..."` | Local RAG over the capsule via Ollama. |
| `cap export <file.cap> --as md\|json` | Human-readable dump. |

## File format (byte-exact)

```
[0..8]      MAGIC            "CAPSULE\0"
[8..10]     VERSION          u16 LE  (currently 1)
[10..14]    MANIFEST_LEN     u32 LE
[14..14+M]  MANIFEST         UTF-8 canonical JSON (sorted keys, no whitespace)
[14+M..]    SECTION_STREAM   repeated:
                               [name_len u16 LE][name utf-8]
                               [data_len u64 LE][data bytes]
EOF
```

Full v1 specification: **[SPEC.md](SPEC.md)** — one page. Implementable in any language in under 50 lines.

## Use cases

1. **Personal AI memory, forever.** Journals, notes, codebase READMEs sealed as `.cap` files. Your agent queries them offline. Switch laptops / models / years — your memory is still a folder of files.
2. **Verified research capsules.** Dataset + methodology + embeddings with cryptographic provenance. Peers fork with attribution proven by hash chain. Replaces opaque pre-print tarballs.
3. **Agent skills & prompt packs.** Prompts, tool definitions, and fine-tuning data distributed as verifiable `.cap` files. Any agent can load, verify, and adopt a skill.

## Design principles

- **One file, always.** If it needs two files to work, it's not a capsule.
- **Offline is the default.** Network is never required for anything core.
- **Simplicity over features.** The spec is one page. It will stay one page.
- **Path-dependent permanence.** Once a hash is referenced, it is forever a coordinate in the graph.
- **Permissionless distribution.** Hash is the address. Share by any channel.

## Roadmap

- [x] v1 spec (frozen)
- [x] Python CLI reference implementation
- [x] In-browser viewer (WebCrypto Ed25519 verification)
- [ ] JS / TypeScript reference library
- [ ] Rust reference library
- [ ] Composer Pro — macOS GUI with visual fork/compose graph
- [ ] Verified marketplace for paid capsules
- [ ] Team sync layer for private registries

## Contributing

The **spec is frozen at v1.** PRs that add new language implementations, harden the Python reference, improve docs, or add test capsules are very welcome. PRs that add fields to the manifest or change the byte layout will be closed — simplicity is the feature, not a limitation.

## License

MIT. The core CLI and the spec are **free forever.**
