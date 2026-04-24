#!/usr/bin/env python3
# cap.py — PermaCapsule core (single-file reference implementation)
# MIT License. Zero network required. Python 3.10+.
# Deps: cryptography (required), requests (only for `cap query`).

import json, hashlib, os, sys, struct, argparse
from pathlib import Path
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization as ser

MAGIC = b"CAPSULE\x00"
VERSION = 1
KEY_DIR = Path.home() / ".cap"
PRIV = KEY_DIR / "id.key"
PUB = KEY_DIR / "id.pub"


def sha(b: bytes) -> str:
    return "sha256:" + hashlib.sha256(b).hexdigest()


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def merkle(pairs):
    if not pairs:
        return "sha256:" + "0" * 64
    leaves = [hashlib.sha256(f"{n}\0{h}".encode()).digest() for n, h in sorted(pairs)]
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [hashlib.sha256(a + b).digest() for a, b in zip(leaves[::2], leaves[1::2])]
    return "sha256:" + leaves[0].hex()


class Capsule:
    def __init__(self, manifest=None, sections=None):
        self.m = manifest or {}
        self.s = sections or {}

    @classmethod
    def load(cls, path):
        b = Path(path).read_bytes()
        if b[:8] != MAGIC:
            raise ValueError("bad magic — not a .cap file")
        ver = struct.unpack("<H", b[8:10])[0]
        if ver != VERSION:
            raise ValueError(f"unsupported capsule version: {ver}")
        mlen = struct.unpack("<I", b[10:14])[0]
        m = json.loads(b[14 : 14 + mlen])
        off = 14 + mlen
        secs = {}
        while off < len(b):
            nl = struct.unpack("<H", b[off : off + 2])[0]
            off += 2
            name = b[off : off + nl].decode()
            off += nl
            dl = struct.unpack("<Q", b[off : off + 8])[0]
            off += 8
            secs[name] = b[off : off + dl]
            off += dl
        return cls(m, secs)

    def save(self, path):
        parts = [MAGIC, struct.pack("<H", VERSION)]
        mb = canon(self.m)
        parts += [struct.pack("<I", len(mb)), mb]
        for name, data in self.s.items():
            nb = name.encode()
            parts += [
                struct.pack("<H", len(nb)),
                nb,
                struct.pack("<Q", len(data)),
                data,
            ]
        Path(path).write_bytes(b"".join(parts))

    def compute_root(self):
        return merkle([(n, sha(d)) for n, d in self.s.items()])

    def sign(self, priv: ed25519.Ed25519PrivateKey):
        self.m["sections"] = [
            {"name": n, "hash": sha(d), "size": len(d)} for n, d in self.s.items()
        ]
        self.m["merkle_root"] = self.compute_root()
        unsigned = {k: v for k, v in self.m.items() if k not in ("signature", "id")}
        sig = priv.sign(canon(unsigned))
        self.m["signature"] = "ed25519:" + sig.hex()
        self.m["id"] = sha(canon(unsigned))

    def verify(self):
        for s in self.m["sections"]:
            if s["name"] not in self.s:
                raise ValueError(f"missing section: {s['name']}")
            if sha(self.s[s["name"]]) != s["hash"]:
                raise ValueError(f"section hash mismatch: {s['name']}")
        if self.compute_root() != self.m["merkle_root"]:
            raise ValueError("merkle root mismatch")
        pub_hex = self.m["author_pub"].split(":", 1)[1]
        pub = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        sig = bytes.fromhex(self.m["signature"].split(":", 1)[1])
        unsigned = {k: v for k, v in self.m.items() if k not in ("signature", "id")}
        pub.verify(sig, canon(unsigned))
        if sha(canon(unsigned)) != self.m["id"]:
            raise ValueError("id mismatch")
        return True


def keygen():
    KEY_DIR.mkdir(exist_ok=True)
    priv = ed25519.Ed25519PrivateKey.generate()
    PRIV.write_bytes(
        priv.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
    )
    PUB.write_bytes(priv.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw))
    PRIV.chmod(0o600)
    print(f"pub = ed25519:{PUB.read_bytes().hex()}")


def load_priv():
    return ed25519.Ed25519PrivateKey.from_private_bytes(PRIV.read_bytes())


def pub_hex():
    return PUB.read_bytes().hex()


def cmd_init(args):
    wd = Path(args.title.replace(" ", "_"))
    wd.mkdir(exist_ok=True)
    (wd / "main.md").write_text(f"# {args.title}\n\n")
    (wd / "manifest.json").write_text(
        json.dumps({"title": args.title, "tags": [], "parents": []}, indent=2)
    )
    print(wd)


def cmd_seal(args):
    wd = Path(".")
    meta = json.loads((wd / "manifest.json").read_text())
    sections = {}
    for p in sorted(wd.iterdir()):
        if p.name == "manifest.json" or p.name.startswith(".") or p.suffix == ".cap":
            continue
        if p.is_file():
            sections[p.name] = p.read_bytes()
    m = {
        "title": meta["title"],
        "author_pub": "ed25519:" + pub_hex(),
        "created": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "parents": meta.get("parents", []),
        "tags": meta.get("tags", []),
        "lindy_depth": meta.get("lindy_depth", 0),
    }
    c = Capsule(m, sections)
    c.sign(load_priv())
    out = args.output or f"{meta['title'].replace(' ', '_')}.cap"
    c.save(out)
    print(out, c.m["id"])


def cmd_verify(args):
    Capsule.load(args.file).verify()
    print("OK")


def cmd_inspect(args):
    c = Capsule.load(args.file)
    print(json.dumps(c.m, indent=2))
    for n, d in c.s.items():
        print(f"  section {n}  {len(d)}B")


def cmd_fork(args):
    parent = Capsule.load(args.file)
    parent.verify()
    m = {
        "title": parent.m["title"] + " (fork)",
        "author_pub": "ed25519:" + pub_hex(),
        "created": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "parents": [parent.m["id"]],
        "tags": parent.m.get("tags", []),
        "lindy_depth": parent.m.get("lindy_depth", 0) + 1,
    }
    c = Capsule(m, dict(parent.s))
    c.sign(load_priv())
    out = args.output or parent.m["title"].replace(" ", "_") + "_fork.cap"
    c.save(out)
    print(out, c.m["id"])


def cmd_compose(args):
    parents = [Capsule.load(p) for p in args.files]
    for p in parents:
        p.verify()
    merged = {}
    for p in parents:
        for n, d in p.s.items():
            key = n if n not in merged else f"{p.m['id'][7:15]}_{n}"
            merged[key] = d
    m = {
        "title": "composed:" + "+".join(p.m["title"] for p in parents),
        "author_pub": "ed25519:" + pub_hex(),
        "created": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "parents": [p.m["id"] for p in parents],
        "tags": sorted({t for p in parents for t in p.m.get("tags", [])}),
        "lindy_depth": max(p.m.get("lindy_depth", 0) for p in parents) + 1,
    }
    c = Capsule(m, merged)
    c.sign(load_priv())
    out = args.output or "composed.cap"
    c.save(out)
    print(out, c.m["id"])


def cmd_query(args):
    import requests

    c = Capsule.load(args.file)
    c.verify()
    ctx = "\n\n".join(
        f"## {n}\n{d.decode('utf-8', 'ignore')}"
        for n, d in c.s.items()
        if n.endswith((".md", ".txt", ".json"))
    )
    prompt = (
        "Answer using ONLY the capsule content below. "
        "If the answer is not present, say so.\n\n"
        f"{ctx}\n\nQ: {args.question}\nA:"
    )
    r = requests.post(
        "http://localhost:11434/api/generate",
        json={"model": args.model, "prompt": prompt, "stream": False},
        timeout=120,
    )
    print(r.json().get("response", "").strip())


def cmd_export(args):
    c = Capsule.load(args.file)
    c.verify()
    if args.format == "json":
        print(json.dumps({"manifest": c.m, "sections": list(c.s.keys())}, indent=2))
    else:
        print(f"# {c.m['title']}\n")
        print(f"_id: {c.m['id']}_\n")
        for n, d in c.s.items():
            if n.endswith((".md", ".txt")):
                print(f"\n---\n## {n}\n\n{d.decode('utf-8', 'ignore')}")


def main():
    ap = argparse.ArgumentParser(prog="cap", description="PermaCapsule — portable, verifiable AI memory.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen")
    p = sub.add_parser("init");    p.add_argument("title")
    p = sub.add_parser("seal");    p.add_argument("-o", "--output")
    p = sub.add_parser("verify");  p.add_argument("file")
    p = sub.add_parser("inspect"); p.add_argument("file")
    p = sub.add_parser("fork");    p.add_argument("file"); p.add_argument("-o", "--output")
    p = sub.add_parser("compose"); p.add_argument("files", nargs="+"); p.add_argument("-o", "--output")
    p = sub.add_parser("query");   p.add_argument("file"); p.add_argument("question"); p.add_argument("--model", default="llama3.2")
    p = sub.add_parser("export");  p.add_argument("file"); p.add_argument("--format", choices=["md", "json"], default="md")
    a = ap.parse_args()
    dispatch = {
        "keygen": lambda _a: keygen(),
        "init": cmd_init,
        "seal": cmd_seal,
        "verify": cmd_verify,
        "inspect": cmd_inspect,
        "fork": cmd_fork,
        "compose": cmd_compose,
        "query": cmd_query,
        "export": cmd_export,
    }
    dispatch[a.cmd](a)


if __name__ == "__main__":
    main()
