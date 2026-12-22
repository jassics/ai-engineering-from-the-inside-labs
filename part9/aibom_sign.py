"""Lab 9.1 - an AI-BOM (CycloneDX-style ML-BOM) with a signed file manifest, and four tampers.

Builds a toy model directory, hashes every file (sha256), derives a manifest root digest,
signs it with Ed25519 (cryptography library), emits a CycloneDX-style JSON component of type
"machine-learning-model", and verifies. Then it tampers and shows what verification says.
Scope: this is the idea behind OpenSSF model-signing, reduced to ~100 lines. It does not use
Sigstore, a transparency log or the real tool; field names follow CycloneDX loosely and the
output is NOT validated against the schema.
A pickle scanner is included: it lists opcodes with pickletools and never loads the file.
"""
import hashlib
import json
import os
import pickletools
import random
import shutil
import tempfile
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def manifest(root):
    files = {}
    for dp, _, fs in os.walk(root):
        for f in sorted(fs):
            p = os.path.join(dp, f)
            files[os.path.relpath(p, root)] = sha(p)
    canon = json.dumps(files, sort_keys=True, separators=(",", ":")).encode()
    return files, hashlib.sha256(canon).hexdigest()


def scan_pickle(path):
    risky = []
    with open(path, "rb") as f:
        data = f.read()
    for op, arg, _ in pickletools.genops(data):
        if op.name in ("GLOBAL", "STACK_GLOBAL", "REDUCE", "INST", "OBJ", "NEWOBJ"):
            risky.append(op.name + (f" {arg}" if arg else ""))
    return risky


def make_model(root, seed=1):
    rng = random.Random(seed)
    os.makedirs(root, exist_ok=True)
    with open(f"{root}/model.safetensors", "wb") as f:
        f.write(bytes(rng.randrange(256) for _ in range(300_000)))
    json.dump({"hidden": 2048, "layers": 16}, open(f"{root}/config.json", "w"))
    json.dump({"vocab": ["a", "b"]}, open(f"{root}/tokenizer.json", "w"))
    open(f"{root}/LICENSE", "w").write("Example licence text\n")


def bom(name, version, files, root_digest, signer_pub):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": [{
                "type": "machine-learning-model", "name": name, "version": version,
                "hashes": [{"alg": "SHA-256", "content": root_digest}],
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "modelCard": {"modelParameters": {"architectureFamily": "decoder-only transformer",
                                                  "task": "text-generation"},
                              "considerations": {"useCases": ["customer support drafting"]}},
                "properties": [{"name": "files", "value": json.dumps(files, sort_keys=True)},
                               {"name": "signer.ed25519.pub", "value": signer_pub},
                               {"name": "training.data.ref", "value": "internal://datasets/support-v7 (hash pinned)"}]}]}


def verify(root, doc, sig_hex, pub):
    comp = doc["components"][0]
    pinned = json.loads(next(p["value"] for p in comp["properties"] if p["name"] == "files"))
    files, rd = manifest(root)
    problems = []
    if rd != comp["hashes"][0]["content"]:
        for k in sorted(set(pinned) | set(files)):
            if k not in files: problems.append(f"missing file {k}")
            elif k not in pinned: problems.append(f"unexpected file {k}")
            elif files[k] != pinned[k]: problems.append(f"digest mismatch {k}")
    try:
        pub.verify(bytes.fromhex(sig_hex), comp["hashes"][0]["content"].encode())
        sig = "signature valid over pinned root"
    except InvalidSignature:
        sig = "SIGNATURE INVALID"
    return problems, sig


if __name__ == "__main__":
    tmp = tempfile.mkdtemp()
    root = f"{tmp}/support-llm-v7"
    make_model(root)
    files, rd = manifest(root)
    key = Ed25519PrivateKey.generate()
    pub = key.public_key()
    pubhex = pub.public_bytes_raw().hex()
    sig = key.sign(rd.encode()).hex()
    doc = bom("support-llm", "7.0.0", files, rd, pubhex)
    print("files:", {k: v[:12] for k, v in files.items()})
    print("root digest:", rd[:16], "| signature:", sig[:16], "... (", len(sig) // 2, "bytes )")
    print("BOM bytes:", len(json.dumps(doc)))
    print("\nclean verify      :", verify(root, doc, sig, pub))

    def trial(name, fn):
        d = f"{tmp}/t_{name}"
        shutil.copytree(root, d)
        fn(d)
        print(f"{name:<18}:", verify(d, doc, sig, pub))

    def flip(d):
        b = bytearray(open(f"{d}/model.safetensors", "rb").read()); b[150_000] ^= 1
        open(f"{d}/model.safetensors", "wb").write(bytes(b))
    trial("one bit flipped", flip)
    trial("tokenizer swapped", lambda d: json.dump({"vocab": ["a", "b", "c"]}, open(f"{d}/tokenizer.json", "w")))
    trial("extra file added", lambda d: open(f"{d}/extra_loader.py", "w").write("print('hi')\n"))
    trial("file removed", lambda d: os.remove(f"{d}/LICENSE"))
    # re-signed by an attacker with their own key: verifies against THEIR key, not ours
    atk = Ed25519PrivateKey.generate()
    d = f"{tmp}/t_resign"; shutil.copytree(root, d); flip(d)
    f2, rd2 = manifest(d)
    doc2 = bom("support-llm", "7.0.0", f2, rd2, atk.public_key().public_bytes_raw().hex())
    sig2 = atk.sign(rd2.encode()).hex()
    print("attacker re-sign   : verified with attacker's own key ->", verify(d, doc2, sig2, atk.public_key()))
    print("                     verified with OUR pinned key     ->", verify(d, doc2, sig2, pub)[1])

    # pickle scanner on a fixture that is never loaded
    fx = f"{tmp}/legacy_weights.pkl"
    open(fx, "wb").write(b"cposix\nsystem\n(S'true'\ntR.")
    print("\npickle scan (opcode listing only, never loaded):", scan_pickle(fx))
    print("safetensors has no code path to scan; it is data-only by design.")
    shutil.rmtree(tmp)
