"""Lab 10.2 - a hash-chained, tamper-evident audit log for AI events.

Each record stores: seq, ts, actor, event, details (hashes of prompts, not prompts), prev_hash,
and its own hash = sha256(prev_hash || canonical record). Every 50 records a CHECKPOINT is
signed with Ed25519 and (in production) shipped to storage the log writer cannot modify.
Attacks tried: edit a record, delete a middle record, reorder, truncate the tail, and rewrite
the whole chain from the point of edit. Truncation and full rewrite are only detectable
against an externally held checkpoint - the lab shows exactly where the guarantee ends.
"""
import hashlib
import json
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

GENESIS = "0" * 64


def h(prev, rec):
    return hashlib.sha256((prev + json.dumps(rec, sort_keys=True, separators=(",", ":"))).encode()).hexdigest()


class Log:
    def __init__(self, key):
        self.recs, self.checkpoints, self.key = [], [], key

    def append(self, actor, event, **details):
        prev = self.recs[-1]["hash"] if self.recs else GENESIS
        rec = dict(seq=len(self.recs), ts=1_766_000_000 + len(self.recs) * 7, actor=actor, event=event,
                   details=details, prev=prev)
        rec["hash"] = h(prev, {k: v for k, v in rec.items() if k != "hash"})
        self.recs.append(rec)
        if len(self.recs) % 50 == 0:
            msg = f"{rec['seq']}:{rec['hash']}".encode()
            self.checkpoints.append(dict(seq=rec["seq"], hash=rec["hash"], sig=self.key.sign(msg).hex()))


def verify(recs, checkpoints, pub):
    prev = GENESIS
    for i, r in enumerate(recs):
        if r["seq"] != i: return f"FAIL seq gap/reorder at index {i} (seq={r['seq']})"
        if r["prev"] != prev: return f"FAIL broken link at seq {i}"
        if h(prev, {k: v for k, v in r.items() if k != "hash"}) != r["hash"]: return f"FAIL hash mismatch at seq {i}"
        prev = r["hash"]
    for c in checkpoints:
        try:
            pub.verify(bytes.fromhex(c["sig"]), f"{c['seq']}:{c['hash']}".encode())
        except InvalidSignature:
            return f"FAIL checkpoint signature at seq {c['seq']}"
        if c["seq"] >= len(recs): return f"FAIL truncated: checkpoint at seq {c['seq']} but log ends at {len(recs)-1}"
        if recs[c["seq"]]["hash"] != c["hash"]: return f"FAIL checkpoint {c['seq']} does not match chain"
    return f"OK ({len(recs)} records, {len(checkpoints)} checkpoints)"


def build():
    key = Ed25519PrivateKey.generate()
    L = Log(key)
    events = ["prompt_received", "tool_call", "guardrail_block", "model_promoted", "policy_waiver", "output_sent"]
    for i in range(160):
        e = events[i % len(events)]
        L.append("gateway" if i % 3 else "release-bot", e,
                 prompt_sha=hashlib.sha256(f"p{i}".encode()).hexdigest()[:12], tenant=f"t{i % 5}", verdict="allow" if i % 7 else "deny")
    return L, key.public_key()


def clone(L):
    return [dict(r, details=dict(r["details"])) for r in L.recs]


if __name__ == "__main__":
    L, pub = build()
    print("clean:                    ", verify(L.recs, L.checkpoints, pub))

    r = clone(L); assert r[42]["details"]["verdict"] == "deny"; r[42]["details"]["verdict"] = "allow"
    print("edit one record (seq 42): ", verify(r, L.checkpoints, pub))

    r = clone(L); del r[60]
    print("delete record 60:         ", verify(r, L.checkpoints, pub))

    r = clone(L); r[70], r[71] = r[71], r[70]
    print("swap records 70,71:       ", verify(r, L.checkpoints, pub))

    r = clone(L)[:101]
    print("truncate tail, no anchor: ", verify(r, [], pub), "  <- undetectable alone")
    print("truncate tail, with ckpt: ", verify(r, L.checkpoints, pub))

    # attacker rewrites record 42 AND recomputes every later hash
    r = clone(L); r[42]["details"]["verdict"] = "allow"
    prev = r[41]["hash"]
    for x in r[42:]:
        x["prev"] = prev
        x["hash"] = h(prev, {k: v for k, v in x.items() if k != "hash"}); prev = x["hash"]
    print("full rewrite from 42, no anchor:", verify(r, [], pub), "  <- chain alone cannot catch this")
    print("full rewrite from 42, with ckpt:", verify(r, L.checkpoints, pub))
    print("\nlesson: the chain gives edit/delete/reorder detection; the externally held signed checkpoint gives")
    print("truncation and rewrite detection. Without storage the writer cannot reach, you have only the first.")
