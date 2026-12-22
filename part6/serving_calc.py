"""Lab 6.1 - serving arithmetic: weights, KV cache, concurrency, decode ceiling.

Everything here follows from a model's config.json and three hardware numbers
(memory, memory bandwidth, peak FLOPs). It is an upper-bound envelope, not a benchmark:
it ignores activations, fragmentation, scheduling overhead and kernel efficiency.
Usage: python serving_calc.py [--ctx 8192] [--mac-bw 150e9]
"""
import argparse

MODELS = {  # from the public config.json / model cards
    "llama-3.2-1b": dict(params=1.24e9, layers=16, kv_heads=8, head_dim=64),
    "llama-3.1-8b": dict(params=8.03e9, layers=32, kv_heads=8, head_dim=128),
    "llama-3.1-70b": dict(params=70.6e9, layers=80, kv_heads=8, head_dim=128),
}
PREC = {"bf16": 2.0, "int8": 1.0, "int4": 0.5}


def hw_table(mac_bw):
    return {  # per device; memory in bytes, bandwidth bytes/s, peak dense bf16 FLOP/s
        "H100-80GB": dict(mem=80e9, bw=3.35e12, flops=989e12),
        "Mac-24GB": dict(mem=16e9, bw=mac_bw, flops=20e12),  # ~16 GB usable for tensors
    }


def kv_bytes_per_token(m, kv_prec=2.0):
    return 2 * m["layers"] * m["kv_heads"] * m["head_dim"] * kv_prec  # K and V


def row(name, m, hwname, hw, n_dev, prec, ctx):
    w = m["params"] * PREC[prec]
    kv_tok = kv_bytes_per_token(m)
    mem = hw["mem"] * n_dev * 0.90  # keep 10% for activations / runtime
    if w > mem:
        return f"{name:<14}{hwname:<10}x{n_dev} {prec:<5}{w/1e9:7.1f}  {kv_tok/1e3:6.0f}  does not fit"
    seqs = int((mem - w) // (kv_tok * ctx))          # concurrent sequences at this context
    bw, fl = hw["bw"] * n_dev, hw["flops"] * n_dev
    b1 = bw / (w + kv_tok * ctx)                      # tokens/s, one sequence
    batch = max(seqs, 1)
    step_bytes = w + batch * kv_tok * ctx             # read weights once + every sequence's cache
    agg = min(batch * bw / step_bytes, fl / (2 * m["params"]))  # bandwidth- or compute-bound
    return (f"{name:<14}{hwname:<10}x{n_dev} {prec:<5}{w/1e9:7.1f}  {kv_tok/1e3:6.0f}  "
           f"{seqs:5d}  {b1:8.0f}  {agg:9.0f}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--ctx", type=int, default=8192)
    ap.add_argument("--mac-bw", type=float, default=150e9, help="assumed Mac memory bandwidth, B/s")
    a = ap.parse_args()
    hw = hw_table(a.mac_bw)
    print(f"context per sequence = {a.ctx} tokens; KV cache in bf16; 10% memory reserved")
    print(f"{'model':<14}{'hardware':<10}{'n':<3}{'prec':<5}{'weights':>7}  {'KB/tok':>6}  "
          f"{'seqs':>5}  {'tok/s@1':>8}  {'tok/s@max':>9}")
    cases = [
        ("llama-3.2-1b", "Mac-24GB", 1, "bf16"), ("llama-3.1-8b", "Mac-24GB", 1, "bf16"),
        ("llama-3.1-8b", "Mac-24GB", 1, "int4"), ("llama-3.1-8b", "H100-80GB", 1, "bf16"),
        ("llama-3.1-70b", "H100-80GB", 1, "bf16"), ("llama-3.1-70b", "H100-80GB", 2, "bf16"),
        ("llama-3.1-70b", "H100-80GB", 2, "int8"), ("llama-3.1-70b", "H100-80GB", 4, "bf16"),
    ]
    for name, h, n, p in cases:
        print(row(name, MODELS[name], h, hw[h], n, p, a.ctx))
    m = MODELS["llama-3.1-70b"]
    print("\none 128k-token conversation, llama-3.1-70b:",
          f"{kv_bytes_per_token(m) * 131072 / 1e9:.1f} GB of KV cache")
