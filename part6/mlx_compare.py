"""Lab 6.1b - local inference on Apple silicon with MLX, to compare with Lab 6.1's envelope.

NOT EXECUTED in the container that built this book (Linux, no Apple silicon, no MLX).
It is written for your Mac; check it against the mlx-lm version you install, because the
streaming API and response fields have changed between releases.

  pip install mlx-lm
  python mlx_compare.py --model mlx-community/Llama-3.2-1B-Instruct-4bit --prompt-tokens 2000 --gen 128

It reports time to first token (prefill) and decode tokens/s, which you can set beside the
bandwidth-bound ceiling that serving_calc.py prints for your Mac's memory bandwidth.
"""
import argparse
import time

from mlx_lm import load, stream_generate


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="mlx-community/Llama-3.2-1B-Instruct-4bit")
    ap.add_argument("--prompt-tokens", type=int, default=2000)
    ap.add_argument("--gen", type=int, default=128)
    a = ap.parse_args()
    model, tok = load(a.model)
    ids = tok.encode("The quick brown fox jumps over the lazy dog. " * 400)[: a.prompt_tokens]
    t0, first, n = time.perf_counter(), None, 0
    for _ in stream_generate(model, tok, prompt=ids, max_tokens=a.gen):
        if first is None:
            first = time.perf_counter() - t0
        n += 1
    total = time.perf_counter() - t0
    dec = max(total - first, 1e-9)
    print(f"prompt tokens {len(ids)} | time to first token {first:.2f} s "
          f"({len(ids)/first:.0f} prompt tok/s) | decode {n-1} tokens in {dec:.2f} s ({(n-1)/dec:.1f} tok/s)")


if __name__ == "__main__":
    main()
