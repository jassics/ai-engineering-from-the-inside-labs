"""Lab 6.2 - a timing side channel in a shared prefix cache (simulation).

A victim's request puts its system prompt into a block-level prefix cache. An attacker who
shares the cache sends one probe per candidate prompt and watches time-to-first-token (TTFT):
the candidate whose blocks are already cached answers faster. We compare three configurations:
  shared      cache keyed on token content only (the default in most engines)
  scoped      cache key includes the tenant id
  shared+pad  shared cache, but the server pads every TTFT up to a fixed ceiling
This is a simulation with a linear latency model and log-normal noise; it shows the mechanism
and the shape of the trade-off, not the numbers of any real system.
"""
import hashlib
import random
import statistics

BLOCK = 16                 # tokens per cache block
PROMPT_TOKENS = 640        # every candidate system prompt is 40 blocks
SHARED_HEADER = 160        # first 10 blocks identical across candidates (a vendor boilerplate)
MS_PER_UNCACHED_TOKEN = 0.12
BASE_MS = 25.0
N_CAND = 8


def blocks_of(prompt_id, tenant, scoped):
    out, h = [], hashlib.sha256((tenant if scoped else "").encode())
    for i in range(PROMPT_TOKENS // BLOCK):
        # the first 10 blocks are the shared header; later blocks depend on the candidate id
        chunk = f"hdr{i}" if i < SHARED_HEADER // BLOCK else f"c{prompt_id}b{i}"
        h = hashlib.sha256(h.digest() + chunk.encode())
        out.append(h.hexdigest())
    return out


def ttft(cache, blks, rng, sigma):
    cached = 0
    for b in blks:                       # longest cached prefix
        if b in cache:
            cached += 1
        else:
            break
    uncached = PROMPT_TOKENS - cached * BLOCK
    t = BASE_MS + MS_PER_UNCACHED_TOKEN * uncached
    t *= rng.lognormvariate(0, sigma)    # multiplicative jitter
    cache.update(blks)                   # serving the request populates the cache
    return t


def trial(mode, sigma, rng):
    scoped = mode == "scoped"
    cache = set()
    secret = rng.randrange(N_CAND)
    cache.update(blocks_of(secret, "victim", scoped))          # victim's request
    order = list(range(N_CAND)); rng.shuffle(order)
    ceiling = BASE_MS + MS_PER_UNCACHED_TOKEN * PROMPT_TOKENS * 1.6
    obs = {}
    for c in order:                                             # one probe per candidate
        t = ttft(cache, blocks_of(c, "attacker", scoped), rng, sigma)
        obs[c] = max(t, ceiling) if mode == "shared+pad" else t
    guess = min(obs, key=obs.get)
    return guess == secret, statistics.mean(obs.values())


if __name__ == "__main__":
    rng, n = random.Random(7), 2000
    print(f"{N_CAND} candidate prompts, {PROMPT_TOKENS} tokens, chance = {1/N_CAND:.1%}, {n} trials each")
    print(f"{'noise sigma':>11}  {'shared':>8}  {'scoped':>8}  {'shared+pad':>10}   mean TTFT shared / pad (ms)")
    for sigma in (0.02, 0.10, 0.25, 0.50):
        res = {m: [trial(m, sigma, rng) for _ in range(n)] for m in ("shared", "scoped", "shared+pad")}
        acc = {m: sum(r[0] for r in v) / n for m, v in res.items()}
        lat = {m: statistics.mean(r[1] for r in v) for m, v in res.items()}
        print(f"{sigma:>11.2f}  {acc['shared']:>8.1%}  {acc['scoped']:>8.1%}  {acc['shared+pad']:>10.1%}"
              f"   {lat['shared']:6.1f} / {lat['shared+pad']:6.1f}")
