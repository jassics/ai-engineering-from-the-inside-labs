"""Lab 6.3 - spotting model extraction in API traffic (synthetic traffic).

One day of traffic: 300 ordinary keys (100 organisations x 3 keys), one noisy extractor (1 key),
and one "slow" extractor that spreads the same sweep over 40 keys of a single organisation,
each key sending ordinary-looking volume and no logprob requests.
Per-key features: log10 requests, distinct-prompt ratio, share asking for logprobs,
distinct logit_bias settings, topic coverage (distinct topics / requests).
Score = mean of per-feature robust z-scores (one-sided, scale floored so a nearly constant
feature cannot dominate). Then the same score computed on pooled organisation traffic.
All traffic is synthetic; thresholds here are for illustration, not for production.
"""
import math
import random
import statistics

rng = random.Random(11)
TOPICS = 400
FLOOR = dict(lrq=0.15, uniq=0.05, lp=0.03, bias=1.0, cov=0.05)   # minimum scale per feature
THR = 5.0


def topics_normal(n):   # a few topics dominate (Zipf-like)
    return [min(TOPICS - 1, int(rng.paretovariate(1.3)) - 1) for _ in range(n)]


def topics_sweep(n):    # systematic coverage of the whole topic space
    return [rng.randrange(TOPICS) for _ in range(n)]


def key_day(kind, org):
    if kind == "normal":
        n = max(5, int(rng.gauss(60, 25))); tp = topics_normal(n)
        uniq = 0.35 + rng.random() * 0.2
        lp = 0.1 * rng.random() if rng.random() < 0.1 else 0.0
        bias = 1 if rng.random() < 0.05 else 0
    elif kind == "noisy":
        n = 6000; tp = topics_sweep(n); uniq, lp, bias = 0.99, 0.90, 40
    else:               # slow: ordinary volume, no logprobs, but a sweep of topics and unique prompts
        n = max(10, int(rng.gauss(40, 10))); tp = topics_sweep(n); uniq, lp, bias = 0.97, 0.0, 0
    return dict(kind=kind, org=org, n=n, uniq=uniq, lp=lp, bias=bias, topics=tp)


def features(n, uniq, lp, bias, topics):
    return dict(lrq=math.log10(n), uniq=uniq, lp=lp, bias=bias,
                cov=len(set(topics)) / min(n, TOPICS))


def fit(ref, cols):
    stats = {}
    for c in cols:
        xs = [r[c] for r in ref]
        med = statistics.median(xs)
        mad = 1.4826 * statistics.median(abs(x - med) for x in xs)
        stats[c] = (med, max(mad, FLOOR[c]))
    return stats


def score(f, stats):
    zs = [max(0.0, (f[c] - m) / s) for c, (m, s) in stats.items()]
    return min(sum(zs) / len(zs), 99.0)


if __name__ == "__main__":
    keys = [key_day("normal", f"org{i // 3}") for i in range(300)]
    keys += [key_day("noisy", "orgX") for _ in range(1)]
    keys += [key_day("slow", "orgY") for _ in range(40)]
    kf = [features(k["n"], k["uniq"], k["lp"], k["bias"], k["topics"]) for k in keys]
    cols = ("lrq", "uniq", "lp", "bias", "cov")
    st = fit([f for f, k in zip(kf, keys) if k["kind"] == "normal"], cols)
    ks = [score(f, st) for f in kf]
    print(f"per-key scoring, threshold {THR}")
    for kind in ("normal", "noisy", "slow"):
        idx = [i for i, k in enumerate(keys) if k["kind"] == kind]
        print(f"  {kind:<7} keys={len(idx):3d}  flagged={sum(ks[i] >= THR for i in idx):3d}"
              f"  median score={statistics.median(ks[i] for i in idx):5.1f}")

    # pool by organisation
    orgs = {}
    for k in keys:
        o = orgs.setdefault(k["org"], dict(kind=k["kind"], n=0, u=0.0, lp=0.0, bias=0, tp=[]))
        o["n"] += k["n"]; o["u"] += k["uniq"] * k["n"]; o["lp"] += k["lp"] * k["n"]
        o["bias"] += k["bias"]; o["tp"] += k["topics"]
    of = {name: features(o["n"], o["u"] / o["n"], o["lp"] / o["n"], o["bias"], o["tp"])
          for name, o in orgs.items()}
    ocols = ("uniq", "lp", "cov")      # size-free features only: org sizes differ by 13x
    ost = fit([of[n] for n, o in orgs.items() if o["kind"] == "normal"], ocols)
    os_ = {n: score(of[n], ost) for n in orgs}
    print("\nper-organisation scoring on pooled traffic (size-free features)")
    for kind in ("normal", "noisy", "slow"):
        names = [n for n, o in orgs.items() if o["kind"] == kind]
        print(f"  {kind:<7} orgs={len(names):3d}  flagged={sum(os_[n] >= THR for n in names):3d}")
    top = sorted(os_.items(), key=lambda kv: -kv[1])[:3]
    print("highest organisation scores:", ", ".join(f"{n}={v:.1f}" for n, v in top))
    y = of["orgY"]
    print(f"orgY pooled: {orgs['orgY']['n']} requests, topic coverage {y['cov']:.2f}, "
          f"normal median coverage {ost['cov'][0]:.2f}")
