"""Lab 10.1 - drift monitoring on synthetic LLM traffic with PSI.

Baseline: 20,000 requests. Four later windows of 5,000 each:
  W0 same distribution (control)
  W1 benign shift: a Hindi-language marketing campaign
  W2 attack campaign: long prompts, many URLs, special-token strings, more tool calls
  W3 model update: refusal rate drops, answers get longer
PSI = sum((a - e) * ln(a / e)) over bins; common rule of thumb: <0.1 stable, 0.1-0.25 watch,
>0.25 act. The rule of thumb is a convention, not a law. Traffic is synthetic.
A single drifted feature is a question, not a verdict: the table also prints which features
moved together, which is what separates W1 from W2.
"""
import math
import random

rng = random.Random(3)
LEN_BINS = [0, 40, 80, 160, 320, 640, 1280, 1e9]


def window(n, lang=(0.80, 0.12, 0.08), url=0.03, special=0.0005, tool=0.18, refuse=0.03, plen_mu=4.6, alen_mu=5.3):
    rows = []
    for _ in range(n):
        lang_i = rng.choices((0, 1, 2), lang)[0]                 # en, hi, ta
        plen = rng.lognormvariate(plen_mu + (0.15 if lang_i else 0), 0.7)
        rows.append(dict(lang=lang_i, plen=plen, url=rng.random() < url, special=rng.random() < special,
                         tool=rng.random() < tool, refuse=rng.random() < refuse,
                         alen=rng.lognormvariate(alen_mu, 0.6)))
    return rows


def hist(vals, bins):
    c = [0] * (len(bins) - 1)
    for v in vals:
        for i in range(len(bins) - 1):
            if bins[i] <= v < bins[i + 1]:
                c[i] += 1; break
    t = sum(c)
    return [max(x / t, 1e-4) for x in c]


def psi(e, a):
    return sum((ai - ei) * math.log(ai / ei) for ei, ai in zip(e, a))


def feature_dists(rows, ref=None):
    return {
        "language": hist([r["lang"] for r in rows], [0, 1, 2, 3]),
        "prompt_len": hist([r["plen"] for r in rows], LEN_BINS),
        "has_url": hist([int(r["url"]) for r in rows], [0, 1, 2]),
        "special_str": hist([int(r["special"]) for r in rows], [0, 1, 2]),
        "tool_call": hist([int(r["tool"]) for r in rows], [0, 1, 2]),
        "refusal": hist([int(r["refuse"]) for r in rows], [0, 1, 2]),
        "answer_len": hist([r["alen"] for r in rows], LEN_BINS),
    }


def level(x):
    return "ACT  " if x > 0.25 else ("watch" if x > 0.10 else "ok   ")


if __name__ == "__main__":
    base = feature_dists(window(20000))
    wins = {
        "W0 control": window(5000),
        "W1 Hindi campaign": window(5000, lang=(0.35, 0.55, 0.10)),
        "W2 attack campaign": window(5000, plen_mu=5.6, url=0.22, special=0.03, tool=0.34),
        "W3 model update": window(5000, refuse=0.007, alen_mu=5.9),
    }
    names = list(base)
    print(f"{'window':<20}" + "".join(f"{n:>13}" for n in names))
    summary = {}
    for w, rows in wins.items():
        d = feature_dists(rows)
        p = {n: psi(base[n], d[n]) for n in names}
        summary[w] = p
        print(f"{w:<20}" + "".join(f"{p[n]:>8.3f} {level(p[n])[0]:>4}" for n in names))
    print("\nlegend: o = ok (<0.10)  w = watch  A = act (>0.25)")
    print("\nfeatures above 0.25 per window:")
    for w, p in summary.items():
        print(f"  {w:<20}", [n for n in names if p[n] > 0.25] or "-")

    # PSI is weak on rare binary rates; add a two-proportion z-test against the baseline
    bw = window(20000)
    def rate(rows, k): return sum(r[k] for r in rows) / len(rows)
    print("\nrate features: baseline vs window, with two-proportion z (|z|>4 flagged)")
    print(f"{'window':<20}{'feature':<10}{'base':>8}{'window':>8}{'z':>8}")
    for w, rows in wins.items():
        for k in ("url", "special", "tool", "refuse"):
            p0, p1 = rate(bw, k), rate(rows, k)
            pp = (p0 * len(bw) + p1 * len(rows)) / (len(bw) + len(rows))
            z = (p1 - p0) / math.sqrt(pp * (1 - pp) * (1 / len(bw) + 1 / len(rows)))
            if abs(z) > 4 or w == "W3 model update":
                print(f"{w:<20}{k:<10}{p0:>8.4f}{p1:>8.4f}{z:>8.1f}{'  <- flagged' if abs(z) > 4 else ''}")
    print("\nreading the pattern: W1 moves language only (benign campaign). W2 moves prompt length, URL share,")
    print("special-token strings and tool calls together (looks like an attack). W3 moves answer length and the")
    print("refusal RATE while the user-side features stay flat (the model changed). PSI alone missed the refusal")
    print("drop (PSI below 0.10); the rate test caught it.")
