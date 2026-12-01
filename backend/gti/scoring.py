"""Transparent threat scoring.

Evidence is a (source, category) pair, e.g. "Feodo Tracker" or "Remote sensors: downloaded malware to a honeypot".
Each has a fixed weight (0-100) describing how strong a signal it is (see feeds.FEEDS, feeds.OBSERVED_WEIGHTS and
docs/SCORING.md). For one IP the weights are combined with a noisy-OR (independent corroboration raises the score
but never exceeds 100):

    base  = 1 - prod(1 - w_i/100)
    score = round(100 * base * recency)      recency: <=2d 1.0, <=7d 0.9, <=30d 0.75, else 0.6

Two corrections keep the number honest:
  * Repeat bonus: something observed directly many times is stronger than once. +5 per doubling of the hit count,
    at most +15 (a weight never exceeds 99 from this).
  * Correlated evidence: sources that mostly repeat each other (the blocklists built from overlapping attacker
    reports; several categories seen by the same sensor) form a *group*. Inside a group only the strongest item counts
    in full; every other item counts at CORRELATED_FACTOR (25%), so three overlapping lists are not three confirmations.

Confidence reflects corroboration, not severity: the number of independent groups.
    high = >=3, medium = 2, low = 1.

A score is an indicator reputation, NOT proof that the IP attacked anything.
"""
import math
import time

RECENCY = [(2 * 86400, 1.0), (7 * 86400, 0.9), (30 * 86400, 0.75)]
OLD = 0.6
UNKNOWN_SOURCE_WEIGHT = 30
REPEAT_BONUS_PER_DOUBLING = 5
REPEAT_BONUS_MAX = 15
WEIGHT_CAP_WITH_BONUS = 99
CORRELATED_FACTOR = 0.25


def recency_factor(last_seen, now=None):
    age = (now or time.time()) - last_seen
    for limit, f in RECENCY:
        if age <= limit:
            return f
    return OLD


def repeat_bonus(hits):
    """+5 per doubling of the observed hit count (2 hits +5, 4 +10, 8 or more +15)."""
    if not hits or hits < 2:
        return 0
    return min(REPEAT_BONUS_MAX, int(round(REPEAT_BONUS_PER_DOUBLING * math.log2(hits))))


def evidence_key(source, category, weights):
    """Category-specific weight ("source:category") when one is defined, otherwise the source's own weight."""
    k = f"{source}:{category}" if category else None
    return k if k in weights else source


def score_ip(rows, weights, now=None, groups=None):
    """rows: iterable of (source, last_seen) or (source, last_seen, category, hits). `hits` only for directly
    observed evidence (None for third-party listings). groups: {source: group name} for correlated sources
    (a source not listed is its own group). Returns dict with score, confidence, breakdown."""
    groups = groups or {}
    best = {}
    for r in rows:
        src, last_seen = r[0], r[1]
        cat = r[2] if len(r) > 2 else None
        hits = r[3] if len(r) > 3 else None
        key = evidence_key(src, cat, weights)
        e = best.get(key)
        if e is None:
            best[key] = {"source": src, "category": cat, "last_seen": last_seen, "hits": hits}
        else:
            e["last_seen"] = max(e["last_seen"], last_seen)
            e["hits"] = max(e["hits"] or 0, hits or 0) or None
    if not best:
        return {"score": 0, "confidence": "none", "independent": 0, "recency_factor": 0, "breakdown": []}
    items = []
    for key, e in best.items():
        base = weights.get(key, UNKNOWN_SOURCE_WEIGHT)
        bonus = repeat_bonus(e["hits"])
        w = max(base, min(WEIGHT_CAP_WITH_BONUS, base + bonus))
        items.append({**e, "key": key, "base_weight": base, "bonus": w - base, "w": w,
                      "group": groups.get(e["source"], e["source"])})
    by_group = {}
    for it in items:
        by_group.setdefault(it["group"], []).append(it)
    prod, newest, breakdown = 1.0, 0, []
    for g in sorted(by_group):
        members = sorted(by_group[g], key=lambda x: (-x["w"], x["key"]))
        for rank, it in enumerate(members):
            eff = it["w"] * (1.0 if rank == 0 else CORRELATED_FACTOR)
            prod *= 1 - eff / 100.0
            newest = max(newest, it["last_seen"])
            breakdown.append({"source": it["source"], "category": it["category"], "weight": int(round(eff)),
                              "base_weight": it["base_weight"], "bonus": it["bonus"], "hits": it["hits"],
                              "group": g, "counted_at": "full" if rank == 0 else f"{int(CORRELATED_FACTOR * 100)}%",
                              "last_seen": it["last_seen"]})
    base = 1 - prod
    rec = recency_factor(newest, now)
    n = len(by_group)
    return {
        "score": int(round(100 * base * rec)),
        "confidence": "high" if n >= 3 else "medium" if n == 2 else "low",
        "independent": n,
        "recency_factor": rec,
        "breakdown": breakdown,
    }
