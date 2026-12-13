# Threat score and confidence

Implemented in `backend/gti/scoring.py` (weights in `backend/gti/feeds.py`); covered by
`backend/tests/test_parsers_scoring.py` and `backend/tests/test_remote_sensors.py`.

Evidence is a **source** (and, for sensors, a **category**). Each has a fixed weight: how strong a signal it is.

| Evidence | Weight |
|---|---|
| Feodo Tracker (confirmed botnet C2) | 90 |
| AbuseIPDB | 65 |
| Emerging Threats compromised | 60 |
| CINS Army | 55 |
| blocklist.de | 50 |
| DShield (top attackers; includes some research scanners) | 45 |
| abuse.ch ThreatFox (C2 and payload servers, confidence 50%+) | 75 |
| abuse.ch URLhaus (malware download sites, not seen offline) | 70 |

CISA KEV has weight 0: it lists vulnerabilities, not IPs, so it never changes a score.

What your own sensors saw (local sensor and remote sensors/honeypots) is weighted by the kind of evidence:

| Sensor category | Weight | Why |
|---|---|---|
| Downloaded malware to a honeypot | 95 | it fetched or uploaded a file after breaking in |
| Ran commands on a honeypot | 90 | the step after breaking in |
| Logged in to a honeypot | 80 | a login was accepted |
| Took the bait of your AI-agent decoy | 85 | it obeyed an instruction only an AI agent acts on, on a host nobody legitimate visits |
| Tried to tunnel through a honeypot | 75 | abusing it as a proxy |
| SSH or Telnet brute force | 60 | a completed connection, so the source address is real |
| Request matching a known exploit (CVE) on your web server | 80 | clear intent: it targets a specific vulnerability |
| Generic web attack (injection, traversal) | 55 | an attack pattern, but also what some scanners send |
| Firewall block | 40 | a single blocked packet can come from a **spoofed** source address |

For one IP the evidence is combined with a noisy-OR, then scaled by recency of the newest evidence:

```
base  = 1 - Π (1 - weight_i / 100)
score = round(100 × base × recency)
recency = 1.0 if seen ≤ 2 days ago, 0.9 ≤ 7 days, 0.75 ≤ 30 days, else 0.6
```

Two corrections keep the number honest:

**Repeat bonus.** Evidence the sensors observed themselves counts for more when it repeats: **+5 per doubling of the
hit count, at most +15** (2 hits +5, 4 hits +10, 8 or more +15), and never above 99. Third-party listings have no
hit count and get no bonus.

**Correlated evidence.** Sources that largely repeat each other form a *group*. Inside a group only the strongest
item counts in full; every other item counts at **25%** (`CORRELATED_FACTOR`). The groups are:

- the attacker-report lists: **blocklist.de, CINS, Emerging Threats, AbuseIPDB** (they share upstream reports; AbuseIPDB
  aggregates reports that blocklist.de also receives), and
- **Feodo Tracker, ThreatFox and URLhaus** (all abuse.ch; botnet-C2 data overlaps, and a ThreatFox payload server
  is often also a URLhaus download site), and
- all categories seen by **one sensor** (a honeypot that saw login attempts and commands from the same IP is one witness).

Two different sensors, or a list and a sensor, are independent.

**Confidence** describes corroboration, not severity: the number of independent groups. *low* = 1, *medium* = 2,
*high* = 3 or more.

The IP panel shows every input: the weight of each piece of evidence, repeat bonuses, and "counted at 25%" where
a source overlaps another.

Verified test cases (all in the test suite):

| Input | Score | Confidence |
|---|---|---|
| Feodo only, today | 90 | low |
| weights 50 + 60, independent, today | 80 | medium |
| Feodo + blocklist.de, today | 95 | medium |
| blocklist.de 50 + CINS 55 + Emerging Threats 60, today | 70 (was 91 before 1.9.0) | low |
| the same three lists + Feodo | 97 | medium |
| weight 80, 5 / 20 / 90 days old | 72 / 60 / 48 | low |
| one blocked packet from a sensor | 40 | low |
| SSH brute force, 1 attempt / 8 attempts | 60 / 75 | low |
| honeypot malware download | 95 | low |
| honeypot commands (90) + one blocked packet (40), same sensor | 91 | low |
| same source listed twice | counted once | |

The weights and the 25% factor are judgement calls, kept in one place and covered by tests so they can be tuned.

**A score is reputation, not proof of an attack.** The IP detail panel shows the formula's inputs for
every IP, and says separately whether anything was observed directly.

GreyNoise, Check Point and Radware arcs carry no IP and are not scored.
