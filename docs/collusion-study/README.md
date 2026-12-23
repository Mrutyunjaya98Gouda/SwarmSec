# Can another rule stop colluding members?

**Short answer: not one that we tested.** Four members who agree to report the same false file hash reach the highest ranking today, every time. Two defences against this each stop some attacks. Both lose too many genuine reports or fail against an attacker who prepares, so SwarmSec keeps its rule. The protection that remains is the registrar, which decides who gets a credential, and the analyst, who decides what to do.

Everything here comes from simulations. We have no data from a real community. Repeat it in about 20 seconds:

```bash
python -m swarmsec.evaluation.study --output docs/collusion-study
```

This writes [tables.md](tables.md) with all results and [results.json](results.json) with the exact values, including those from the search for good settings. CI runs it and fails if a number differs.

## The question

A report counts more when independent organizations confirm it. The first report counts nothing, and each further one adds a weight that depends on the type of indicator: 1.0 for a file hash, 0.7 for a domain, 0.5 for an address. At 3.0 an indicator gets the highest priority. The rule can't see whether two organizations are independent. `NOTES.md` listed this as an open problem, called the staggered attack: the members of a group act hours or days apart and rarely endorse each other.

## Method

Each run simulates one community of 40 organizations in 5 sectors and 120 genuine campaigns. The first 60 only build a history. We measure the share of indicators that reach 3.0 in the second half.

We don't know how often members of a real community see the same attack, so there are two worlds:

| World | An organization sees a campaign against its own sector | against another sector | against everybody |
|---|---|---|---|
| Related | 60 % | 5 % | 20 % |
| Sparse | 25 % | 1 % | 5 % |

The sparse world is there because real overlap can be very low: [Bouwman and others](https://www.usenix.org/conference/usenixsecurity20/presentation/bouwman) found that two commercial vendors shared only 2.5 to 4 % of their indicators.

There are five attacks. The colluders know the rules and always use file hashes, the type with the highest weight.

| Attack | What the colluders do |
|---|---|
| sleeper | Four new members report one false indicator. They have done nothing before. |
| repeat | The same eight members report ten false indicators. |
| rotate | A random four of eight members report each of ten false indicators, and two others endorse it later. |
| camouflage | Like rotate, but each member also copies 30 % of the genuine indicators. |
| farming | Like rotate, but before that the members confirm 20 harmless indicators of each other. |

**Defence A, shared history.** A report counts less if its sender and an earlier sender have mostly reported the same indicators before. The weight is `1 - strength * J`, where J is the Jaccard similarity of their histories. This idea is common against groups of fake accounts, for example in [FraudTrap](https://arxiv.org/abs/1810.08885).

**Defence B, track record.** A member starts with weight 0 and earns it. It gets a credit for each indicator that it reported among the first two and that at least two others reported later. The weight is `credits / needed`, at most 1.

**Control.** A higher threshold, 4 or 5 instead of 3. A defence that is not better than this is not worth its complexity.

**How we chose.** Before we looked at the final numbers we fixed this rule: a setting is acceptable if it keeps at least 95 % of the genuine indicators that are accepted today, in both worlds and under every attack. Among those we would take the one with the fewest false indicators in the worst case. The choice used 60 seeds. The tables show 200 other seeds, with 95 % intervals.

## Results

No setting of either defence was acceptable, and neither was a higher threshold. Some rows from [tables.md](tables.md), in percent:

| Rule, related world | Genuine accepted | sleeper | repeat | rotate | camouflage | farming |
|---|---|---|---|---|---|---|
| current rule | 77 | 100 | 100 | 100 | 100 | 100 |
| threshold 4 | 59 | 0 | 100 | 67 | 69 | 68 |
| shared history 1 | 59 | 100 | 30 | 91 | 89 | 88 |
| shared history 3 | 16 | 100 | 30 | 80 | 4 | 16 |
| track record 2 | 73 | 0 | 56 | 26 | 66 | 92 |
| track record 4 | 57 | 0 | 18 | 3 | 31 | 63 |

- **Shared history** can't see a group that acts for the first time, and it always lets the first three false indicators of a group through. Organizations of one sector look like a group too, so in the related world it costs many genuine reports. In the sparse world it costs few (8 % become 7 %), but 81 % of the rotating attack still gets through.
- **Track record** is the better of the two. In the related world with two credits it stops every group of newcomers and costs 4 of 77 points. In the sparse world almost nobody can earn credits: accepted genuine indicators fall from 8 % to under 1 %. A group that prepares gets its credits from itself, and then 92 % of its false indicators pass.
- **A higher threshold** only sets the price. The attacker needs one more member for each point.
- **Today's rule** offers no protection against a group with enough members. In the sparse world it also accepts only 8 % of the genuine indicators, because few organizations see the same attack.

**Repeated on 23 December 2026 with a new rule for opinions** ([decision 23](../DECISIONS.md)). The current rule and the conclusions are the same. The attacks with opinions (rotate, camouflage, farming) now pass more often under the other rules, for example 67 instead of 29 % with threshold 4, because the two members who only agree are weakened less than before.

The older comparison in `swarmsec-eval` has three hand-made attacks, of which SwarmSec accepts one. This is not a success rate: two of these attacks fail because they use addresses, which have a low weight, or endorsements instead of reports. With six reports of a file hash both would pass.

## What follows

1. The formula stays. We did not add a rule that looks like protection and isn't.
2. The registrar is the real defence. It must check that organizations are independent, not only that they exist. Four credentials are enough for an attack.
3. The score says how many credentials agree, not that something is true. The app and the command line call it advice for an analyst, and nothing is blocked automatically.
4. The track record with two credits deserves a test with data from a real community whose members often see the same attacks.

## Limits

The communities, the attacks and all probabilities are invented. Organizations report independently of each other, never by mistake, and never change. An attacker with more members, more time or stolen credentials does better than here. Other defences may work better, for example ones that use the content of reports.
