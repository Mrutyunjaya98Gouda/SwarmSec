# Comparison with other tools

Checked on 23 December 2026. **This rests on the public documents of the other tools, not on tests of them.** Only what is said about SwarmSec was measured or tested here. If something is wrong or out of date, please open an issue.

**In short:** if you need a threat intelligence platform, take MISP or OpenCTI. They can do far more, and they read and write many formats. SwarmSec does one narrow thing: a small group exchanges signed reports without a central server, and everybody sees how many independent members confirm each one.

| | SwarmSec 0.4 | [MISP](https://github.com/MISP/MISP) | [OpenCTI](https://filigran.io/docs/opencti/concepts/reliability-confidence/) | [TAXII 2.1](https://docs.oasis-open.org/cti/taxii/v2.1/taxii-v2.1.html) |
|---|---|---|---|---|
| What it is | App and node for a small group | Platform for sharing and storing | Platform for knowledge about threats | Protocol for exchanging STIX, no program |
| What a number says | How many independent members confirm a report | [Decay score](https://www.misp-project.org/2019/09/12/Decaying-Of-Indicators.html) from tags and age. A sighting sets it back to the start | Confidence, usually set by an analyst. It decides which source may overwrite which | Nothing. STIX has a [confidence](https://docs.oasis-open.org/cti/stix/v2.1/csprd01/stix-v2.1-csprd01.html) of the creator in its own data |
| Ten members copy one source | Counts as one | We found no rule for it in the pages linked here | The same | Not its task |
| Who wrote a report | Every report is signed by its author, and every receiver checks it | Instances can sign [protected events](https://misp-project.org/2022/03/18/MISP.2.4.156.released.html) at each hop, if the creator switches it on | We found nothing about signatures in the pages linked here | Login to the server. The way to the server is protected with TLS |
| Without a server | Yes, the app needs none in a local network | No, each organization runs or uses an instance | No | No |
| Formats and connections | STIX 2.1 indicators as a feed. No import, no TAXII | Many, among them STIX, CSV, OpenIOC and formats of intrusion detection systems | STIX 2.1, TAXII and many connectors | STIX 2.1 |
| Confidential reports | No, TLP:CLEAR and TLP:GREEN only | Sharing groups, down to single attributes | Markings and rights | Up to the server |
| Warnings about harmless addresses | A short list and your own addresses | [Large lists](https://circl.lu/doc/misp/warninglists/) that the community maintains | [Exclusion lists](https://filigran.io/prevent-false-positive-with-exclusion-lists/) | Not its task |
| Size | Up to 32 members in a session, 100,000 reports in a node | Not compared | Not compared | Up to the server |

## What SwarmSec does differently, and the evidence

- **Copies don't count.** If ten members pass on the same source, the score stays 0. A rule that only counts who reports, such as "three members are enough", accepts it. Test: `test_ten_members_who_copy_one_source_count_once`.
- **Everybody can check the number.** One published formula gives the same score in the app and the node ([shared cases](../tests/vectors/trust_scoring_vectors.json)), and "Why?" shows how it came about.
- **A relay or another member can't change a report.** The signature belongs to the author, not to the server that passes it on ([tests](THREAT_MODEL.md)).

## What this does not show

- That SwarmSec is safe to rely on. There has been no independent security review.
- That the score finds more true threats. We have no data from a real community.
- That it stops members who lie together. It does not: three are enough for "high corroboration" ([study](collusion-study/README.md)).
- That any other tool is less secure. We did not test one.

## Using it together with a platform

The STIX feed of a node can go into MISP or OpenCTI. We checked the feed with the `stix2` library of OASIS, not with these two programs.
