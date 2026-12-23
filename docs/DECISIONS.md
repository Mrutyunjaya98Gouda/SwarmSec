# Decisions

Choices with more than one reasonable answer, newest last. Each says what was given up.

## 1. No relay is configured by default (23 Dec 2026)

Up to 0.3 the desktop app came with `wss://swarmsec.onrender.com`, and new sessions used it. Nobody has confirmed who runs that address. A relay can't read reports, but it sees which IP addresses are in a room together and when.

The app now starts in LAN mode without a relay. For sessions across networks the user enters the address of a relay, for example their own ([relay/](../relay/)). An invite still carries the address, so only the host has to do this. The update removes the old address from saved settings once. Whoever wants it can enter it again.

## 2. STUN is off by default (23 Dec 2026)

STUN servers let two apps in different networks connect directly. They also learn the user's public IP address, and so do the other members. The two that the app lists belong to Cloudflare and Google. Without them, sessions across networks still work through the relay, only slower. The user can turn STUN on under Privacy & Data.

## 3. Version 2 of the message format does not accept version 1 (23 Dec 2026)

Version 1 let the sender choose the ID of a report, and any support for it would keep that attack open. Organizations have to update together. Old reports stay visible where they are, see [NOTES.md](../NOTES.md).

## 4. LAN hosts use P-256 certificates (23 Dec 2026)

They were Ed25519. Node accepts those, Electron's TLS library does not, so every session failed in the real app while the tests passed in Node. The tests now also run inside Electron. Identities and message signatures stay Ed25519.

## 5. The app refuses a database from a newer version (23 Dec 2026)

It also keeps a copy of the old file before it changes the format. Both make going back possible without guessing what an old version does with new data.

## 6. Two peers exchange what they missed when they connect (23 Dec 2026)

A live message reaches only the peers that are online. Each peer now lists the IDs it has, and the other one sends what is missing. This costs one short list per connection. The alternative, asking for everything since a time, relies on the clocks of the senders. A peer can still hold back messages that only it has, which nobody can detect.

## 7. A revoked sender disappears from the ranking completely (23 Dec 2026)

This includes reports from before the revocation. A date in a report is chosen by the sender, so "only the later ones" would let a thief of a key backdate. It also applies when an organization replaces its own key: other peers can't know that both keys belong to the same organization, and counting both would give it two voices. The organization has to publish again what still holds.

## 8. Readers trust the first keys that a registrar shows (23 Dec 2026)

After that, the keys change only through a signed entry in the log. The first contact is not protected beyond HTTPS, so the operator should send the key fingerprints with the enrolment secret. The app and the node refuse a registrar that never had the keys that they were told.

## 9. Everyone reads the whole log of the registrar (23 Dec 2026)

Before, apps asked for one credential at a time and for a list of revocations, and could not notice a missing revocation. Now they read the log, check every entry and keep a copy. For one community the log is small: an entry has about 1 KB. A reader refuses a log of more than 200,000 entries. The Merkle proofs, which nothing anchored, were removed. For the same reason there is no separate format for key changes: a change is an entry in the log, and no credential has to be signed again.

## 10. One registrar key can be replaced at a time (23 Dec 2026)

The two others sign the change. If two keys are lost or stolen at once, nobody can tell the operator from the thief. Then the community needs a new registrar, with new fingerprints for everybody.

## 11. Members can come back after the invite has expired (23 Dec 2026)

An invite is valid for 30 minutes by default, and sessions last longer. Without this, a member whose Wi-Fi failed for a moment could not return. The host remembers who joined with the current invite, and still asks for the secret and the signature. "Revoke" and "Rotate" keep former members out as well.

## 12. A relay returns a room to the key that opened it (23 Dec 2026)

If a host loses its connection, the relay may still hold the old one for a while. The host can open the same room again with a new signature. The relay also drops connections that were silent for 45 seconds. The host opens the room under the same ID so that members can return with their invite.

## 13. The app trusts the certificates that the computer trusts (23 Dec 2026)

Before, only the public authorities that come with Node counted, so a relay or registrar with a certificate from the organization's own authority was refused. LAN sessions are not affected: they pin the certificate in the invite.

## 14. A node lists what it has, and others fetch what they miss (23 Dec 2026)

Until 0.3 a node asked its peers for everything, once at the start. A report that was over the rate limit, or that came while a peer was away, was lost until the next start. Now nodes compare IDs every minute. `GET /messages` is gone, so all nodes have to update together.

## 15. A node hides nothing behind a second score (23 Dec 2026)

`GET /analytics/peers` had a `reputation_score` that fell for reasons nobody could see. The project has one published formula, so this number was removed and not explained.

## 16. Only the host speaks for the session (23 Dec 2026)

In sessions over a relay all members share a key, so the encryption alone does not show who wrote a message. The app now accepts what concerns the session, such as its end or a new key, only from the host's connection. The relay tells who that is. A member and the operator of the relay together could still forge such a message. Preventing that needs a signature for each message, which is on the list of improvements. Reports have their own signatures and can't be forged this way.

## 17. Known addresses get a warning, not another score (23 Dec 2026)

Blocking a public DNS server or your own shop hurts, whoever reports it, and colluders would choose such a target. [MISP](https://circl.lu/doc/misp/warninglists/) and [OpenCTI](https://filigran.io/prevent-false-positive-with-exclusion-lists/) have lists for this. MISP can show a warning and leave such values out of exports, OpenCTI refuses them. We show a warning and keep the score, because two members must see the same score, and their own addresses differ. Only the STIX feed leaves them out, because a program would not read the warning. The list is short on purpose: reserved networks and four well-known DNS services, each of which can be checked in public documents. It has no list of popular websites, because attackers use those too.

## 18. No package registry, no automatic update (23 Dec 2026)

The packages are not signed yet. An app that updates itself from an unsigned source would trust whoever controls that source.

## 19. Only the structure of a pattern has a weight (23 Dec 2026)

The weight looked for words such as `jarm` in the whole pattern, also in its values, and multiplied without a limit. Two members reached "high corroboration" with a needless condition. Now values are left out, the weakest alternative of an `OR` decides, and the weight is at most 1.4. So two members never reach 2.0 and three never 3.0. An exact pattern counts a little less than before.

## 20. A full store drops the loudest, not the latest (23 Dec 2026)

Until now a full node or app refused everything new, so whoever filled it first kept the others out. Now the oldest report of the sender with the most reports goes, as long as that sender has more than the new one. Revoked senders go first, and own reports stay. Many colluding members can still push out old reports of others that send a lot.

## 21. Members sign their questions to a node (23 Dec 2026)

Anyone who reached a node's port could fetch all TLP:GREEN reports. A login would need a state on both sides. A signature with the key that a member already has needs none. A copied question works for five minutes, and only shows what its owner may read anyway.

## 22. The STIX feed leaves out what one member alone says (23 Dec 2026)

A program that reads the feed sees no score. So by default it gets only what has "medium corroboration", and only objects that the `stix2` library of OASIS accepts. We checked that with 5,540 random indicators in version 3.0.1. Longer patterns with `FOLLOWEDBY` or `WITHIN`, and rarer kinds of hash, stay in the ranking only.

## 23. A group that endorses itself counts once (23 Dec 2026)

Until 0.4.0 an opinion lost weight if other members whom its author had endorsed also gave an opinion on the same reporter. A hostile member controls its own opinions, so one of them could silence everybody who had endorsed it. In an active honest community almost every opinion lost its weight. Now a group needs endorsements in both directions, and all of a member's endorsements have to stay inside it. We compared this with no rule at all, and with limits of 50, 75 and 90 % instead of all endorsements. The limits gave one hostile member more influence. No rule at all would let a group of any size add its full weight without any effort to hide.

The price: colluders who agree with each other only now and then lose less weight than before. The [study](collusion-study/README.md) was repeated. Today's rule accepted all of its attacks before and still does, but a stricter threshold would now stop fewer of them. We chose this because the old rule cost honest members more than colluders, who could avoid it by not endorsing each other.
