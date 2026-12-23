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
