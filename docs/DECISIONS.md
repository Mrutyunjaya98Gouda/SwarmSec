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
