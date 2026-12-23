# Threat model

SwarmSec is for a small community of organizations that know each other to some degree. Each one runs its own app or node. This page says who is trusted with what, which attacks were tested, and what is not protected. There has been no independent security review.

## Parts and trust

| Part | Is trusted with | Is not trusted with |
|---|---|---|
| Your own computer and its keyring | Everything: the key, the reports, the ranking | |
| Host of a session | Who may join, and that messages arrive. It sees all reports in the session | Changing or inventing reports of others |
| Relay | That messages arrive. It sees IP addresses, room and peer IDs, times and sizes | Reports, invites and keys, which it can't read |
| Registrar | Which organization gets a credential, and which is revoked | Changing its past statements, and reading reports |
| Members | Nothing. Their reports count as statements of one member each | |

What must be protected: the private key of each member, the invite, the origin of each report, the ranking, and the availability of the app.

- **Key:** encrypted by the keyring of the computer. Without a keyring the app does not start, except in a test mode with a red banner. The window never sees the key.
- **Window:** runs in Chromium's sandbox without Node, with a policy that forbids foreign code and connections. It talks to the main process over a few checked calls.
- **Connections:** TLS 1.3 with the fingerprint of the host's certificate in the invite (LAN), DTLS (direct), or X25519, HKDF and AES-256-GCM between the apps (relay). A node checks certificates and refuses plain HTTP except on its own machine.

## Attacks and their tests

Each test fails without the protection. Names of Python tests begin with `test_` and are in `tests/`, the others in `desktop/tests/`.

| Attacker | Tries to | Result | Test |
|---|---|---|---|
| Someone in the network | Answer in place of the host | Refused before the invite is sent | `tlsAndNetworkErrors`: "blocks LAN MITM", `internetRelay`: "aborts with HOST_KEY_PIN_MISMATCH" |
| Someone without the invite | Join, or guess the invite | Refused. Five attempts per minute from one address | `lanSessions`: "refuses a guest that does not follow the protocol" |
| Someone with an old invite | Come back after "Revoke", or throw a member out | Refused | `hostileSessions`: "lets a member come back after the invite has expired, and nobody else", `signalingServer`, `webrtcAndRelay` |
| Relay | Read reports or the invite | It sees only encrypted frames | `internetRelay`: "without ever exposing", and the network test in CI |
| Relay or host | Swap a key in the greeting, or send an old group key | Refused | `hostileRelay`: "never gets the invite secret if anything in its greeting is wrong", "can not give a wrong group key" |
| Host | Join another session with a guest's answer | Refused, because the answer names the connection | `hostileSessions`: "does not let a hostile host join elsewhere" |
| Member | End the session for others, or speak for them | Ignored | `hostileRelay`: "can not speak for the host", `lanSessions`: "passes on what members say in their own name" |
| Member | Forge, change or repeat a report | Refused | `inbox`: "are stored only if they are genuine", `test_reject_bad_signature`, `test_reject_replayed_message_id` |
| Member | Collect the endorsements of another report | Impossible, because IDs come from the content | `messages`: "refuses the ID of somebody else's report", `test_endorsements_cannot_be_moved_to_another_pattern` |
| Member | Count twice, or skip the waiting time with a false date | Does not work | `hostilePeers`: "does not let one key pose as several peers", `test_changed_dates_do_not_skip_vesting` |
| Member | Fill the store, or freeze the window | Limits for each sender and in all | `database`: "refuses what is too old, and more than it can hold", `test_one_sender_can_not_fill_the_node`, [benchmark](BENCHMARKS.md) |
| Member | Crash a parser | Refused without an exception | `parsers`, `test_fuzz.py`: random input |
| Member | Control the terminal, or add fields to a copied event, with the text of a report | Replaced or escaped | `test_a_pattern_can_not_change_what_the_terminal_shows`, `ui`: "copies one CEF event" |
| Member | Get you to block something important | Warning for reserved, well-known DNS and your own addresses | `knownAddresses`, `test_known_addresses.py` |
| Revoked member | Still count | Everything from it leaves the ranking within about a minute | `inbox`: "excludes everything from a revoked sender", `test_nodes_share_corroborate_restart_and_revoke` |
| Registrar, or who controls its server | Take back a revocation, or rewrite the log | Refused by everybody who has read it before | `inbox`: "is not believed when its log is", `test_a_registrar_can_not_change_what_a_follower_has_read` |
| Thief of one registrar key | Issue or revoke credentials | Refused, two signatures are needed | `test_one_key_can_not_write_to_the_log` |
| Website in the operator's browser | Use the node | Refused: token, and no permission for other origins | `test_other_websites_get_no_permission`, `test_operator_endpoints_refuse_missing_and_wrong_tokens` |

## Not protected

- **Members who lie together.** Three of them bring a false file hash to "high corroboration". The rule sees credentials, not friendships. Two defences were [tested and rejected](collusion-study/README.md). "Credentialed collusion resistance" only means that every voice costs a credential.
- **Sessions without a registrar.** Whoever has the invite can join with many keys and is counted as many members. For anything but a trial, use a registrar and switch on "Require a credential".
- **A hostile host** sees all reports of its session, can drop messages and can end the session. Several hosts, or the next session, make up for it.
- **A hostile relay** can drop messages and end sessions. Together with a member it can also forge messages about the session, such as "the host has left", but no reports.
- **Withheld reports.** A member can keep what nobody else has. Nobody can detect that.
- **A registrar that shows two different logs** to two groups. `swarmsec log-verify --copy` on two machines reveals it, but the apps don't compare by themselves.
- **Two stolen registrar keys** can do everything that a registrar can.
- **The first contact with a registrar** relies on HTTPS, unless you enter its three fingerprints.
- **Anonymity.** Host, relay and network see IP addresses. The registrar knows who has which key. All reports of one key belong together.
- **A computer that is taken over.** Whoever controls your account can use the keyring too.
- **The packages.** They are not signed. From the first release on, checksums and provenance show that a file was built from this repository.

## Not tested

Two real laptops in a real Wi-Fi with their firewalls ([how to](TWO_LAPTOP_LAN_TEST.md)), a relay behind the proxy of a hosting company, a real power cut, and Windows and macOS beyond one exchange between two copies of the app in CI.
