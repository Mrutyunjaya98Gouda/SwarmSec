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
| Member | Fill the store, or freeze the window or the node | Limits for each sender. A full store drops the oldest reports of the loudest senders, not the new ones of quiet members | `inbox`: "of a few loud members make room for a quiet one", `test_a_few_loud_members_can_not_keep_the_others_out`, `test_one_organization_can_not_fill_the_node_by_registering_again_and_again`, `test_changes_during_the_ranking_are_in_the_next_one`, [benchmark](BENCHMARKS.md) |
| Two members | Reach "high corroboration" with an elaborate pattern | Not possible: the values in a pattern do not count, and its weight is limited | `test_two_members_never_reach_high_corroboration`, `trust` |
| Member | Turn the reports of others into copies, by naming their sources first | The report with the fewest sources counts first | `test_one_member_can_not_make_independent_reports_count_as_copies` |
| Member | Take away the agreement of others, by making them look like a group | One member can't build a group out of others that also endorse somebody else. See below for the rest | `test_one_member_can_not_take_away_what_others_confirm`, `trust_scoring_vectors.json` |
| Member | Make other programs refuse the STIX feed | Only valid objects get in, and only what others confirm | `test_one_member_can_not_break_the_stix_feed`, `test_the_stix_feed_has_only_what_others_confirm` |
| Member | Crash a parser | Refused without an exception | `parsers`, `test_fuzz.py`: random input |
| Member | Control the terminal, or add fields to a copied event, with the text of a report | Replaced or escaped | `test_a_pattern_can_not_change_what_the_terminal_shows`, `ui`: "copies one CEF event" |
| Member | Get you to block something important | Warning for reserved, well-known DNS and your own addresses | `knownAddresses`, `test_known_addresses.py` |
| Revoked member | Stay in a running session and go on reading | Removed when the app reads the registrar's log, if the host requires a credential | `lanSessions`: "removes a member whose credential is revoked during the session", `hostileRelay`: "is removed when its credential is revoked" |
| Outsider who can reach a node | Read its reports | Refused. Only members with a signed request can, for five minutes with a copied one | `test_only_members_can_read_the_reports_of_a_node` |
| Peer of a node | Stop it with a slow or broken answer, or hide reports by listing them only | One minute for each peer, and the others are asked too | `test_a_slow_peer_does_not_delay_revocations`, `test_no_answer_of_a_peer_keeps_the_node_from_starting`, `test_a_peer_that_lists_and_does_not_send_can_not_hide_reports_that_others_have` |
| Revoked member | Still count | Everything from it leaves the ranking within about a minute | `inbox`: "excludes everything from a revoked sender", `test_nodes_share_corroborate_restart_and_revoke` |
| Registrar, or who controls its server | Take back a revocation, or rewrite the log | Refused by everybody who has read it before | `inbox`: "is not believed when its log is", `test_a_registrar_can_not_change_what_a_follower_has_read` |
| Thief of one registrar key | Issue or revoke credentials | Refused, two signatures are needed | `test_one_key_can_not_write_to_the_log` |
| Website in the operator's browser | Use the node | Refused: token, and no permission for other origins | `test_other_websites_get_no_permission`, `test_operator_endpoints_refuse_missing_and_wrong_tokens` |

## Not protected

- **Members who lie together.** Three of them bring a false file hash to "high corroboration". Two reach "medium" with a file hash. In the same way they can disagree with a genuine report: each of them cancels about one confirmation, so three reports with one opponent are only "medium". The rule sees credentials, not friendships. Two defences were [tested and rejected](collusion-study/README.md). "Credentialed collusion resistance" only means that every voice costs a credential.
- **Sessions without a registrar.** Whoever has the invite can join with many keys and is counted as many members. For anything but a trial, use a registrar and switch on "Require a credential".
- **A hostile host** sees all reports of its session, can drop messages and can end the session. Several hosts, or the next session, make up for it.
- **A hostile relay** can drop messages and end sessions. Together with a member it can also forge messages about the session, such as "the host has left", but no reports.
- **A report that copies on purpose.** If a member sends the same text or the only source of an honest report, one of the two does not count. In 40,000 random cases with at most one source in each honest report, a hostile report lowered the count in 28, each time by one.
- **The peers that a node's operator enters in `PEERS`.** A node sends them every report without asking who they are. Such a peer can also pass on the node's signed questions to other nodes for five minutes and read the answers. Remove the address of a member whose credential is revoked.
- **Members who endorsed almost nobody.** Agreement counts once for a group that only endorses itself. If two members have endorsed only each other and a hostile member, the hostile one can complete such a group and one of their voices is lost, or both if the reporter endorsed them too. In 1,062 simulated communities a hostile member that everybody had endorsed took away more than one voice in 6, and at most 4.
- **Withheld reports.** A member can keep what nobody else has. Nobody can detect that.
- **A registrar that shows two different logs** to two groups. `swarmsec log-verify --copy` on two machines reveals it, but the apps don't compare by themselves.
- **Two stolen registrar keys** can do everything that a registrar can.
- **The first contact with a registrar** relies on HTTPS, unless you enter its three fingerprints.
- **Anonymity.** Host, relay and network see IP addresses. The registrar knows who has which key. All reports of one key belong together.
- **A computer that is taken over.** Whoever controls your account can use the keyring too.
- **The packages.** They are not signed. The provenance of a release shows that a file was built from this repository.

## Not tested

More than one pair of real laptops ([how to](TWO_LAPTOP_LAN_TEST.md)), a relay behind the proxy of a hosting company, a real power cut, and Windows and macOS beyond one exchange between two copies of the app in CI.
