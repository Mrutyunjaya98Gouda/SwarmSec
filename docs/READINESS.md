# Readiness

State: **beta**. All twelve gates were passed for version 0.4.0. The final check then found that one hostile member could remove the confirmations of others ([changes](../CHANGELOG.md)). [0.4.1](https://github.com/Mrutyunjaya98Gouda/SwarmSec/releases/tag/v0.4.1) corrects it and is published, so do not use 0.4.0 any more. It stays a beta: the packages are not signed, and few people have used it. There has been no independent security review.

"CI" means [the runs on `main`](https://github.com/Mrutyunjaya98Gouda/SwarmSec/actions/workflows/ci.yml?query=branch%3Amain). Everything named here runs on each pull request, unless the table says otherwise.

| Gate | Result | Evidence |
|---|---|---|
| 1. Function | Pass | CI builds the packages, starts two copies of the app and lets them exchange reports ([script](../scripts/smoke-packaged.cjs)), on Linux, Windows and macOS. Another job runs the quick starts of the README as they are written ([script](../scripts/quick_start.py)). The offline simulation is labelled all the time |
| 2. Security | Pass | The [threat model](THREAT_MODEL.md) names the attackers, what holds against them and what does not, with a test for each promise |
| 3. Safe defaults | Pass | Registrar, node and relay listen on this computer only. Without a token or development mode the services refuse to start or to answer. The app keeps its key in the keyring and does not start without one. No relay and no registrar is preset. [Configuration](CONFIGURATION.md) lists every default |
| 4. Tests | Pass | Unit, integration, failure and attack tests. CI fails if a critical file has less than 85 % branch coverage ([app](../desktop/vitest.config.ts), [services](../scripts/check_coverage.py)). Every parser of foreign data is tested with random and changed input ([app](../desktop/tests/parsers.test.ts), [services](../tests/test_fuzz.py)) |
| 5. Failure | Pass | Killed processes, a full disk, damaged files and interrupted key changes: [services](../tests/test_operation.py), [registrar](../tests/test_registrar_failures.py), [app](../desktop/tests/database.test.ts). CI interrupts and slows the network between two copies of the packaged app |
| 6. Build | Pass | Python packages are locked with hashes, npm packages with lock files. The [commands of the README](../README.md#development) run on the clean machines of CI |
| 7. CI | Pass | Linux, Windows and macOS for the app, Python 3.11 and 3.13 on Linux for the services. The README promises no other platform |
| 8. Supply chain | Pass | No known vulnerability in what is shipped (`npm audit` and `pip-audit` in CI), actions pinned to commits, CodeQL. The [release workflow](../.github/workflows/release.yml) is started by hand on `main` and makes a draft with SBOMs, checksums and provenance. For [0.4.1](https://github.com/Mrutyunjaya98Gouda/SwarmSec/releases/tag/v0.4.1) the provenance and the checksums of all seven files were checked after the download. The `SHA256SUMS` of 0.4.0 was replaced by hand after its release, because it had another name for the Windows installer than GitHub. 0.4.1 has no file name with a space, and its list is the one the workflow made |
| 9. Operation | Pass | Structured logs and health checks ([tests](../tests/test_operation.py)), [backup and restore](../registrar/README.md), upgrades with data files that older versions wrote ([files](../tests/fixtures/upgrade/README.md)). The [way back](CONFIGURATION.md) is tested for the app's store. For the services, restore the backup |
| 10. Performance | Pass | [Benchmarks](BENCHMARKS.md) with the commands, the machine and the behaviour under load |
| 11. Release | Pass | [Version 0.4.1](https://github.com/Mrutyunjaya98Gouda/SwarmSec/releases/tag/v0.4.1) with its [changes](../CHANGELOG.md) is a pre-release. After the download, two copies of the Linux app exchanged reports, registrar and node ran from the Python package in an empty environment, and that package passed the attack tests and the shared score cases. The Windows and macOS packages were tested in the run that made them. A separate review attacked 0.4.0 first, and the final check found one more fault, which 0.4.1 corrects ([tests](../tests/test_member_attacks.py)). |
| 12. Documentation | Pass | README with tested quick starts, architecture, troubleshooting and "What it does not do", [configuration](CONFIGURATION.md), [security policy](../SECURITY.md), [contributing](../CONTRIBUTING.md), [licence](../LICENSE) |

## Not tested

- More than one pair of real laptops. The maintainer tried the app on two on 23 December 2026 and reported that everything worked. The operating systems, the network and the single [steps](TWO_LAPTOP_LAN_TEST.md) were not recorded. CI uses two copies on one machine, on Linux in separate network namespaces.
- Direct connections between two networks (through NAT), and a relay behind the proxy of a hosting company.
- A power cut. The tests kill the process, which does not lose what the operating system has not written yet.
- On Windows and macOS, more than the installation and one session. The full test suite of the app runs on Linux.
- Signed packages. There are no certificates for signing, so Windows and macOS warn.
- Real attackers and real reports. The collusion study uses simulated members.
