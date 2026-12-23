Files that older versions wrote, for the upgrade tests.

| File | Written by the code of commit |
|---|---|
| `desktop-0.2.0.sqlite` | `9f3c408` |
| `desktop-0.3.0.sqlite` | `c8bfb6f` |
| `registrar-0.2.0-log.jsonl` | `9f3c408` |
| `node-0.3.0-early.db` | `497ddad` |

Both desktop databases hold the reports of two organizations about one file, an opinion, and one changed setting. The keys were made for this and thrown away.

The node of 0.2 kept nothing on disk. The first one that did was a 0.3 before its release. Its file holds three reports with messages of version 1, and one revoked sender.
