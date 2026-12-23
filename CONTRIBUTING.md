# Contributing

`./setup.sh` installs and builds the desktop app and the relay. The tests need a Python environment too, because the app is tested with the real registrar:

```bash
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements-dev.txt && .venv/bin/pip install --no-deps -e .
npm run lint && npm run typecheck && npm run test:coverage && npm run test:electron
.venv/bin/ruff check src tests scripts && .venv/bin/pytest
```

`scripts/network-test.cjs` disturbs the network between packaged apps. It needs root, so run it only on a throwaway machine or leave it to CI.

- [AGENTS.md](AGENTS.md) has the limits of the design: one registrar, one published formula, no blockchain, every member has the full history.
- **Write the attack first.** A new protection needs a test that fails without it.
- **The app and the node must rank alike.** A change to the formula, the message IDs or the registrar's log needs the same change in Python and TypeScript, and new cases in `tests/vectors/`.
- **Fail closed.** What can't be checked does not count.
- Do not weaken a test to make a build pass.
- Commits follow [Conventional Commits](https://www.conventionalcommits.org/). One pull request for each topic. Choices with more than one good answer go into [docs/DECISIONS.md](docs/DECISIONS.md).

After a change of dependencies in `pyproject.toml`, lock them again:

```bash
uv pip compile --universal --python-version 3.11 --generate-hashes pyproject.toml -o requirements.txt
uv pip compile --universal --python-version 3.11 --generate-hashes --extra dev pyproject.toml -o requirements-dev.txt
```

**Release:** set the version in `pyproject.toml`, `package.json` and `relay/package.json`, describe it in `CHANGELOG.md`, and merge. Then start the workflow "Release" by hand on `main`. It tests everything again and makes a draft with packages, SBOMs, checksums and provenance. A person publishes it, and GitHub makes the tag.
