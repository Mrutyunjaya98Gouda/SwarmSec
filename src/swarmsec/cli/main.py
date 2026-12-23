"""Click-based CLI for SwarmSec.

Provides commands for:
- Key generation
- Registration
- Credential verification
- Transparency log verification
"""

import base64
import json
import os
import sys
from pathlib import Path

import click
import httpx

from swarmsec.cli.dashboard import printable
from swarmsec.crypto.keys import (
    generate_keypair,
    load_public_key,
    save_keypair,
    serialize_public_key,
)
from swarmsec.node.access import token_path
from swarmsec.node.scoring import (
    HIGH_CORROBORATION_THRESHOLD,
    MEDIUM_CORROBORATION_THRESHOLD,
)
from swarmsec.registrar.allowlist import new_enrolment
from swarmsec.registrar.backup import create_backup, restore_backup
from swarmsec.registrar.credential import verify_credential
from swarmsec.registrar.log_follower import LogFollower
from swarmsec.registrar.models import Credential
from swarmsec.registrar.state import RegistrarFiles, RegistrarState
from swarmsec.registrar.transparency_log import TransparencyLog
from swarmsec.registrar.verified_log import fingerprints
from swarmsec.settings import ConfigurationError, tls_verify

ADVISORY_DISCLAIMER = (
    "ADVISORY ONLY: SwarmSec computes local corroboration scores and trust rankings. "
    "This is NOT an automated block/allow decision; a human analyst must make that call."
)


def _resolve_verify(ca_cert: str | None = None, insecure: bool = False) -> str | bool:
    """Resolve TLS verification setting for CLI HTTP requests."""
    if insecure:
        return False
    return ca_cert or tls_verify()


def _operator_headers() -> dict[str, str]:
    """Read the node's operator token from the environment or the token file."""
    token = os.environ.get("SWARMSEC_NODE_TOKEN", "").strip()
    if not token:
        try:
            with open(token_path(), encoding="utf-8") as f:
                token = f.read().strip()
        except OSError:
            click.secho(
                "No operator token. Set SWARMSEC_NODE_TOKEN, or SWARMSEC_NODE_TOKEN_FILE "
                "to the file that the node wrote.",
                fg="yellow",
                err=True,
            )
            return {}
    return {"Authorization": f"Bearer {token}"}


@click.group()
def cli():
    """SwarmSec Command Line Interface."""


@cli.command()
@click.option("--out", type=click.Path(), default=".", help="Directory to save keys.")
def keygen(out):
    """Generate a new Ed25519 pseudonym keypair."""
    priv, pub = generate_keypair()
    priv_path, pub_path = save_keypair(priv, out)
    click.echo("Generated keypair:")
    click.echo(f"  Private: {priv_path}")
    click.echo(f"  Public:  {pub_path}")


@cli.command()
@click.option("--identity", required=True, help="ID of the organization you have vetted.")
def enrol(identity):
    """Create an enrolment secret for an organization (registrar operators)."""
    try:
        secret, digest = new_enrolment(identity)
    except ValueError as e:
        raise click.BadParameter(str(e), param_hint="--identity") from e
    click.echo("Give this secret to the organization over a private channel. It is shown once:")
    click.echo(f"  {secret}")
    click.echo("Add this entry to SWARMSEC_ORG_SECRETS on the registrar:")
    click.echo(f"  {identity}:{digest}")


@cli.command()
@click.option("--registrar", required=True, help="URL of the registrar service.")
@click.option("--identity", required=True, help="Your real-world organization ID.")
@click.option("--key", required=True, type=click.Path(exists=True), help="Path to your public key (.pub).")
@click.option(
    "--secret",
    envvar="SWARMSEC_ENROLMENT_SECRET",
    help="Enrolment secret from the registrar operator. Prefer the environment variable.",
)
@click.option("--out", type=click.Path(), default="credential.json", help="Path to save issued credential.")
@click.option("--ca-cert", type=click.Path(exists=True), default=None, help="Path to CA bundle for HTTPS.")
@click.option("--insecure", is_flag=True, help="Skip TLS certificate verification (local self-signed dev).")
def register(registrar, identity, key, secret, out, ca_cert, insecure):
    """Register with the registrar to receive a credential."""
    pub_key = load_public_key(key)
    raw_pub = serialize_public_key(pub_key)
    b64_pub = base64.b64encode(raw_pub).decode("ascii")

    req_data = {
        "org_id": identity,
        "pseudonym_public_key": b64_pub,
        "enrolment_secret": secret,
    }

    try:
        resp = httpx.post(
            f"{registrar.rstrip('/')}/register",
            json=req_data,
            timeout=10.0,
            verify=_resolve_verify(ca_cert, insecure),
        )
    except httpx.RequestError as e:
        click.secho(f"Error connecting to registrar: {e}", fg="red")
        sys.exit(1)

    if resp.status_code == 403:
        click.secho(f"Registration rejected: {resp.json().get('detail')}", fg="red")
        sys.exit(1)
    elif resp.status_code != 200:
        click.secho(f"Registration failed ({resp.status_code}): {resp.text}", fg="red")
        sys.exit(1)

    data = resp.json()
    cred = data["credential"]

    with open(out, "w") as f:
        json.dump(cred, f, indent=2)

    click.secho("Registration successful!", fg="green")
    click.echo(f"Credential saved to {out}")
    click.echo(f"Log entry index: {data['log_entry']['index']}")


@cli.command()
@click.option("--credential", required=True, type=click.Path(exists=True), help="Path to the credential.json file.")
@click.option(
    "--registrar-pubkey",
    required=True,
    multiple=True,
    type=click.Path(exists=True),
    help="Path to a registrar public key (.pub). Pass 2+ keys for 2-of-3 verification.",
)
def verify_credential_cmd(credential, registrar_pubkey):
    """Verify a credential offline against the registrar's public keys (2-of-3 threshold)."""
    with open(credential, "r") as f:
        cred_dict = json.load(f)

    cred = Credential(**cred_dict)
    reg_pubs = [load_public_key(p) for p in registrar_pubkey]

    is_valid = verify_credential(cred, reg_pubs)
    if is_valid:
        click.secho("Credential signatures are VALID (2-of-3 threshold met).", fg="green")
        click.echo(f"Status: {cred.status}")
        click.echo(f"Expires: {cred.expires_at}")
    else:
        click.secho("Credential signatures are INVALID, tampered, or below 2-of-3 threshold.", fg="red")
        sys.exit(1)


@cli.command()
@click.option("--registrar", required=True, help="URL of the registrar service.")
@click.option("--copy", "copy_path", type=click.Path(dir_okay=False), default=None,
              help="Keep a copy here. Later runs then notice if old entries change or disappear.")
@click.option("--fingerprints", "pins", default="", envvar="SWARMSEC_REGISTRAR_FINGERPRINTS",
              help="The three key fingerprints that you trust, separated by commas.")
@click.option("--ca-cert", type=click.Path(exists=True), default=None, help="Path to CA bundle for HTTPS.")
@click.option("--insecure", is_flag=True, help="Skip TLS certificate verification.")
def log_verify(registrar, copy_path, pins, ca_cert, insecure):
    """Read the registrar's log and check every entry and signature on this machine."""
    trusted = frozenset(p.strip().lower() for p in pins.split(",") if p.strip())
    try:
        follower = LogFollower(
            registrar, TransparencyLog(copy_path), trusted,
            {"verify": _resolve_verify(ca_cert, insecure)},
        )
        follower.sync()
    except httpx.HTTPError as e:
        click.secho(f"Could not read the log: {e}", fg="red")
        sys.exit(1)
    except ValueError as e:
        click.secho(f"DO NOT TRUST THIS LOG: {e}", fg="red")
        sys.exit(2)
    view = follower.view
    click.secho(f"All {view.size} entries are correct and signed.", fg="green")
    click.echo(f"  Credentials: {len(view.credentials)}, {len(view.revocations)} of them revoked")
    click.echo(f"  Last entry:  {view.head}")
    click.echo(f"  Keys:        {','.join(sorted(fingerprints(view.keys)))}")


@cli.group()
def registrar():
    """Maintain a registrar on this machine (registrar operators)."""


_key_dir = click.option(
    "--key-dir", envvar="SWARMSEC_REGISTRAR_KEY_DIR", default=".", show_default=True,
    type=click.Path(file_okay=False), help="The registrar's data directory.",
)
_passphrase = click.option(
    "--passphrase", envvar="SWARMSEC_BACKUP_PASSPHRASE", prompt=True, hide_input=True,
    help="Encrypts the backup. Prefer the prompt or the environment variable.",
)


def _registrar_files(key_dir: str) -> RegistrarFiles:
    os.environ["SWARMSEC_REGISTRAR_KEY_DIR"] = key_dir
    return RegistrarFiles.from_environment()


def _show(state: RegistrarState) -> None:
    view = state.view
    click.echo(f"  Log:   {view.size} entries, the last one is {view.head}")
    click.echo(f"  Organizations with a credential: {state.organizations.count}")
    click.echo(f"  Keys:  {','.join(sorted(fingerprints(view.keys)))}")


@registrar.command()
@_key_dir
@click.option("--number", required=True, type=click.IntRange(1, 3), help="Which key to replace.")
def rotate_key(key_dir, number):
    """Replace one of the three keys, for example after it was lost or stolen.

    Stop the registrar first. Nodes and apps follow the change on their own.
    """
    files = _registrar_files(key_dir)
    try:
        with files.lock():
            state = RegistrarState(files, lost_key=number)
            state.rotate_key(number)
    except ConfigurationError as e:
        raise click.ClickException(str(e)) from e
    click.secho(f"Key {number} is replaced. The log names the new one.", fg="green")
    _show(state)
    click.echo("Make a new backup now, and give new members these fingerprints.")


@registrar.command()
@_key_dir
@_passphrase
@click.argument("target", type=click.Path(exists=False, path_type=Path))
def backup(key_dir, passphrase, target):
    """Write the keys, the log and the organization list to one encrypted file.

    The registrar may keep running. Enrolment secrets are configuration and not included.
    """
    try:
        state = create_backup(_registrar_files(key_dir), target, passphrase)
    except (ConfigurationError, OSError) as e:
        raise click.ClickException(str(e)) from e
    click.secho(f"Wrote and checked {target}.", fg="green")
    _show(state)


@registrar.command()
@_key_dir
@_passphrase
@click.argument("source", type=click.Path(exists=True, dir_okay=False, path_type=Path))
def restore(key_dir, passphrase, source):
    """Restore a backup into an empty data directory."""
    try:
        state = restore_backup(source, _registrar_files(key_dir), passphrase)
    except (ConfigurationError, OSError) as e:
        raise click.ClickException(str(e)) from e
    click.secho(f"Restored {source}.", fg="green")
    _show(state)
    click.echo(
        "Entries that were added after the backup are gone, and with them any revocation. "
        "Compare the last entry with a node or a copy made by log-verify."
    )


@cli.command()
@click.option("--node", default="http://localhost:8001", help="URL of the local SwarmSec node daemon.")
@click.option("--pattern", required=True, help="STIX pattern (e.g. [ipv4-addr:value = '198.51.100.1']).")
@click.option("--ca-cert", type=click.Path(exists=True), default=None, help="Path to CA bundle for HTTPS.")
@click.option("--insecure", is_flag=True, help="Skip TLS certificate verification.")
def submit(node, pattern, ca_cert, insecure):
    """Publish a new indicator report to the SwarmSec node."""
    req_data = {
        "pattern": pattern,
    }

    try:
        resp = httpx.post(
            f"{node.rstrip('/')}/publish",
            json=req_data,
            headers=_operator_headers(),
            timeout=10.0,
            verify=_resolve_verify(ca_cert, insecure),
        )
    except httpx.RequestError as e:
        click.secho(f"Error connecting to node daemon: {e}", fg="red")
        sys.exit(1)

    if resp.status_code != 200:
        click.secho(f"Failed to publish indicator ({resp.status_code}): {resp.text}", fg="red")
        sys.exit(1)

    res = resp.json()
    click.secho("Indicator published successfully.", fg="green")
    click.echo(f"  Message ID: {res.get('message_id')}")
    click.echo(f"  Pattern:    {pattern}")
    click.secho(f"\n{ADVISORY_DISCLAIMER}", fg="yellow")


@cli.command()
@click.option("--node", default="http://localhost:8001", help="URL of the local SwarmSec node daemon.")
@click.option("--indicator-id", required=True, help="Target indicator ID (e.g. indicator--...).")
@click.option(
    "--opinion",
    default="agree",
    type=click.Choice(["strongly-agree", "agree", "neutral", "disagree", "strongly-disagree"]),
    help="STIX opinion verdict.",
)
@click.option("--ca-cert", type=click.Path(exists=True), default=None, help="Path to CA bundle for HTTPS.")
@click.option("--insecure", is_flag=True, help="Skip TLS certificate verification.")
def feedback(node, indicator_id, opinion, ca_cert, insecure):
    """Publish an endorsement or disagreement for an indicator."""
    req_data = {
        "indicator_id": indicator_id,
        "opinion": opinion,
    }

    try:
        resp = httpx.post(
            f"{node.rstrip('/')}/feedback",
            json=req_data,
            headers=_operator_headers(),
            timeout=10.0,
            verify=_resolve_verify(ca_cert, insecure),
        )
    except httpx.RequestError as e:
        click.secho(f"Error connecting to node daemon: {e}", fg="red")
        sys.exit(1)

    if resp.status_code != 200:
        click.secho(f"Failed to publish feedback ({resp.status_code}): {resp.text}", fg="red")
        sys.exit(1)

    res = resp.json()
    click.secho("Feedback published successfully.", fg="green")
    click.echo(f"  Message ID:   {res.get('message_id')}")
    click.echo(f"  Target ID:    {indicator_id}")
    click.echo(f"  Verdict:      {opinion}")
    click.secho(f"\n{ADVISORY_DISCLAIMER}", fg="yellow")


@cli.command()
@click.option("--node", default="http://localhost:8001", help="URL of the local SwarmSec node daemon.")
@click.option("--pattern", required=True, help="Indicator pattern to query.")
@click.option("--ca-cert", type=click.Path(exists=True), default=None, help="Path to CA bundle for HTTPS.")
@click.option("--insecure", is_flag=True, help="Skip TLS certificate verification.")
def query(node, pattern, ca_cert, insecure):
    """Query local trust ranking and corroboration breakdown for an indicator."""
    try:
        resp = httpx.get(
            f"{node.rstrip('/')}/query",
            params={"pattern": pattern},
            headers=_operator_headers(),
            timeout=10.0,
            verify=_resolve_verify(ca_cert, insecure),
        )
    except httpx.RequestError as e:
        click.secho(f"Error connecting to node daemon: {e}", fg="red")
        sys.exit(1)

    if resp.status_code == 404:
        click.secho(f"Indicator not found on local node: {pattern}", fg="yellow")
        click.secho(f"\n{ADVISORY_DISCLAIMER}", fg="yellow")
        sys.exit(1)
    elif resp.status_code != 200:
        click.secho(f"Query error ({resp.status_code}): {resp.text}", fg="red")
        sys.exit(1)

    data = resp.json()
    score = data.get("local_corroboration_score", 0.0)
    status = data.get("status", "UNKNOWN")
    sources = data.get("independent_sources", 0)
    flags = data.get("flags", [])

    click.echo("=" * 68)
    click.secho("SwarmSec Local Corroboration & Trust Ranking Report", bold=True, fg="cyan")
    click.echo("=" * 68)
    click.echo(f"  Pattern:                 {pattern}")

    if score >= HIGH_CORROBORATION_THRESHOLD:
        score_color = "green"
    elif score >= MEDIUM_CORROBORATION_THRESHOLD:
        score_color = "yellow"
    else:
        score_color = "red"

    click.echo("  Trust Ranking:           ", nl=False)
    click.secho(f"{score:.2f}", bold=True, fg=score_color)
    click.echo(f"  Status:                  {status}")
    click.echo(f"  Independent Sources:     {sources}")

    if data.get("warning"):
        click.secho(f"  Warning:                 {data['warning']}", fg="red", bold=True)
    if "feedback_downweighted" in flags:
        click.echo("  Down-Weighting Status:   ", nl=False)
        click.secho("TRIGGERED (correlated-evidence down-weighting)", bold=True, fg="red")
        click.echo("  Annotation:              Dense cluster or mutual endorsement detected by formula.")
    elif "feed_overlap" in flags:
        click.echo("  Down-Weighting Status:   ", nl=False)
        click.secho("FLAGGED (feed overlap)", bold=True, fg="yellow")
        click.echo("  Annotation:              Reports share common public feed reference.")
    else:
        click.echo("  Down-Weighting Status:   ", nl=False)
        click.secho("CLEAN (independent observations)", fg="green")

    click.echo("-" * 68)
    click.secho(ADVISORY_DISCLAIMER, fg="yellow")
    click.echo("=" * 68)


@cli.command()
@click.option("--node", default="http://localhost:8001", help="URL of the local SwarmSec node daemon.")
@click.option("--ca-cert", type=click.Path(exists=True), default=None, help="Path to CA bundle for HTTPS.")
@click.option("--insecure", is_flag=True, help="Skip TLS certificate verification.")
def feed(node, ca_cert, insecure):
    """Display the full ranked threat intelligence feed with annotations."""
    try:
        resp = httpx.get(
            f"{node.rstrip('/')}/feed",
            headers=_operator_headers(),
            timeout=10.0,
            verify=_resolve_verify(ca_cert, insecure),
        )
    except httpx.RequestError as e:
        click.secho(f"Error connecting to node daemon: {e}", fg="red")
        sys.exit(1)

    if resp.status_code != 200:
        click.secho(f"Failed to fetch feed ({resp.status_code}): {resp.text}", fg="red")
        sys.exit(1)

    data = resp.json()
    indicators = data.get("ranked_indicators", [])

    click.echo("=" * 78)
    click.secho("SwarmSec Local Threat Intelligence Feed — Ranked by Corroboration", bold=True, fg="cyan")
    click.echo(f"Total Indicators: {len(indicators)}  |  Total Messages: {data.get('total_messages', 0)}")
    click.echo("=" * 78)

    if not indicators:
        click.echo("No threat indicators observed yet.")
    else:
        header = f"{'Rank':<6} {'Score':<8} {'Sources':<9} {'Downweighted':<14} {'Pattern'}"
        click.secho(header, bold=True)
        click.echo("-" * 78)

        for idx, item in enumerate(indicators, 1):
            score = item.get("local_corroboration_score", 0.0)
            sources = item.get("independent_sources", 0)
            pattern = printable(item.get("pattern", ""))
            dw = item.get("downweighted", False) or ("feedback_downweighted" in item.get("flags", []))
            dw_str = "YES (PENALTY)" if dw else "NO"

            rank_str = f"#{idx:<4}"
            score_str = f"{score:<7.2f}"
            sources_str = f"{sources:<8}"
            dw_formatted = f"{dw_str:<13}"

            line = f"{rank_str} {score_str} {sources_str} {dw_formatted} {pattern}"
            if item.get("warning"):
                line += click.style("  " + item["warning"], fg="red")
            if dw:
                click.secho(line, fg="red")
            elif score >= HIGH_CORROBORATION_THRESHOLD:
                click.secho(line, fg="green")
            elif score >= MEDIUM_CORROBORATION_THRESHOLD:
                click.secho(line, fg="yellow")
            else:
                click.echo(line)

    click.echo("-" * 78)
    click.secho(ADVISORY_DISCLAIMER, fg="yellow")
    click.echo("=" * 78)


@cli.command()
@click.option("--node", default="http://localhost:8001", help="URL of the local SwarmSec node daemon.")
@click.option("--once", is_flag=True, help="Render dashboard once and exit.")
@click.option("--refresh-rate", default=1.0, type=float, help="Refresh interval in seconds.")
def dashboard(node, once, refresh_rate):
    """Launch the terminal live dashboard."""
    from swarmsec.cli.dashboard import render_dashboard_once, run_live_dashboard
    if once:
        render_dashboard_once(node)
    else:
        run_live_dashboard(node, refresh_rate=refresh_rate)


if __name__ == "__main__":
    cli()

