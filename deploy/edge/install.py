# SPDX-License-Identifier: EUPL-1.2
"""Prepare a ReliKey edge pod: secrets, the enrolment key, Warpgate's first setup and the agent's configuration.

    python deploy/edge/install.py --edge plant-a --desk https://keyclerk.example --desk-ca desk-ca.pem \
        --bundle-key <64 hex, read out by the desk operator> --officer-key <64 hex> [--engine podman] \
        [--sso-issuer https://id.example/realms/relikey --sso-secret-file warpgate-plant-a.secret [--sso-ca front-ca.crt]] [--lab]

Writes deploy/secrets/ (git-ignored, files 0600 owned by the agent's uid 65532), runs Warpgate's unattended setup
once in its volume, and prints the enrolment key to enrol at the desk. Then: `podman compose -f deploy/edge/compose.yaml
up -d` (with `--lab`, also `-f deploy/edge/compose.lab.yaml`). Nothing here is secret-free: never commit deploy/secrets/.

With --sso-issuer, Warpgate signs people in at the core's broker (decision 0010) through the client the core made
for this edge (deploy/core/add_edge.py): authentication only. No roles claim is read; role_mappings holds one key no
identity provider sends, and Warpgate creates no users (the agent provisions them from signed leases). From Warpgate
0.31.0 a sign-in without a roles claim removes the mapped roles only (warp-tech/warpgate#2980), here the unused
sso-unused; the roles the agent grants from leases are outside the mapping and stay. --sso-ca is
for a broker behind the core's local CA. SSL_CERT_FILE is process-wide in Warpgate (its rustls native roots, OpenSSL
for RDP, the S3 client for recordings), so it names a bundle of the public roots plus that CA, never the CA alone:
the public roots come from --ca-bundle, or certifi, or the host's bundle.

With --enrol-code-file (decision 0026 point 15), the edge also enrols into its fleet: the file holds the one-time code
from the fleet page (carried as a QR code or on a USB stick, never typed, never on the command line). The installer
presents this edge's enrolment key with proof of the code's secret, over TLS that trusts only the fleet's CA the
code pins (this needs Python 3.13 or later), and prints the key's fingerprint for whoever reads it to the approving
officer. Nothing is admitted until an officer approves with their passkey. To present again for an installed edge (the fleet was unreachable, say):

    python deploy/edge/install.py enrol --code-file <the code's file>

The enrolment key lives in deploy/secrets/keys/, mounted writable at /etc/relikey/keys, because a key rotation renames
the staged key over it there (#134). An edge installed before that moves its key once, then recreates the agent:

    python deploy/edge/install.py move-keys

agent.json belongs to the agent's user (0600), so it is changed through the installer, never by hand: the settings the
guides ask for (mode, the site key's pin, the metrics directory, the phoned-unlock options), each checked, written
whole, given back to the agent. Then recreate the agent:

    python deploy/edge/install.py config show
    python deploy/edge/install.py config set mode=shadow pins.site_key=<64 hex> [--engine docker]
"""
import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[2]
SECRETS = ROOT / "deploy" / "secrets"
KEYS = "keys"                  # deploy/secrets/keys: the agent's writable key directory, /etc/relikey/keys (#134)
KEY = f"{KEYS}/enrolment.key"
UNLOCK_KEY = f"{KEYS}/unlock.key"   # this node's phoned-unlock key, P-256 (decision 0030; kc-unlock-v2)
LEGACY_KEY = "enrolment.key"   # before #134: a single read-only file mount, where a rotation could not finish
COMPOSE = ROOT / "deploy" / "edge" / "compose.yaml"
COMPOSE_LAB = ROOT / "deploy" / "edge" / "compose.lab.yaml"
AGENT_UID = 65532


def pinned_busybox(image_file: Path) -> str:
    """The busybox the agent image builds from, with its digest (the core's install.py reads its image file the same
    way): the helper containers below run that same reference, so a moved tag cannot change what runs with the secrets
    or Warpgate's volume mounted, and Dependabot's update of the image file updates them too."""
    m = re.search(r"^FROM\s+(?:--platform=\S+\s+)?(\S+/busybox:\S+@sha256:[0-9a-f]{64})", image_file.read_text(encoding="utf-8"), re.M)
    if not m:
        sys.exit(f"{image_file}: no busybox base pinned by digest")
    return m.group(1)


BUSYBOX = pinned_busybox(ROOT / "deploy" / "edge" / "Dockerfile.agent")


def write(name: str, text: str, owner: int | None = AGENT_UID) -> Path:
    p = SECRETS / name
    p.unlink(missing_ok=True)   # replaced, not opened: a re-run cannot write a file fix_owners gave the agent
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    if owner is not None and hasattr(os, "chown"):
        try:
            os.chown(p, owner, owner)
        except PermissionError:
            pass                # fix_owners: busybox under rootful docker, a note otherwise
    return p


AGENT_READS = ("agent.json", KEYS, KEY, UNLOCK_KEY,
               "warpgate.token")   # compose.yaml: mounted into the agent (AGENT_UID)
# Mounted into the agent too, but not secret: written 0644, so the agent reads them as "other" under any engine and
# owner mode (rc.3 walk R3: desk-ca.pem, 0600 and the installing user's on rootless podman, stopped the agent).
AGENT_PUBLIC = ("desk-ca.pem", "governed-roles.json")
FRONT_READS = ("front.key",)   # the front's key: root in the front's container (Caddy's image runs as root, no caps)


def keys_dir() -> Path:
    """deploy/secrets/keys, 0700 and the agent's: a rotation writes the old key and renames the next one there."""
    d = SECRETS / KEYS
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    if hasattr(os, "chown"):
        try:
            os.chown(d, AGENT_UID, AGENT_UID)
        except PermissionError:
            pass                # fix_owners
    return d


def replace_text(p: Path, text: str) -> None:
    """Write p whole through a temporary file in its directory: fsync, then one rename (never truncated in place)."""
    tmp = p.with_name(p.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, p)


def is_there(p: Path) -> bool:
    """Whether a file is there, also when the installing user may no longer look: after fix_owners the key directory is
    the agent's (0700), and Path.exists() raises there on Python 3.13 (rc.5 check X4, #186)."""
    try:
        return p.exists()
    except PermissionError:
        return True


def read_agent_file(engine: str, p: Path) -> str:
    """A file fix_owners gave the agent, read without changing its owner: in the user namespace on rootless podman, by
    the pinned busybox under docker."""
    try:
        return p.read_text(encoding="utf-8")
    except PermissionError:
        pass
    if engine == "podman":
        cmd = [engine, "unshare", "cat", str(p)]
    else:
        cmd = [engine, "run", "--rm", "-v", f"{SECRETS}:/s:ro", BUSYBOX, "cat", "/s/" + p.relative_to(SECRETS).as_posix()]
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout


def reclaim(engine: str) -> None:
    """The files fix_owners gave the agent, back to the installing user before a run rewrites them (--re-key): it can
    neither replace nor remove what the agent owns (rc.5 check X4, #186). fix_owners gives them back at the end."""
    if not hasattr(os, "geteuid") or os.geteuid() == 0:
        return
    names = [f for f in AGENT_READS if "/" not in f and is_there(SECRETS / f)]
    if not names:
        return
    if engine == "podman":
        subprocess.run([engine, "unshare", "chown", "-R", "0:0"] + [str(SECRETS / f) for f in names], check=True)
    else:
        subprocess.run([engine, "run", "--rm", "-v", f"{SECRETS}:/s", BUSYBOX, "chown", "-R",
                        f"{os.getuid()}:{os.getgid()}"] + [f"/s/{f}" for f in names], check=True)


def fix_owners(engine: str) -> None:
    """Rootful docker run by a non-root user: the agent (AGENT_UID) cannot read the 0600 files the installing user
    owns, and chown needs root (full-stack run 2; the core's install.py has the same pass). The pinned busybox sets
    them. Rootless podman maps the user to the containers' root and AGENT_UID to a subuid: `podman unshare` sets the
    same owners in that mapping, and makes the agent's state volume the agent's, 0700, before compose first mounts it
    (a new podman volume does not take the image directory's owner and mode, and the agent refuses a state directory
    others can read: fresh-install walk of v0.3.0-rc.2, F11 and F13)."""
    if not hasattr(os, "geteuid") or os.geteuid() == 0:
        return                  # root: write() set the owners itself
    if engine == "podman":
        script = " && ".join([f"chown -R {AGENT_UID}:{AGENT_UID} '{SECRETS / f}'" for f in AGENT_READS
                              if is_there(SECRETS / f)] +
                             [f"chown 0:0 '{SECRETS / f}' && chmod 600 '{SECRETS / f}'" for f in FRONT_READS
                              if (SECRETS / f).exists()])
        if script:
            subprocess.run([engine, "unshare", "sh", "-c", script], check=True)
        state_volume(engine)
        return
    script = " && ".join([f"chown {AGENT_UID}:{AGENT_UID} /s/{f}" for f in AGENT_READS] +
                         [f"chown 0:0 /s/{f} && chmod 600 /s/{f}" for f in FRONT_READS])
    subprocess.run([engine, "run", "--rm", "-v", f"{SECRETS}:/s", BUSYBOX, "sh", "-c", script],
                   check=True)


STATE_VOLUME = ("relikey-edge", "agent")   # compose.yaml: name: relikey-edge, the volume `agent` at /var/lib/relikey


WARPGATE_VOLUME = "relikey-edge_warpgate"


def warpgate_setup_needed(engine: str, re_key: bool) -> bool:
    """Whether Warpgate's first setup must run. Warpgate refuses it over an existing configuration ("Config file
    already exists"), and --re-key died there with a traceback over every installed edge (rc.5 check X3, #186). An
    existing configuration is kept with --re-key (its users, targets, recordings; the admin token comes from the
    environment, so a new one still takes effect), and refused without it, before anything is written."""
    if subprocess.run([engine, "volume", "exists", WARPGATE_VOLUME], capture_output=True).returncode != 0:
        return True
    probe = subprocess.run([engine, "run", "--rm", "-v", f"{WARPGATE_VOLUME}:/data:ro", BUSYBOX, "test", "-f",
                            "/data/warpgate.yaml"], capture_output=True)
    if probe.returncode != 0:
        return True
    if re_key:
        print(f"Warpgate's configuration in {WARPGATE_VOLUME} is kept (its users, targets and recordings); "
              "the edge gets a new enrolment key and admin token")
        return False
    sys.exit(f"Warpgate's volume {WARPGATE_VOLUME} already holds a configuration, from an earlier install of an edge "
             "here; nothing was written. To keep it (its users, targets and recordings) with a new enrolment key, "
             f"add --re-key; for a fresh Warpgate, remove the volume first ({engine} volume rm {WARPGATE_VOLUME}; "
             "its recordings go with it)")


def state_volume(engine: str) -> None:
    """Rootless podman: the agent's state volume, created here with compose's own labels when it does not exist yet,
    owned by the agent and 0700 (F13). An existing volume keeps its contents; only its owner and mode are set."""
    project, vol = STATE_VOLUME
    name = f"{project}_{vol}"
    if subprocess.run([engine, "volume", "exists", name]).returncode != 0:
        subprocess.run([engine, "volume", "create", "--label", f"com.docker.compose.project={project}",
                        "--label", f"com.docker.compose.volume={vol}", name], check=True, capture_output=True)
    mount = subprocess.run([engine, "volume", "inspect", "--format", "{{.Mountpoint}}", name], check=True,
                           capture_output=True, text=True).stdout.strip()
    subprocess.run([engine, "unshare", "sh", "-c", f"chown {AGENT_UID}:{AGENT_UID} '{mount}' && chmod 0700 '{mount}'"],
                   check=True)


def sso_label(given: str | None, issuer: str) -> str:
    """The words on Warpgate's sign-in button: the site's own, or Sign in with the broker's host name."""
    if given and given.strip():
        return given.strip()[:60]
    return f"Sign in with {urlparse(issuer).hostname or 'your organisation'}"


def public_roots(given: str | None) -> bytes:
    """The public roots Warpgate keeps when SSL_CERT_FILE adds the core's CA: a bundle without them would silently
    break its other TLS clients (recording upload, public HTTPS targets, a public identity provider)."""
    paths = [given] if given else []
    try:
        import certifi
        paths.append(certifi.where())
    except ImportError:
        pass
    paths += ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"]
    for p in paths:
        if p and Path(p).is_file():
            data = Path(p).read_bytes()
            if data.count(b"BEGIN CERTIFICATE") >= 50:   # a real public set, not a stray single certificate
                return data
            if given:
                sys.exit(f"--ca-bundle {p}: fewer than 50 certificates, not a public root set, and Warpgate's other "
                         "TLS clients would lose the public roots; give a full bundle (certifi's, or the host's)")
    sys.exit("--sso-ca needs the public roots beside it: pass --ca-bundle, or install certifi")


CODE_PREFIX = "relikey-enrol-v1:"
PRESENT_CONTEXT = "relikey-enrol-present-v1"   # fleet/internal/enrol: the edge's signature over fleet, slot, commitment
CODE_NEXT_STEP = (f"check that the file holds the code exactly as the fleet page issued it (one line starting "
                  f"{CODE_PREFIX}), or ask the fleet's operator to open a new slot on the fleet page for a new code")


def parse_code(text: str) -> dict:
    """The enrolment code as the fleet page gives it (fleet/internal/enrol ParseCode). Errors never repeat the code:
    its secret is single-use and is never logged or printed. They say what to do next: the file may be damaged in
    transit, or hold something else; a new code comes from the fleet page."""
    text = text.strip()
    try:
        if not text.startswith(CODE_PREFIX):
            raise ValueError
        raw = text[len(CODE_PREFIX):]
        code = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
    except (ValueError, TypeError):
        raise ValueError(f"not a ReliKey enrolment code: {CODE_NEXT_STEP}") from None
    if not isinstance(code, dict):
        raise ValueError(f"not a ReliKey enrolment code: {CODE_NEXT_STEP}")
    fields = {k: code.get(k) for k in ("fleet", "url", "pin", "anchor", "slot", "secret")}
    if (not all(isinstance(v, str) and v for v in fields.values()) or not fields["url"].startswith("https://")
            or len(fields["pin"]) != 64 or len(fields["anchor"]) != 64):
        raise ValueError(f"the enrolment code lacks the fleet's address, pin, anchor, slot or secret: {CODE_NEXT_STEP}")
    return fields


def fingerprint(key: bytes) -> str:
    """How the edge's screen shows its key (fleet/internal/enrol Fingerprint): base32 of sha256, in groups of four."""
    enc = base64.b32encode(hashlib.sha256(key).digest()).decode().rstrip("=")
    return " ".join(enc[i:i + 4] for i in range(0, len(enc), 4))


def presentation(code: dict, seed: bytes) -> dict:
    """The edge's key, the code's secret, and the key's signature over the fleet, the slot and the secret's
    commitment (proof of possession, 0026 point 24)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    commitment = hashlib.sha256(code["secret"].encode()).hexdigest()
    msg = "\n".join([PRESENT_CONTEXT, code["fleet"], code["slot"], commitment]).encode()
    return {"slot": code["slot"], "key": priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex(),
            "secret": code["secret"], "sig": priv.sign(msg).hex()}


def require_ca_pin_support() -> None:
    """Enrolment by code needs Python 3.13: the code pins the fleet's CA (0026 point 27), and only from 3.13 does ssl
    give the chain the fleet presents, where that CA is found; before it, only the leaf can be read."""
    if sys.version_info < (3, 13):
        raise SystemExit(f"enrolment by code needs Python 3.13 or later (this is {sys.version.split()[0]}): the code "
                         "pins the fleet's CA, and only Python 3.13's ssl reads the chain the fleet presents to find "
                         "it. Install Python 3.13 or later (Debian 13 and current Raspberry Pi OS ship it), then run "
                         "the installer with it")


def is_ca(der: bytes) -> bool:
    from cryptography import x509
    try:
        return x509.load_der_x509_certificate(der).extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False


def pinned_context(host: str, port: int, pin: str, timeout: float = 20) -> ssl.SSLContext:
    """A TLS context that trusts only the CA the code pins (0026 point 27): the chain the fleet presents is read once,
    the certificate whose sha256 is the pin becomes the only root, and the real connection is verified against it,
    the host name included. A chain without it is refused, and so is a pinned certificate that is not a CA."""
    require_ca_pin_support()
    probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    probe.check_hostname, probe.verify_mode = False, ssl.CERT_NONE   # only to read the chain; nothing is sent
    probe.minimum_version = ssl.TLSVersion.TLSv1_3
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with probe.wrap_socket(raw, server_hostname=host) as t:
            chain = t.get_unverified_chain()   # the whole chain the fleet sent (Python 3.13)
    for der in chain or []:   # DER bytes, as the fleet sent them
        if hashlib.sha256(der).hexdigest() == pin.lower():
            if not is_ca(der):
                raise ssl.SSLError("the code pins a certificate that is not a CA: a code pins the fleet's CA, never "
                                   "its leaf. Ask for a new code")
            ctx = ssl.create_default_context(cadata=der)   # this certificate alone; no system roots
            ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN   # the pinned certificate is the root, CA or not
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            return ctx
    raise ssl.SSLError("the fleet's certificate chain does not hold the pinned certificate: "
                       "not the fleet the code names")


def present(code: dict, seed: bytes, timeout: float = 20) -> str:
    """Presents this edge's key for its slot and returns the key's fingerprint. Raises SystemExit with what to do."""
    u = urlparse(code["url"])
    host, port = u.hostname, u.port or 443
    body = presentation(code, seed)
    try:
        ctx = pinned_context(host, port, code["pin"], timeout)
        conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=timeout)
        conn.request("POST", u.path or "/", body=json.dumps(body), headers={"Content-Type": "application/json"})
        status = conn.getresponse().status   # the body is not read: nothing the fleet says is acted on
        conn.close()
    except (OSError, ssl.SSLError) as e:
        raise SystemExit(f"enrolment: could not reach the fleet at {host}:{port} with its pinned certificate "
                         f"({e}). Check the address and the network, then: python deploy/edge/install.py enrol "
                         "--code-file ...") from None
    if status == 204:
        return fingerprint(bytes.fromhex(body["key"]))
    if status == 409:
        raise SystemExit("slot already taken: another key was presented for this slot. Tell the officer who opened it; "
                         "the fleet keeps the first key and shows the second")
    if status == 429:
        raise SystemExit("the fleet takes few enrolments a minute: try again in a minute (enrol --code-file ...)")
    raise SystemExit(f"the fleet refused the presentation ({status}): the code may have expired, been used, or not "
                     "be this fleet's. Ask for a new code; the reason is in the fleet's evidence log")


def enrol_by_code(code_file: str, seed: bytes) -> None:
    """Enrols this edge into the fleet its code names, and prints the fingerprint (shown only after presenting)."""
    require_ca_pin_support()
    code = parse_code(Path(code_file).read_text(encoding="utf-8"))
    fp = present(code, seed)
    print(f"enrolment into fleet {code['fleet']}: key presented. Read this fingerprint from this screen to the "
          f"approving officer, who types 16 of its characters (not the last 16) or all of it:\n  {fp}")


def enrol_main(argv: list[str]) -> int:
    a = argparse.ArgumentParser(prog="install.py enrol", description="present this installed edge's key to its fleet")
    a.add_argument("--code-file", required=True, help="the file holding the enrolment code from the fleet page")
    a.add_argument("--engine", default="podman", help="as for the install: reads the key the agent owns")
    o = a.parse_args(argv)
    keyfile = SECRETS / KEY if is_there(SECRETS / KEY) else SECRETS / LEGACY_KEY
    try:
        seed = bytes.fromhex(read_agent_file(o.engine, keyfile).strip())
    except (OSError, ValueError, subprocess.CalledProcessError):
        sys.exit(f"{keyfile}: no enrolment key to present; install the edge first (with --enrol-code-file)")
    try:
        enrol_by_code(o.code_file, seed)
    except (OSError, ValueError) as e:
        sys.exit(f"--code-file {o.code_file}: {e}")
    return 0


SITE_FILES = ("host-ed25519", "site.crt", "site.key")   # what people's clients see, the same on an edge's nodes


def site_host_key() -> tuple[str, str]:
    """A new Ed25519 SSH host key for the site: the OpenSSH private key and its SHA256 fingerprint."""
    import base64
    import hashlib
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
    k = Ed25519PrivateKey.generate()
    pem = k.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption()).decode()
    blob = base64.b64decode(k.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).split()[1])
    return pem, "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def with_site_keys(wg: dict) -> dict:
    """Warpgate's configuration reading its SSH host key from /data/keys, where apply_site_keys puts the site's key:
    Warpgate imports a host-ed25519 file found there into its database at start (0028, evidence E3)."""
    wg.setdefault("ssh", {})["keys"] = "/data/keys"
    return wg


def apply_site_keys(engine: str, d: Path) -> None:
    """The site's SSH host key into Warpgate's volume (owned as Warpgate's own key) and its configuration; the site's
    certificate and key for the front. Warpgate's own certificate stays the front's root towards Warpgate."""
    missing = [f for f in SITE_FILES if not (d / f).is_file()]
    if missing:
        sys.exit(f"--site-keys {d}: {', '.join(missing)} missing; make the set on the active node with "
                 f"python deploy/edge/install.py site-keys --out DIR and carry DIR here whole")
    import yaml
    busybox = [engine, "run", "--rm", "-i", "-v", "relikey-edge_warpgate:/data", BUSYBOX]
    own = "chown $(stat -c %u:%g /data/tls.key.pem)"
    subprocess.run(busybox + ["sh", "-c", f"umask 077 && mkdir -p /data/keys && cat > /data/keys/host-ed25519 && "
                              f"{own} /data/keys /data/keys/host-ed25519"],
                   input=(d / "host-ed25519").read_bytes(), check=True)
    wg = yaml.safe_load(subprocess.run(busybox + ["cat", "/data/warpgate.yaml"], capture_output=True, check=True).stdout)
    subprocess.run(busybox + ["sh", "-c", f"umask 077 && cat > /data/warpgate.yaml.new && {own} /data/warpgate.yaml.new"
                              " && mv /data/warpgate.yaml.new /data/warpgate.yaml"],
                   input=yaml.safe_dump(with_site_keys(wg)).encode(), check=True)
    write("front.crt", (d / "site.crt").read_text(encoding="utf-8"), owner=None)
    (SECRETS / "front.crt").chmod(0o644)
    write("front.key", (d / "site.key").read_text(encoding="utf-8"), owner=None)


def front_key(engine: str) -> str:
    """The front's key. A rootful engine (docker) writes it as the front container's root, 0600, so the installing user
    cannot read it directly: it is then read through the engine, as apply_site_keys writes Warpgate's volume (spare
    walk, 2026-11-30)."""
    try:
        return (SECRETS / "front.key").read_text(encoding="utf-8")
    except PermissionError:
        r = subprocess.run([engine, "run", "--rm", "-v", f"{SECRETS}:/s:ro", BUSYBOX, "cat", "/s/front.key"],
                           capture_output=True, text=True)
        if r.returncode != 0 or "PRIVATE KEY" not in r.stdout:
            why = r.stderr.strip()[:300] or "no key in its output"
            sys.exit(f"{SECRETS / 'front.key'}: not readable by this user, nor through {engine}: {why}. Run site-keys "
                     f"with --engine set to the engine this edge runs on; on a host enforcing SELinux the engine may be "
                     f"refused the mount: run it as the user who owns the file instead")
        return r.stdout


def _int_in(lo: int, hi: int):
    def check(v: str) -> int:
        if not re.fullmatch(r"[0-9]{1,5}", v) or not lo <= int(v) <= hi:
            raise ValueError(f"a whole number from {lo} to {hi}")
        return int(v)
    return check


def _bool(v: str) -> bool:
    if v not in ("true", "false"):
        raise ValueError("true or false")
    return v == "true"


def _one_of(*allowed: str):
    def check(v: str) -> str:
        if v not in allowed:
            raise ValueError(" or ".join(allowed))
        return v
    return check


def _hex64_or_empty(v: str) -> str:
    if v and not re.fullmatch(r"[0-9a-f]{64}", v):
        raise ValueError("64 lower-case hex characters (the key's public half), or empty to remove it")
    return v


def _abs_path_or_empty(v: str) -> str:
    if v and not (v.startswith("/") and re.fullmatch(r"/[A-Za-z0-9._/-]*", v) and ".." not in v.split("/")):
        raise ValueError("an absolute path inside the agent's container, or empty to turn it off")
    return v


def _path_under(*dirs: str):
    def check(v: str) -> str:
        if v and not (any(v.startswith(d) for d in dirs) and re.fullmatch(r"/[A-Za-z0-9._/-]*", v)
                      and ".." not in v.split("/")):
            raise ValueError(f"a file under {' or '.join(dirs)} (the agent's state or key directory), or empty")
        return v
    return check


# What config set may change: the settings the guides ask an operator for, each with the agent's own bounds (the agent
# checks them again at start). The enrolment's keys and pins (bundle, officer, bastion) are never set this way; the
# desk's certificate pin is, after the core's front is renewed (operations guide), as the installer printed it.
CONFIG_KEYS = {
    "mode": _one_of("shadow", "enforce"),
    "pins.site_key": _hex64_or_empty,
    "metrics_dir": _abs_path_or_empty,
    "unlock.self_service": _bool,
    "unlock.require_pin": _bool,
    "unlock.max_minutes": _int_in(1, 1440),
    "unlock.challenge_minutes": _int_in(10, 30),
    "unlock.wrong_per_hour": _int_in(1, 10),
    "unlock.lockout_minutes": _int_in(10, 1440),
    "next_enrolment_key_file": _path_under("/var/lib/relikey/", "/etc/relikey/keys/"),   # a key rotation (#26, #134)
    "rotation_statement_file": _path_under("/var/lib/relikey/", "/etc/relikey/keys/"),
    "clerk.pin_sha256": _hex64_or_empty,
}


def read_agent_json(engine: str) -> str:
    """agent.json as the agent's user owns it: directly when this user may read it (root, or before fix_owners ran),
    else in the engine's own mapping, as fix_owners writes it (podman unshare; busybox under rootful docker)."""
    p = SECRETS / "agent.json"
    try:
        return p.read_text(encoding="utf-8")
    except PermissionError:
        pass
    if engine == "podman":
        cmd = [engine, "unshare", "cat", str(p)]
    else:
        cmd = [engine, "run", "--rm", "-v", f"{SECRETS}:/s:ro", BUSYBOX, "cat", "/s/agent.json"]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"{p}: not readable by this user, nor through {engine}: {r.stderr.strip()[:300] or 'no output'}. Run "
                 "config with --engine set to the engine this edge runs on")
    return r.stdout


def apply_config(cfg: dict, pairs: list[str]) -> list[str]:
    """Sets each KEY=VALUE on cfg after checking it; returns what changed, as lines to print. Nothing changes when any
    pair is refused."""
    changes, staged = [], []
    for pair in pairs:
        key, sep, raw = pair.partition("=")
        if not sep or key not in CONFIG_KEYS:
            sys.exit(f"config set {pair!r}: KEY=VALUE with KEY one of {', '.join(CONFIG_KEYS)}; other settings "
                     "change only by installing again (keys and pins are the enrolment's)")
        try:
            value = CONFIG_KEYS[key](raw)
        except ValueError as e:
            sys.exit(f"config set {key}: {raw!r} is not {e}")
        staged.append((key, value))
    for key, value in staged:
        node, *rest = key.split(".")
        parent, leaf = (cfg.setdefault(node, {}), rest[0]) if rest else (cfg, node)
        if not isinstance(parent, dict):
            sys.exit(f"agent.json: {node} is not an object; install again")
        old = parent.get(leaf)
        if value == "" and leaf in parent:
            del parent[leaf]
        elif value != "":
            parent[leaf] = value
        changes.append(f"  {key}: {json.dumps(old)} -> {json.dumps(value if value != '' else None)}")
    return changes


def config_main(argv: list[str]) -> int:
    """Shows or changes the agent's settings an operator may change (agent.json belongs to the agent's user)."""
    a = argparse.ArgumentParser(prog="install.py config", description=config_main.__doc__)
    a.add_argument("action", choices=("show", "set"))
    a.add_argument("pairs", nargs="*", metavar="KEY=VALUE", help=f"for set; KEY one of {', '.join(CONFIG_KEYS)}")
    a.add_argument("--engine", default="podman", choices=("podman", "docker"))
    o = a.parse_args(argv)
    if not (SECRETS / "agent.json").exists():
        sys.exit(f"{SECRETS / 'agent.json'}: missing; run this on an installed edge")
    try:
        cfg = json.loads(read_agent_json(o.engine))
    except json.JSONDecodeError as e:
        sys.exit(f"agent.json is not JSON ({e}); install again or restore it from a backup")
    if not isinstance(cfg, dict) or "edge" not in cfg:
        sys.exit("agent.json does not hold an edge's configuration; install again or restore it from a backup")
    if o.action == "show":
        for key in CONFIG_KEYS:
            node, *rest = key.split(".")
            v = (cfg.get(node) or {}).get(rest[0]) if rest else cfg.get(node)
            print(f"{key} = {json.dumps(v)}")
        return 0
    if not o.pairs:
        sys.exit("config set: give at least one KEY=VALUE")
    changes = apply_config(cfg, o.pairs)
    # written whole beside the old one and renamed over it, then given back to the agent's user
    p = SECRETS / "agent.json"
    tmp = SECRETS / f".agent.json.{secrets.token_hex(4)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(cfg, indent=2) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    if hasattr(os, "chown") and hasattr(os, "geteuid") and os.geteuid() == 0:
        os.chown(p, AGENT_UID, AGENT_UID)
    fix_owners(o.engine)
    print("agent.json changed:\n" + "\n".join(changes))
    print(f"then: {o.engine} compose -f {COMPOSE.relative_to(ROOT).as_posix()} up -d --force-recreate agent")
    return 0


def site_keys_main(argv: list[str]) -> int:
    """What people's clients see of an edge (its SSH host key and the front's certificate), the same on its nodes, so
    a cold spare that takes over (decision 0028) shows no new host key and no new certificate."""
    a = argparse.ArgumentParser(prog="install.py site-keys", description=site_keys_main.__doc__)
    g = a.add_mutually_exclusive_group(required=True)
    g.add_argument("--out", help="make the set here on the active node: a new site host key and the front's "
                                 "certificate and key (a directory that does not exist yet)")
    g.add_argument("--apply", help="put a set made with --out on this installed node")
    a.add_argument("--engine", default="podman", choices=("podman", "docker"),
                   help="the engine this edge runs on: it is run as a command, so only these two")
    o = a.parse_args(argv)
    if o.out:
        d = Path(o.out)
        if d.exists():
            sys.exit(f"--out {d}: exists; give a new directory, so no older set is mixed in")
        if not ((SECRETS / "front.crt").is_file() and (SECRETS / "front.key").is_file()):
            sys.exit(f"{SECRETS}: no front certificate and key; run this on an installed node (the active one)")
        # everything is read before the directory exists, so a refusal leaves nothing to clear before the next try
        crt, key = (SECRETS / "front.crt").read_text(encoding="utf-8"), front_key(o.engine)
        pem, fp = site_host_key()
        # The set is written whole into a directory of its own (0700, a name nobody chose) and renamed into place, so a
        # failure half-way (a full disk) leaves no directory and --apply never meets half a key.
        d.parent.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix=f".{d.name}.", dir=d.parent))
        try:
            for name, text in (("host-ed25519", pem), ("site.crt", crt), ("site.key", key)):
                fd = os.open(tmp / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(text)
                    f.flush()
                    os.fsync(f.fileno())
            if d.exists():
                sys.exit(f"--out {d}: appeared while the set was made; give a new directory")
            os.rename(tmp, d)
        except BaseException:
            shutil.rmtree(tmp, ignore_errors=True)
            raise
        print(f"site keys in {d} (secret: keep it as the enrolment key is kept). The site's SSH host key is {fp}.\n"
              f"then: install.py site-keys --apply {d} on this node (clients see the host key change this once), and "
              f"--site-keys {d} when installing the spare")
        return 0
    apply_site_keys(o.engine, Path(o.apply))
    print(f"site keys applied; then: {o.engine} compose -f {COMPOSE.relative_to(ROOT).as_posix()} up -d "
          "--force-recreate warpgate front")
    return 0


def move_keys_main(argv: list[str]) -> int:
    """An edge installed before #134 keeps its key in deploy/secrets/enrolment.key, mounted as a single read-only file
    where a rotation cannot finish. This moves it into deploy/secrets/keys and points agent.json there."""
    a = argparse.ArgumentParser(prog="install.py move-keys", description=move_keys_main.__doc__)
    a.add_argument("--engine", default="podman")
    o = a.parse_args(argv)
    old, new, cfg_file = SECRETS / LEGACY_KEY, SECRETS / KEY, SECRETS / "agent.json"
    if new.exists() and not old.exists():
        print(f"{new}: the key is already in the key directory; nothing to move")
        return 0
    if not old.exists():
        sys.exit(f"{old}: no enrolment key to move; install the edge first (python deploy/edge/install.py ...)")
    if new.exists():
        sys.exit(f"both {old} and {new} exist: keep the one the desk knows (compare its public key with the desk's "
                 f"edge record), move the other out of deploy/secrets, and run this again")
    try:
        cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        sys.exit(f"{cfg_file}: {e}; the agent's configuration is needed to point it at the moved key")
    staged = [k for k in ("next_enrolment_key_file", "rotation_statement_file") if cfg.get(k)]
    if staged:
        sys.exit(f"agent.json stages a rotation ({', '.join(staged)}): remove both settings first (it could not "
                 f"finish from the old place), run this again, then stage the rotation in /etc/relikey/keys")
    keys_dir()
    os.replace(old, new)
    cfg["enrolment_key_file"] = "/etc/relikey/" + KEY
    replace_text(cfg_file, json.dumps(cfg, indent=1) + "\n")
    fix_owners(o.engine)
    print(f"moved the enrolment key to {new} and pointed agent.json at it; then: {o.engine} compose -f "
          f"{COMPOSE.relative_to(ROOT).as_posix()} up -d --force-recreate agent")
    return 0


def new_unlock_key() -> str:
    """A software P-256 unlock key as the agent reads it (relikey-agent unlock-keygen): its scalar in 64 hex."""
    from cryptography.hazmat.primitives.asymmetric import ec
    return format(ec.generate_private_key(ec.SECP256R1()).private_numbers().private_value, "064x")


def unlock_public(scalar_hex: str) -> str:
    """The public half as KeyClerk writes it: the uncompressed SEC1 point (65 bytes), base64url without padding."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    k = ec.derive_private_key(int(scalar_hex.strip(), 16), ec.SECP256R1())
    raw = k.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def check_desk_unlock_key(s: str) -> str:
    """The desk's unlock key as GET /edge-key gives it (unlock_key, kc-unlock-v2): an uncompressed P-256 point."""
    from cryptography.hazmat.primitives.asymmetric import ec
    why = ("--desk-unlock-key: the desk's unlock key as the core's install.py printed it (GET /api/v1/edge-key, "
           "unlock_key): 87 base64url characters, an uncompressed P-256 point")
    if not re.fullmatch(r"[A-Za-z0-9_-]{87}", s or ""):
        sys.exit(why)
    raw = base64.urlsafe_b64decode(s + "=")
    if len(raw) != 65 or raw[0] != 4:
        sys.exit(why)
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
    except ValueError:
        sys.exit(why)
    return s


def unlock_key_main(argv: list[str]) -> int:
    """Phoned unlock on an edge installed before it (decision 0030): makes this node's unlock key if it has none,
    pins the desk's unlock key in agent.json, and prints the node's unlock key for the officer's rotation statement."""
    a = argparse.ArgumentParser(prog="install.py unlock-key", description=unlock_key_main.__doc__)
    a.add_argument("--desk-unlock-key", required=True,
                   help="the desk's unlock key, as the core's install.py printed it")
    a.add_argument("--engine", default="podman")
    o = a.parse_args(argv)
    desk = check_desk_unlock_key(o.desk_unlock_key)
    cfg_file = SECRETS / "agent.json"
    try:
        cfg = json.loads(read_agent_file(o.engine, cfg_file))
    except (OSError, ValueError, subprocess.CalledProcessError) as e:
        sys.exit(f"{cfg_file}: {e}; install the edge first (python deploy/edge/install.py ...)")
    keys_dir()
    made = not is_there(SECRETS / UNLOCK_KEY)
    if made:
        write(UNLOCK_KEY, new_unlock_key() + "\n")
    scalar = read_agent_file(o.engine, SECRETS / UNLOCK_KEY)
    cfg["unlock"] = {**cfg.get("unlock", {}), "key_file": "/etc/relikey/" + UNLOCK_KEY, "desk_key": desk}
    write("agent.json", json.dumps(cfg, indent=1) + "\n")
    fix_owners(o.engine)
    print(f"this node's unlock key{' (new)' if made else ''}: {unlock_public(scalar)}\n"
          "the desk learns it from a rotation statement naming it (the officer proposes rotate_edge with --unlock-key, "
          "the edge cosigns with relikey-agent cosign -unlock-key /etc/relikey/" + UNLOCK_KEY + "); then: "
          f"{o.engine} compose -f {COMPOSE.relative_to(ROOT).as_posix()} up -d --force-recreate agent")
    return 0


NEEDS = {"yaml": "pyyaml", "cryptography": "cryptography"}   # imported where they are used, so checked first


def require_modules() -> None:
    """The packages the installer imports, checked before it writes anything: a Python without them made a
    half-installed edge, the import failing only after Warpgate's first setup had run (rc.5 check X1, #185)."""
    import importlib.util
    missing = [pkg for mod, pkg in NEEDS.items() if importlib.util.find_spec(mod) is None]
    if missing:
        v = ".".join(map(str, sys.version_info[:3]))
        sys.exit(f"this Python ({sys.executable}, {v}) lacks {', '.join(missing)}, which the installer needs; nothing "
                 f"was written. Install them for it (python -m pip install {' '.join(missing)}), or run the installer "
                 f"with uv: uv run --python {sys.version_info[0]}.{sys.version_info[1]} "
                 + " ".join(f"--with {m}" for m in missing) + " deploy/edge/install.py ...")


def main() -> int:
    require_modules()
    if sys.argv[1:2] == ["enrol"]:
        return enrol_main(sys.argv[2:])
    if sys.argv[1:2] == ["unlock-key"]:
        return unlock_key_main(sys.argv[2:])
    if sys.argv[1:2] == ["move-keys"]:
        return move_keys_main(sys.argv[2:])
    if sys.argv[1:2] == ["site-keys"]:
        return site_keys_main(sys.argv[2:])
    if sys.argv[1:2] == ["config"]:
        return config_main(sys.argv[2:])
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--edge", required=True)
    a.add_argument("--desk", required=True, help="KeyClerk base URL (https)")
    a.add_argument("--desk-ca", help="PEM of the CA that signs the desk's certificate")
    a.add_argument("--desk-pin", help="or: the SHA-256 pin of the desk's certificate")
    a.add_argument("--bundle-key", required=True)
    a.add_argument("--officer-key", required=True)
    a.add_argument("--desk-unlock-key", help="the desk's unlock key (phoned unlock, decision 0030), as the core's "
                                             "install.py printed it; without it phoned unlock stays off")
    a.add_argument("--sso-provider", default="keycloak")
    a.add_argument("--engine", default="podman")
    a.add_argument("--enrolment-seed-file", help="reuse this enrolment seed (64 hex) instead of a new one")
    a.add_argument("--re-key", action="store_true", help="install over an installed edge: a new enrolment key (and admin "
                                                         "token), so the edge is cut off until it is enrolled again")
    a.add_argument("--sso-issuer", help="the core broker's realm, https://<broker>/realms/<realm>")
    a.add_argument("--sso-secret-file", help="this edge's client secret, from the core's add_edge.py")
    a.add_argument("--sso-client", help="the client id at the broker (default warpgate-<edge>)")
    a.add_argument("--sso-label", help="the words on Warpgate's sign-in button (default: Sign in with <the broker's name>)")
    a.add_argument("--sso-ca", help="PEM of the CA that signs the broker's certificate, when it is not a public one")
    a.add_argument("--ca-bundle", help="the public roots to keep beside --sso-ca (default: certifi, or the host's)")
    a.add_argument("--warpgate-url", help="the URL people reach this edge's Warpgate on, exactly as given to the core's "
                                          "add_edge.py: its host becomes Warpgate's external_host (sign-in return URL, "
                                          "cookie domain)")
    a.add_argument("--enrol-code-file", help="the fleet's one-time enrolment code, in a file (QR or USB stick, never "
                                             "typed): the edge also presents its key to its fleet (decision 0026)")
    a.add_argument("--site-keys", help="install this node with the edge's site keys (a directory made by site-keys "
                                       "--out on the active node): the cold spare of decision 0028")
    a.add_argument("--lab", action="store_true", help="the pod on the host network (compose.lab.yaml), to reach a core "
                                                      "installed with --lab on the same box. Never in production")
    o = a.parse_args()
    if (SECRETS / "core.env").exists():   # walk 2026-11-06, F15: this edge's front.crt replaced the core's
        sys.exit(f"{SECRETS} holds the core's files (core.env): the core and an edge use the same file names there "
                 "(front.crt, front.key), so the edge would overwrite the core's certificate. Nothing was written. "
                 "Install the edge from its own checkout of the release, and copy into its deploy/secrets/ only what "
                 "the core gave it: warpgate-<edge>.secret and, with a local CA, front-ca.crt")
    # The agent refuses both pins in another form when it starts; caught here, the right key is still at hand.
    for flag, key, whose in (("--bundle-key", o.bundle_key, "the desk's bundle key, as the core's install.py printed"),
                             ("--officer-key", o.officer_key, "the edge officer's public key")):
        if not re.fullmatch(r"[0-9a-f]{64}", key):
            sys.exit(f"{flag} {key!r}: not 64 lower-case hex characters, so the agent would refuse to start; give "
                     f"{whose}")
    if bool(o.desk_ca) == bool(o.desk_pin):
        sys.exit("give exactly one of --desk-ca and --desk-pin: the agent checks the desk by one of them. The core's "
                 "install.py printed both (the pin, and the CA when it made a local one)")
    if o.enrol_code_file:
        require_ca_pin_support()   # before anything is written, as the code below
        try:   # checked before anything is written: a code that cannot be read stops the install at its start
            parse_code(Path(o.enrol_code_file).read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            sys.exit(f"--enrol-code-file {o.enrol_code_file}: {e}")
    if bool(o.sso_issuer) != bool(o.sso_secret_file) or (o.sso_ca and not o.sso_issuer):
        sys.exit("--sso-issuer and --sso-secret-file go together (and --sso-ca only with them): the broker signs "
                 "people in only for the client the core made for this edge. Give both, from the core's add_edge.py, "
                 "or neither")
    if o.sso_issuer and not o.sso_issuer.startswith("https://"):
        sys.exit(f"--sso-issuer {o.sso_issuer}: https only, as the sign-in carries this edge's client secret; give "
                 "https://<broker>/realms/<realm>")
    if o.sso_issuer and not o.warpgate_url:
        sys.exit("--sso-issuer needs --warpgate-url: Warpgate builds its sign-in return URL from it, and the broker only "
                 "accepts the URL the core registered with add_edge.py (--warpgate-url there); give the same one here")
    if o.site_keys:   # checked before anything is written
        missing = [f for f in SITE_FILES if not (Path(o.site_keys) / f).is_file()]
        if missing:
            sys.exit(f"--site-keys {o.site_keys}: {', '.join(missing)} missing; make the set on the active node with "
                     "python deploy/edge/install.py site-keys --out DIR and carry DIR here whole")
    external_host = urlparse(o.warpgate_url).hostname if o.warpgate_url else o.edge   # full-stack run: never a bare id
    installed = next((SECRETS / k for k in (KEY, LEGACY_KEY) if is_there(SECRETS / k)), None)
    if installed and not (o.re_key or o.enrolment_seed_file):
        sys.exit(f"this edge is already installed ({installed} exists). Running again would make a new "
                 "enrolment key, and the desk would refuse the edge until an officer enrols it again. To change the "
                 "agent's settings, edit agent.json; to re-key on purpose, add --re-key (full-stack run 2)")
    setup = warpgate_setup_needed(o.engine, o.re_key)   # before anything is written: it may refuse
    if installed:
        reclaim(o.engine)   # --re-key (or a seed) rewrites the files fix_owners gave the agent
    SECRETS.mkdir(mode=0o700, parents=True, exist_ok=True)
    token = secrets.token_urlsafe(32)
    bundle = public_roots(o.ca_bundle) + b"\n" + Path(o.sso_ca).read_bytes() if o.sso_ca else None
    write("warpgate.env", f"WARPGATE_ADMIN_TOKEN={token}\n" + ("SSL_CERT_FILE=/data/ca-bundle.pem\n" if bundle else ""),
          owner=None)
    write("warpgate.token", token + "\n")
    # compose reads every service's env_file and mounts even for `compose run warpgate` below: the front's files must
    # exist before it (placeholders, filled in once Warpgate's certificate exists; full-stack run 5).
    for name in ("front.env", "front.crt", "front.key", "warpgate.crt"):
        if not (SECRETS / name).exists():
            write(name, "", owner=None)
    if not is_there(SECRETS / "lldap.env"):   # kept on --re-key: lldap refuses a changed key seed over its data (#186)
        write("lldap.env", f"LLDAP_JWT_SECRET={secrets.token_urlsafe(32)}\nLLDAP_KEY_SEED={secrets.token_urlsafe(32)}\n"
                           f"LLDAP_LDAP_USER_PASS={secrets.token_urlsafe(24)}\n", owner=None)
    seed = bytes.fromhex(Path(o.enrolment_seed_file).read_text().strip()) if o.enrolment_seed_file else secrets.token_bytes(32)
    keys_dir()
    (SECRETS / LEGACY_KEY).unlink(missing_ok=True)   # --re-key over an install from before #134
    write(KEY, seed.hex() + "\n")
    if o.re_key or not is_there(SECRETS / UNLOCK_KEY):   # a new identity gets a new unlock key with its enrolment key
        write(UNLOCK_KEY, new_unlock_key() + "\n")
    # Warpgate's first setup, in its own volume; its certificate becomes the agent's pin.
    # The built-in admin's password goes through the environment, never argv (any local user reads /proc/*/cmdline:
    # stack attack 2026-10-25, E2). It is random and kept nowhere: the agent works with the admin token.
    run = [o.engine, "compose", "-f", str(COMPOSE), "run", "--rm", "--no-deps", "-e", "WARPGATE_ADMIN_PASSWORD",
           "warpgate"]
    if setup:
        subprocess.run(run + ["--config", "/data/warpgate.yaml", "unattended-setup", "--data-path", "/data",
                              "--http-port", "8888", "--ssh-port", "2222", "--record-sessions",
                              "--external-host", external_host],
                       check=True, env={**os.environ, "WARPGATE_ADMIN_PASSWORD": secrets.token_urlsafe(24)})
    # The Warpgate image holds only its binary (no shell, no cat): read the certificate from its volume with a
    # throwaway busybox, the same pinned one the agent image builds from.
    busybox = [o.engine, "run", "--rm", "-i", "-v", f"{WARPGATE_VOLUME}:/data", BUSYBOX]
    der = subprocess.run(busybox + ["cat", "/data/tls.certificate.pem"], capture_output=True, check=False).stdout
    import yaml
    wg = yaml.safe_load(subprocess.run(busybox + ["cat", "/data/warpgate.yaml"], capture_output=True, check=True).stdout)
    # Warpgate's HTTPS on the pod's loopback only; the front publishes 8888 and refuses the admin paths (decision 0008
    # point 1, stack attack E6). Warpgate builds its return URLs with the external port, and takes the client's address
    # from the front's X-Forwarded headers (only pod members reach 127.0.0.1:8899).
    wg.setdefault("http", {}).update({"listen": "127.0.0.1:8899", "external_port": 8888, "trust_x_forwarded_headers": True})
    wg["external_host"] = external_host   # what the first setup writes; set again for a kept configuration (--re-key)
    if o.sso_issuer:   # the broker's sign-in in Warpgate's configuration, in its volume (0600, like the rest of it)
        # The button names the broker: beside Warpgate's own username and password form, which no ReliKey person
        # uses, a bare "Sign in" did not say it is the organisation's sign-in (rc.4 walk W11, #176).
        label = sso_label(o.sso_label, o.sso_issuer)
        wg["sso_providers"] = [{"name": o.sso_provider, "label": label, "auto_create_users": False,
                                "provider": {"type": "custom", "client_id": o.sso_client or f"warpgate-{o.edge}",
                                             "client_secret": Path(o.sso_secret_file).read_text(encoding="utf-8").strip(),
                                             "issuer_url": o.sso_issuer.rstrip("/"), "scopes": ["openid", "email", "profile"],
                                             "role_mappings": {"relikey-no-idp-sends-this": "sso-unused"}}}]
    # busybox runs as root; give each file Warpgate's own owner (that of the key it generated), or under rootful
    # docker Warpgate (a non-root user) cannot read its 0600 config (found by the full-stack run; podman masked it)
    own = "chown $(stat -c %u:%g /data/tls.key.pem)"
    subprocess.run(busybox + ["sh", "-c", f"umask 077 && cat > /data/warpgate.yaml.new && {own} /data/warpgate.yaml.new"
                              " && mv /data/warpgate.yaml.new /data/warpgate.yaml"],
                   input=yaml.safe_dump(wg).encode(), check=True)
    if o.sso_issuer:
        if bundle:
            subprocess.run(busybox + ["sh", "-c", f"cat > /data/ca-bundle.pem && {own} /data/ca-bundle.pem"],
                           input=bundle, check=True)
    pin = ""
    if der:
        import base64
        import hashlib
        body = b"".join(ln for ln in der.splitlines() if ln and not ln.startswith(b"-----"))
        pin = hashlib.sha256(base64.b64decode(body)).hexdigest()
    if len(pin) != 64:
        sys.exit("could not read Warpgate's certificate from its volume (relikey-edge_warpgate, tls.certificate.pem): "
                 "the agent would refuse to start without the pin. Check that Warpgate's setup above succeeded, then "
                 f"run again with --enrolment-seed-file {SECRETS / 'enrolment.key'} to keep the enrolment key made "
                 "here")
    write("warpgate.pin", pin + "\n", owner=None)   # the pin agent.json carries, readable by the installing user
    # The front: Warpgate's own certificate and key on the published port (people see what they saw before), and the
    # certificate as the only root the front trusts towards Warpgate, under the name it carries.
    key_pem = subprocess.run(busybox + ["cat", "/data/tls.key.pem"], capture_output=True, check=True).stdout.decode()
    write("front.crt", der.decode(), owner=None)
    write("front.key", key_pem, owner=None)
    write("warpgate.crt", der.decode(), owner=None)
    for f in ("front.crt", "warpgate.crt"):
        (SECRETS / f).chmod(0o644)   # public certificates: the front's root reads them without capabilities
    from cryptography import x509
    cert = x509.load_pem_x509_certificate(der)
    try:
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        names = []
    cn = [a.value for a in cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)]
    tls_name = (names or cn or [""])[0]
    if not tls_name:
        sys.exit("Warpgate's certificate names no host: the front could not check it. Remove the volume "
                 "relikey-edge_warpgate so its setup makes a new certificate, then run again with "
                 f"--enrolment-seed-file {SECRETS / 'enrolment.key'} to keep the enrolment key made here")
    write("front.env", f"WARPGATE_TLS_NAME={tls_name}\n", owner=None)
    if o.site_keys:   # the spare shows people what the active node shows (decision 0028)
        apply_site_keys(o.engine, Path(o.site_keys))
    keyclerk = {"url": o.desk}
    if o.desk_ca:
        keyclerk["ca_file"] = "/etc/relikey/desk-ca.pem"
        if (SECRETS / "desk-ca.pem").is_dir():   # the empty directory compose made for a pin install
            (SECRETS / "desk-ca.pem").rmdir()
        write("desk-ca.pem", Path(o.desk_ca).read_text(encoding="utf-8"), owner=None).chmod(0o644)   # AGENT_PUBLIC
    else:
        keyclerk["pin_sha256"] = o.desk_pin
    cfg = {"edge": o.edge, "mode": "enforce", "state_dir": "/var/lib/relikey",
           "enrolment_key_file": "/etc/relikey/" + KEY,   # a writable directory: a rotation renames in it (#134)
           "pins": {"bundle_key": o.bundle_key, "officer_key": o.officer_key, "release_key": None},
           "clerk": keyclerk,                      # the clerk role (decision 0023)
           "bastion": {"kind": "warpgate", "url": "https://127.0.0.1:8899/@warpgate/admin/api", "token_file": "/etc/relikey/warpgate.token",
                        "pin_sha256": pin,
                        "sso_provider": o.sso_provider,
                        "governed_roles_file": "/etc/relikey/governed-roles.json"},   # targets.py fills it (finding 8)
           "fleet": {"url": o.desk},              # the fleet service's report route, on the front's edge-facing name (0026)
           # phoned unlock (decision 0030): on when the desk's unlock key is pinned too
           "unlock": {"key_file": "/etc/relikey/" + UNLOCK_KEY,
                      "desk_key": check_desk_unlock_key(o.desk_unlock_key) if o.desk_unlock_key else ""},
           "tick_seconds": 15, "pull_seconds": 60, "grace_seconds": 5}
    write("agent.json", json.dumps(cfg, indent=1) + "\n")
    governed = SECRETS / "governed-roles.json"
    if not governed.exists():   # created before compose mounts it (else a directory appears); targets.py fills it
        governed.write_text('{"schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"], "totalResults": 0, '
                            '"Resources": []}\n', encoding="utf-8")
        governed.chmod(0o644)   # not secret: role names; the agent reads it as "other"
    fix_owners(o.engine)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # only for printing the key
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    pub = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    print(f"edge {o.edge}: enrol this enrolment key at the desk (officer and edge both sign the statement):\n  {pub}")
    print(f"and name this node's unlock key in the statement (--unlock-key, phoned unlock):\n  "
          f"{unlock_public(read_agent_file(o.engine, SECRETS / UNLOCK_KEY))}")
    if not o.desk_unlock_key:
        print("phoned unlock stays off until the desk's unlock key is pinned: "
              "install.py unlock-key --desk-unlock-key KEY")
    if o.enrol_code_file:
        enrol_by_code(o.enrol_code_file, seed)
    files = [COMPOSE] + ([COMPOSE_LAB] if o.lab else [])
    print(f"then: {o.engine} compose {' '.join(f'-f {f.relative_to(ROOT).as_posix()}' for f in files)} up -d"
          + ("   (lab: without compose.lab.yaml the agent cannot reach the desk on the host's loopback)" if o.lab else ""))
    print(f"and:  python deploy/edge/targets.py deploy/edge/targets.yaml --engine {o.engine}   (once the pod runs: the "
          "roles leases name, the targets, their pinned host keys; see targets.example.yaml) - without it no lease can "
          "grant access")
    return 0


if __name__ == "__main__":
    sys.exit(main())
