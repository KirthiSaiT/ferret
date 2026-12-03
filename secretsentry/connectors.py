"""Source connectors. Each yields Item(surface, location, text, ref) for the pipeline."""
from __future__ import annotations

import contextlib
import contextvars
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
MAX_BYTES = 1_000_000

# A scan may run with credentials from a user-added connection instead of the server
# environment. run_scan sets them for the duration of one scan via use_credentials();
# connectors read them through cred(), which falls back to the environment.
_cred_override: contextvars.ContextVar[dict] = contextvars.ContextVar("secretsentry_creds", default={})


def cred(name: str, default=None):
    v = _cred_override.get().get(name)
    return v if v is not None else os.environ.get(name, default)


@contextlib.contextmanager
def use_credentials(creds: dict | None):
    tok = _cred_override.set(creds or {})
    try:
        yield
    finally:
        _cred_override.reset(tok)


@dataclass
class Item:
    surface: str      # filesystem | git-history
    location: str     # path, or "<commit>:<path>"
    text: str
    in_history: bool = False


def scan_filesystem(root: str, surface: str = "filesystem") -> Iterator[Item]:
    base = Path(root)
    for dirpath, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            p = Path(dirpath) / f
            try:
                if p.stat().st_size > MAX_BYTES:
                    continue
                data = p.read_bytes()
            except OSError:
                continue
            if b"\x00" in data[:4096]:  # binary
                continue
            yield Item(surface, str(p.relative_to(base)), data.decode("utf-8", "replace"))


def git_available() -> bool:
    return shutil.which("git") is not None


def scan_git_history(root: str, max_commits: int = 500) -> Iterator[Item]:
    """Walk added lines in every commit on every branch. Finds secrets deleted from HEAD."""
    if not git_available() or not (Path(root) / ".git").exists():
        return
    proc = subprocess.run(
        ["git", "-C", root, "log", "--all", "-p", "--no-color", "--unified=0", f"-n{max_commits}"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    commit = path = None
    buf: list[str] = []

    def flush():
        if commit and path and buf:
            return Item("git-history", f"{commit[:8]}:{path}", "\n".join(buf), in_history=True)

    for line in proc.stdout.splitlines():
        if line.startswith("commit ") and re.fullmatch(r"commit [0-9a-f]{40}.*", line):
            it = flush()
            if it:
                yield it
            commit, path, buf = line.split()[1], None, []
        elif line.startswith("+++ b/"):
            it = flush()
            if it:
                yield it
            path, buf = line[6:], []
        elif line.startswith("+") and not line.startswith("+++"):
            buf.append(line[1:])
    it = flush()
    if it:
        yield it


# ---------------------------------------------------------------------------------------------
# Additional surfaces. All are offline/file-based: point them at an export or artifact you are
# authorised to scan. (Pulling from live Slack/Jira/registry APIs needs your own tokens.)
# ---------------------------------------------------------------------------------------------
import io
import json
import tarfile
import urllib.error
import zipfile

MAX_MEMBERS = 5000


def _decode(data: bytes) -> str | None:
    if len(data) > MAX_BYTES or b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", "replace")


def _tar_items(tf: tarfile.TarFile, surface: str, prefix: str) -> Iterator[Item]:
    for n, m in enumerate(tf):
        if n >= MAX_MEMBERS:
            break
        if not m.isfile() or m.size > MAX_BYTES:
            continue
        f = tf.extractfile(m)          # read into memory only; nothing is written to disk
        text = _decode(f.read()) if f else None
        if text is not None:
            yield Item(surface, f"{prefix}{m.name}", text)


def scan_archive(path: str) -> Iterator[Item]:
    """Package artifacts: npm tarballs (.tgz), PyPI wheels/sdists (.whl/.zip/.tar.gz), jars."""
    name = Path(path).name
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            for n, info in enumerate(z.infolist()):
                if n >= MAX_MEMBERS:
                    break
                if info.is_dir() or info.file_size > MAX_BYTES:
                    continue
                text = _decode(z.read(info))
                if text is not None:
                    yield Item("package", f"{name}!{info.filename}", text)
    elif tarfile.is_tarfile(path):
        with tarfile.open(path) as tf:
            yield from _tar_items(tf, "package", f"{name}!")


def scan_docker_image(path: str) -> Iterator[Item]:
    """`docker save` tarball: scans every layer separately (so secrets deleted in a later layer are
    still found) plus the image config (ENV and the build-command history)."""
    with tarfile.open(path) as outer:
        manifest = json.load(outer.extractfile("manifest.json"))
        for img in manifest:
            cfg = outer.extractfile(img["Config"]).read().decode("utf-8", "replace")
            yield Item("container", f"{img['Config']}!config", cfg, in_history=True)
            for i, layer in enumerate(img["Layers"]):
                f = outer.extractfile(layer)
                if f is None:
                    continue
                with tarfile.open(fileobj=f) as lt:   # streamed from the outer tar, not loaded whole
                    yield from _tar_items(lt, "container", f"layer{i}:")


def scan_slack_export(root: str) -> Iterator[Item]:
    """Slack workspace export: <channel>/<YYYY-MM-DD>.json, each a list of messages with a 'text' field."""
    for p in sorted(Path(root).rglob("*.json")):
        try:
            msgs = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(msgs, list):
            continue
        for m in msgs:
            if isinstance(m, dict) and isinstance(m.get("text"), str):
                yield Item("chat", f"#{p.parent.name}/{p.stem}@{m.get('ts', '?')}", m["text"])


def scan_jira_export(path: str) -> Iterator[Item]:
    """Jira JSON export: {"issues": [{"key", "fields": {"summary", "description", "comment": {"comments": [...]}}}]}"""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    for issue in data.get("issues", []):
        f = issue.get("fields", {})
        parts = [f.get("summary") or "", f.get("description") or ""]
        parts += [c.get("body", "") for c in (f.get("comment") or {}).get("comments", [])]
        yield Item("issue-tracker", issue.get("key", "?"), "\n".join(p for p in parts if isinstance(p, str)))


# ---------------------------------------------------------------------------------------------
# DevOps environment: CI/CD pipelines, IaC, Kubernetes, container build files, tool configs.
# ---------------------------------------------------------------------------------------------
import base64
import binascii
import time
import urllib.parse
import urllib.request

_B = r"(^|/)"
DEVOPS_SURFACES = [  # (path regex, surface)
    (re.compile(_B + r"\.github/workflows/.+\.ya?ml$|" + _B + r"\.gitlab-ci\.ya?ml$|" + _B + r"Jenkinsfile[^/]*$|"
                + _B + r"azure-pipelines\.ya?ml$|" + _B + r"\.circleci/config\.ya?ml$|" + _B + r"bitbucket-pipelines\.ya?ml$|"
                + _B + r"\.travis\.ya?ml$", re.I), "ci-cd"),
    (re.compile(_B + r"Dockerfile[^/]*$|" + _B + r"(docker-)?compose[^/]*\.ya?ml$|\.dockerfile$", re.I), "container-build"),
    (re.compile(r"\.(tf|tfvars|hcl)$|\.tfstate(\.backup)?$|" + _B + r"(values[^/]*|Chart)\.ya?ml$|" + _B
                + r"(ansible|playbooks?|roles|k8s|kubernetes|manifests|helm|terraform)/", re.I), "iac"),
    (re.compile(_B + r"\.(npmrc|pypirc|netrc|env[^/]*)$|" + _B + r"\.docker/config\.json$|" + _B + r"\.aws/credentials$|"
                + _B + r"kubeconfig[^/]*$|" + _B + r"\.kube/config$|" + _B + r"pip\.conf$|" + _B + r"settings\.xml$", re.I), "devops-config"),
]
DEVOPS_SKIP_NAMES = {".env.example", ".env.sample", ".env.template"}


def devops_surface(rel_path: str) -> str:
    for rx, surface in DEVOPS_SURFACES:
        if rx.search(rel_path.replace("\\", "/")):
            return surface
    return "filesystem"


def _b64(s: str) -> str | None:
    try:
        raw = base64.b64decode(s, validate=True)
        t = raw.decode("utf-8")
        return t if t.isprintable() or "\n" in t else None
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None


def expand_devops(rel_path: str, text: str) -> str:
    """Append decoded views of values that scanners miss because they are base64-encoded:
    Kubernetes Secret data:, and Docker config.json registry auth."""
    extra: list[str] = []
    if re.search(r"(?m)^kind:\s*Secret\b", text):
        block = None
        for line in text.splitlines():
            m = re.match(r"^(\s*)(data|stringData):\s*$", line)
            if m:
                block = (len(m.group(1)), m.group(2))
                continue
            if block:
                if line.strip() and len(line) - len(line.lstrip()) <= block[0]:
                    block = None
                    continue
                kv = re.match(r"^\s+([\w.\-]+):\s*[\"']?([^\s\"']+)[\"']?\s*$", line)
                if kv:
                    val = _b64(kv.group(2)) if block[1] == "data" else kv.group(2)
                    if val:
                        extra.append(f'k8s_secret_{kv.group(1)} = "{val}"')
    if rel_path.replace("\\", "/").endswith(".docker/config.json"):
        for m in re.finditer(r'"auth"\s*:\s*"([^"]+)"', text):
            dec = _b64(m.group(1))
            if dec and ":" in dec:
                extra.append(f'registry_password = "{dec.split(":", 1)[1]}"')
    return text + ("\n# decoded by SecretSentry\n" + "\n".join(extra) if extra else "")


def scan_devops(root: str) -> Iterator[Item]:
    """Walk a repo/config tree, label each file with its DevOps surface, and expand encoded values."""
    for it in scan_filesystem(root):
        if Path(it.location).name in DEVOPS_SKIP_NAMES:
            continue
        yield Item(devops_surface(it.location), it.location, expand_devops(it.location, it.text))


# ---------------------------------------------------------------------------------------------
# Live Docker: scan an image from the local Docker daemon (needs docker CLI).
# ---------------------------------------------------------------------------------------------
IMAGE_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._\-]*(?::[0-9]+)?(?:/[A-Za-z0-9._\-]+)*"
                       r"(?::[A-Za-z0-9._\-]+)?(?:@sha256:[0-9a-f]{64})?")


def scan_docker(target: str) -> Iterator[Item]:
    """target = path to a `docker save` tarball OR an image reference known to the local daemon."""
    import tempfile
    if Path(target).is_file():
        yield from scan_docker_image(target)
        return
    if not IMAGE_REF.fullmatch(target):          # also rejects anything starting with '-'
        raise ValueError(f"not a file or valid image reference: {target!r}")
    docker = shutil.which("docker")
    if not docker:
        raise RuntimeError("docker CLI not found; scan a `docker save` tarball instead")
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "image.tar"
        subprocess.run([docker, "save", "-o", str(out), target], check=True, capture_output=True, timeout=1800)
        yield from scan_docker_image(str(out))


# ---------------------------------------------------------------------------------------------
# Registry scan: read an image's config + layers straight from a container registry (Docker
# Registry HTTP API v2). No Docker daemon needed. Layers are streamed through tarfile in memory;
# nothing is written to disk and no image code is ever executed.
# Private registries: SECRETSENTRY_REGISTRY_USER / SECRETSENTRY_REGISTRY_PASSWORD (env only).
# ---------------------------------------------------------------------------------------------
MANIFEST_ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"])
GZIP_LAYERS = ("tar.gzip", "tar+gzip", "tar.gz")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def parse_image_ref(ref: str) -> tuple[str, str, str]:
    """-> (registry host, repository, tag-or-digest). Docker Hub official images live under library/."""
    if not IMAGE_REF.fullmatch(ref):
        raise ValueError(f"invalid image reference: {ref!r}")
    name, ref_part = ref, "latest"
    if "@" in ref:
        name, ref_part = ref.split("@", 1)
    elif ":" in ref.rsplit("/", 1)[-1]:
        name, ref_part = ref.rsplit(":", 1)
    parts = name.split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        host, repo = parts[0], "/".join(parts[1:])
    else:
        host, repo = "registry-1.docker.io", name if len(parts) > 1 else f"library/{name}"
    if host in ("docker.io", "index.docker.io"):
        host = "registry-1.docker.io"
    return host, repo, ref_part


class _Registry:
    def __init__(self, host: str, repo: str):
        local = host.split(":")[0] in ("localhost", "127.0.0.1")
        self.base = f"{'http' if local else 'https'}://{host}/v2"
        self.repo, self.token = repo, None
        self.opener = urllib.request.build_opener(_NoRedirect)

    def _open(self, url: str, accept: str | None = None, auth: bool = True):
        headers = {"User-Agent": "secretsentry"}
        if accept:
            headers["Accept"] = accept
        if auth and self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return self.opener.open(urllib.request.Request(url, headers=headers), timeout=60)

    def _login(self, challenge: str) -> None:
        kv = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
        if not challenge.lower().startswith("bearer") or "realm" not in kv:
            raise RuntimeError(f"unsupported registry auth challenge: {challenge[:80]}")
        q = {"service": kv.get("service", ""), "scope": f"repository:{self.repo}:pull"}
        req = urllib.request.Request(kv["realm"] + "?" + urllib.parse.urlencode(q), headers={"User-Agent": "secretsentry"})
        user, pw = cred("SECRETSENTRY_REGISTRY_USER"), cred("SECRETSENTRY_REGISTRY_PASSWORD")
        if user and pw:
            req.add_header("Authorization", "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode())
        with urllib.request.urlopen(req, timeout=30) as r:
            d = json.load(r)
        self.token = d.get("token") or d.get("access_token")

    def get(self, path: str, accept: str | None = None):
        url = f"{self.base}/{self.repo}/{path}"
        for attempt in range(2):
            try:
                return self._open(url, accept)
            except urllib.error.HTTPError as e:
                if e.code == 401 and attempt == 0:
                    self._login(e.headers.get("WWW-Authenticate", ""))
                    continue
                if e.code in (301, 302, 303, 307, 308):      # blob CDN redirect: drop our credentials
                    return self._open(e.headers["Location"], accept, auth=False)
                raise
        raise RuntimeError("registry authentication failed")


def scan_registry(ref: str) -> Iterator[Item]:
    host, repo, tag = parse_image_ref(ref)
    reg = _Registry(host, repo)
    platform = os.environ.get("SECRETSENTRY_REGISTRY_PLATFORM", "linux/amd64")
    layer_cap = int(os.environ.get("SECRETSENTRY_MAX_LAYER_MB", "200")) * 1024 * 1024
    with reg.get(f"manifests/{tag}", MANIFEST_ACCEPT) as r:
        manifest = json.load(r)
    if "manifests" in manifest:                                  # multi-arch index: pick one platform
        os_, arch = platform.split("/")[:2]
        pick = next((m for m in manifest["manifests"]
                     if m.get("platform", {}).get("os") == os_ and m.get("platform", {}).get("architecture") == arch), None)
        if pick is None:
            raise RuntimeError(f"no {platform} variant of {ref}")
        with reg.get(f"manifests/{pick['digest']}", MANIFEST_ACCEPT) as r:
            manifest = json.load(r)
    with reg.get(f"blobs/{manifest['config']['digest']}") as r:
        yield Item("container", f"{ref}!config", r.read(MAX_BYTES * 4).decode("utf-8", "replace"), in_history=True)
    for i, layer in enumerate(manifest.get("layers", [])):
        if not layer.get("mediaType", "").endswith(GZIP_LAYERS):
            continue                                              # e.g. zstd layers: unsupported, skipped
        if layer.get("size", 0) > layer_cap:
            continue
        with reg.get(f"blobs/{layer['digest']}") as r:
            with tarfile.open(fileobj=r, mode="r|gz") as lt:
                yield from _tar_items(lt, "container", f"layer{i}:")


# ---------------------------------------------------------------------------------------------
# Live Slack: reads channel history with a bot token (scopes: channels:read, channels:history;
# add groups:read/groups:history for private channels). The token comes only from the environment.
# ---------------------------------------------------------------------------------------------
class SlackError(RuntimeError):
    def __init__(self, method: str, code: str):
        super().__init__(f"slack {method} failed: {code}")
        self.code = code


# Per-channel problems that mean "this token can't read this channel" rather than a fatal error:
# skip the channel and keep scanning the rest.
SKIP_CHANNEL = {"not_in_channel", "channel_not_found", "is_archived", "missing_scope"}


def _slack_call(base: str, token: str, method: str, **params) -> dict:
    url = f"{base}/{method}?{urllib.parse.urlencode(params)}"
    for _ in range(5):
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                data = json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 429:                      # rate limited: honour Retry-After
                time.sleep(min(int(e.headers.get("Retry-After", "1")), 60))
                continue
            raise
        if not data.get("ok"):
            raise SlackError(method, data.get("error") or "unknown")
        return data
    raise RuntimeError(f"slack {method}: rate limited too many times")


def scan_slack_live(channel_filter: str = "*") -> Iterator[Item]:
    token = cred("SECRETSENTRY_SLACK_TOKEN")
    if not token:
        raise RuntimeError("set SECRETSENTRY_SLACK_TOKEN (bot token with channels:read + channels:history)")
    base = cred("SECRETSENTRY_SLACK_API", "https://slack.com/api").rstrip("/")
    wanted = {c.strip().lstrip("#") for c in channel_filter.split(",") if c.strip()}
    cap = int(os.environ.get("SECRETSENTRY_SLACK_MAX_MESSAGES", "20000"))
    seen, cursor = 0, ""
    channels = []
    # Private channels need the groups:* scopes; if the token lacks them, list public channels alone
    # rather than failing the whole scan.
    types = "public_channel,private_channel"
    while True:
        try:
            r = _slack_call(base, token, "conversations.list", limit=200, cursor=cursor, exclude_archived="true", types=types)
        except SlackError as e:
            if e.code == "missing_scope" and "private_channel" in types:
                types, cursor, channels = "public_channel", "", []
                continue
            raise
        channels += r["channels"]
        cursor = r.get("response_metadata", {}).get("next_cursor", "")
        if not cursor:
            break
    for ch in channels:
        if wanted and "*" not in wanted and ch["name"] not in wanted:
            continue
        cursor = ""
        while seen < cap:
            try:
                r = _slack_call(base, token, "conversations.history", channel=ch["id"], limit=200, cursor=cursor)
            except SlackError as e:
                if e.code in SKIP_CHANNEL:          # bot not in channel, archived, etc.: skip it, keep scanning
                    break
                raise
            for m in r.get("messages", []):
                parts = [m.get("text", "")] + [a.get("text", "") or a.get("fallback", "") for a in m.get("attachments", [])]
                text = "\n".join(p for p in parts if p)
                if text:
                    seen += 1
                    yield Item("chat", f"#{ch['name']}@{m.get('ts', '?')}", text)
            cursor = r.get("response_metadata", {}).get("next_cursor", "")
            if not r.get("has_more") or not cursor:
                break


# kind -> (connector, mode). mode: dir | file | docker (file or image ref) | live (no filesystem path)
KINDS = {
    "filesystem": (scan_filesystem, "dir"),
    "devops": (scan_devops, "dir"),
    "ci-logs": (lambda p: scan_filesystem(p, "ci-log"), "dir"),
    "docker": (scan_docker, "docker"),
    "registry": (scan_registry, "registry"),
    "archive": (scan_archive, "file"),
    "slack": (scan_slack_export, "dir"),
    "slack-live": (scan_slack_live, "live"),
    "jira": (scan_jira_export, "file"),
}
