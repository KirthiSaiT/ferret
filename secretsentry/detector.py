"""Two-stage secret detection.

Stage 1: pattern rules + entropy find candidates.
Stage 2: a context-aware classifier scores each candidate's confidence and
         drops likely false positives (placeholders, docs, test fixtures).
"""
from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass

# (rule id, service, regex, group index holding the secret, base criticality 0-1)
RULES: list[tuple[str, str, re.Pattern, int, float]] = [
    ("aws-access-key", "AWS", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), 1, 0.90),
    ("aws-secret-key", "AWS", re.compile(
        r"(?i)aws.{0,20}?(?:secret|key).{0,10}?[=:]\s*[\"']?([A-Za-z0-9/+=]{40})\b"), 1, 0.90),
    ("github-token", "GitHub", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b"), 1, 0.70),
    ("slack-token", "Slack", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,72})\b"), 1, 0.50),
    ("stripe-live-key", "Stripe", re.compile(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{24,99})\b"), 1, 0.90),
    ("google-api-key", "Google Cloud", re.compile(r"(?<![0-9A-Za-z])(AIza[0-9A-Za-z_\-]{35})(?![0-9A-Za-z_\-])"), 1, 0.60),
    ("private-key", "Private Key", re.compile(
        r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----)"), 1, 1.00),
    ("database-url", "Database", re.compile(
        r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@\"']+:[^\s@\"']+@[^\s\"']+)"),
     1, 0.85),
    # --- DevOps-specific formats (CI/CD, containers, registries, package managers) ---
    ("basic-auth-url", "Credentialed URL", re.compile(r"(https?://[^/\s:@\"']+:[^/\s@\"']{3,}@[^\s\"']+)"), 1, 0.70),
    # anchored to the .npmrc shape (`//registry/:_authToken=` or a bare `_auth=` line) so code variables don't match
    ("npm-auth-token", "npm Registry", re.compile(r"(?i)(?:^|:)\s*_auth(?:Token)?\s*=\s*([^\s\"')(]{8,})"), 1, 0.70),
    ("curl-credentials", "Credentialed CLI", re.compile(r"(?i)\bcurl\b.*?(?:-u|--user)\s+['\"]?([^\s'\"]+:[^\s'\"]+)"), 1, 0.65),
    ("docker-login-password", "Container Registry", re.compile(
        r"(?i)docker\s+login\b.*?(?:-p|--password)[ =]['\"]?([^\s'\"]+)"), 1, 0.75),
    ("bearer-token", "Generic", re.compile(r"(?i)\bbearer\s+([A-Za-z0-9\-._~+/]{20,}=*)"), 1, 0.55),
    # Real configs mostly assign secrets WITHOUT quotes (.env, YAML, .properties, HTTP headers).
    ("generic-unquoted", "Generic", re.compile(
        r"(?i)(?:api[_-]?key|secret|token|passwd|password|pwd|credential|auth(?!or\b|ors\b))[\w-]*\s*[:=]\s*"
        r"([^\s\"'`,;<>(){}\[\]]{8,})"), 1, 0.40),
    ("generic-secret", "Generic", re.compile(
        r"(?i)(?:api[_-]?key|secret|token|passwd|password|auth(?!or\b|ors\b))[\w-]*[\"']?\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']"),
     1, 0.40),
]

# Secrets written straight into a crypto, cookie or JWT call, e.g. createHmac('sha256', 'hunter2') or cookieParser('kekse').
# Kept apart from RULES on purpose: the stage-2 model's features are built from RULES, so adding to RULES would make
# model.json stale. These patterns are specific enough to be judged by the heuristic stage alone.
CALL_RULES: list[tuple[str, str, re.Pattern, int, float]] = [
    ("hmac-literal-key", "Hardcoded Crypto Key", re.compile(r"""\bcreateHmac\(\s*['"][\w-]+['"]\s*,\s*['"]([^'"\s]{6,})['"]"""), 1, 0.70),
    ("hmac-literal-key", "Hardcoded Crypto Key", re.compile(r"""\bhmac\.new\(\s*b?['"]([^'"\s]{6,})['"]"""), 1, 0.70),
    ("hmac-literal-key", "Hardcoded Crypto Key", re.compile(r"""\bnew\s+SecretKeySpec\(\s*"([^"\s]{6,})"(?:\.getBytes\([^)]*\))?\s*,"""), 1, 0.70),
    ("cookie-signing-secret", "Hardcoded Cookie Secret", re.compile(r"""\bcookieParser\(\s*['"]([^'"\s]{4,})['"]\s*[,)]"""), 1, 0.55),
    ("jwt-literal-secret", "Hardcoded JWT Secret", re.compile(
        r"""\bjwt\.(?:sign|verify)\(\s*(?:[\w.\[\]]+|\{[^}]*\})\s*,\s*['"]([^'"\s]{8,})['"]"""), 1, 0.70),
    ("jwt-literal-secret", "Hardcoded JWT Secret", re.compile(
        r"""\bjwt\.(?:encode|decode)\(\s*(?:[\w.\[\]]+|\{[^}]*\})\s*,\s*['"]([^'"\s]{8,})['"]"""), 1, 0.70),
]
GENERIC_RULES = {"generic-secret", "generic-unquoted"}

# --- Noise filters for the generic (keyword) rules -------------------------------------------------------------------
# Words that sit next to a keyword like "password" or "token" in translation files, unit tests and code are not secrets.
LOCALE_PATH = re.compile(
    r"(?i)(^|[:/\\])(i18n|l10n|locales?|translations?|lang|languages)([/\\]|$)|\.(po|pot|xlf|xliff)$|"
    r"(^|[/\\])messages?[_.-][a-z]{2}([_-][a-z]{2})?\.(json|properties|ya?ml)$")
TEST_FILE = re.compile(
    r"(?i)\.(spec|test|stories|fixture)\.[cm]?[jt]sx?$|(^|[/\\])(__tests__|__mocks__|e2e|cypress)([/\\]|$)|"
    r"_test\.(go|py|rb|js|ts|java)$|(^|[/\\])test_[^/\\]+\.py$|(^|[/\\])conftest\.py$|Tests?\.(java|kt|cs)$")
PUBLIC_VALUE = re.compile(r"(?i)^(?:https?://[^@\s]+|0x[0-9a-f]{40})$")            # a plain URL or a public blockchain address
MEMBER_CHAIN = re.compile(r"^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$")             # exports.foo.bar: code, not a secret
PASETO_TOKEN = re.compile(r"^v[1-4]\.(?:local|public)\.")                           # dotted, but a real token format
LETTERS_ONLY = re.compile(r"^[A-Za-z_]+$")
PLACEHOLDER_WORD = re.compile(r"(?i)(token|secret|password|passwd|key|value|response|string|data)")
PUBLIC_KEY_NAME = re.compile(r"(?i)(client[_-]?id|credential[_-]?id|key[_-]?id|public[_-]?key|publishable|site[_-]?key)")
KEY_BEFORE_VALUE = re.compile(r"(?i)([\w.\-]*(?:api[_-]?key|secret|token|passwd|password|pwd|credential|auth)[\w\-]*)[\"']?\s*[:=]")


def key_name(line: str, secret: str) -> str:
    """The assignment name just before the secret on this line, e.g. `authToken` in `authToken: 'abc'`."""
    idx = line.find(secret)
    found = list(KEY_BEFORE_VALUE.finditer(line[:idx] if idx > 0 else line))
    return found[-1].group(1) if found else ""


def is_noise(rule_id: str, secret: str, line: str, path: str) -> bool:
    """True when a generic keyword match is almost certainly not a credential. Provider-prefixed rules are never filtered."""
    if rule_id not in GENERIC_RULES:
        return False
    if path and (LOCALE_PATH.search(path) or TEST_FILE.search(path)):
        return True                                   # translated UI text and unit-test fixtures
    if any(c.isalpha() and not c.isascii() for c in secret):
        return True                                   # natural-language words (ASCII symbols like § are still allowed)
    if PUBLIC_VALUE.match(secret):
        return True
    if MEMBER_CHAIN.match(secret) and not secret.startswith("eyJ") and not PASETO_TOKEN.match(secret):
        return True
    if rule_id == "generic-unquoted" and LETTERS_ONLY.match(secret):
        return True                                   # a bare identifier: `x.token = someVariable;`
    if LETTERS_ONLY.match(secret):
        if PLACEHOLDER_WORD.search(secret):
            return True                               # 'tokenValue', 'apiResponse'
        key = re.sub(r"[^a-z0-9]", "", key_name(line, secret).lower())
        val = secret.lower().replace("_", "")
        if len(val) >= 4 and key and (val in key or key in val):
            return True                               # authToken: 'authToken'
    name = key_name(line, secret)
    if name and PUBLIC_KEY_NAME.search(name):
        return True                                   # client ids, passkey credential ids, public keys
    return False

PLACEHOLDER_HINTS = re.compile(
    r"(?i)(example|changeme|change_me|placeholder|your[_-]|xxxx|dummy|sample|"
    r"<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\}|redacted|todo|fake|insert|\*{4,})")
LOW_VALUE_PATHS = re.compile(
    r"(?i)(^|[\\/])(tests?|__tests__|fixtures?|mocks?|examples?|docs?|samples?)([\\/]|$)|"
    r"\.(md|rst|txt)$|\.example$|\.sample$")
KNOWN_DOC_VALUES = {"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
# Third-party content inside images (installed packages, docs): not the image owner's leak. Only formats with a
# unique provider prefix are trusted there; keyword/generic rules and example-prone ones are suppressed.
THIRD_PARTY_PATH = re.compile(
    r"(^|[:/\\])(node_modules|site-packages|dist-packages|vendor|gems|share/doc|share/man|share/examples|"
    r"python3[\d.]*/(test|idlelib|ensurepip)|perl5?/.*/(t|pod))([/\\]|$)", re.I)
STRICT_RULES = {"aws-access-key", "github-token", "slack-token", "stripe-live-key", "google-api-key"}
EMAIL = re.compile(r"^[^@\s:/]+@[^@\s/]+\.[A-Za-z]{2,}[,;]?$")
MIN_CONFIDENCE = 0.5
ML_RULES = {"generic-secret", "generic-unquoted", "bearer-token", "database-url", "aws-secret-key"}   # ambiguous formats -> learned stage 2


@dataclass
class Match:
    rule_id: str
    service: str
    secret: str
    line_no: int
    criticality: float
    confidence: float = 1.0

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(self.secret.encode()).hexdigest()

    @property
    def masked(self) -> str:
        s = self.secret
        if len(s) <= 8:
            return "*" * len(s)
        return f"{s[:4]}{'*' * min(len(s) - 8, 12)}{s[-4:]}"


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def classify_heuristic(rule_id: str, secret: str, line: str, path: str) -> float:
    """Hand-written stage 2: confidence in [0, 1] that this candidate is a real secret."""
    if secret in KNOWN_DOC_VALUES:
        return 0.0
    generic = rule_id.startswith("generic") or rule_id == "bearer-token"
    conf = 0.55 if generic else 0.95
    if generic:
        # Generic matches need real randomness; "password123" style values are weak.
        ent = shannon_entropy(secret)
        conf += 0.35 * min(max(ent - 3.0, 0) / 1.5, 1.0)
        if ent < 3.0:
            conf -= 0.3
    # Line-level hints ("example", "${...}") only matter for generic rules: a real URL like
    # registry.example.io on a `docker login -p <secret>` line says nothing about the secret itself.
    if PLACEHOLDER_HINTS.search(secret) or (generic and PLACEHOLDER_HINTS.search(line)):
        conf -= 0.6
    if path and LOW_VALUE_PATHS.search(path):
        conf -= 0.3
    return max(0.0, min(1.0, conf))


def candidates(text: str):
    """Stage 1: yield (rule_id, service, secret, line_no, criticality, line_text)."""
    seen: set[tuple[int, str]] = set()
    for i, line in enumerate(text.splitlines(), 1):
        if len(line) > 2000:  # minified blobs: skip to avoid noise and ReDoS cost
            continue
        for rule_id, service, rx, grp, crit in (*RULES, *CALL_RULES):
            for m in rx.finditer(line):
                secret = m.group(grp)
                if (i, secret) not in seen:
                    seen.add((i, secret))
                    yield rule_id, service, secret, i, crit, line


def score_candidate(mode: str, rule_id: str, secret: str, line: str, path: str) -> float:
    if mode == "none":
        return 1.0
    if secret in KNOWN_DOC_VALUES:
        return 0.0
    if EMAIL.match(secret):                           # `# Author: someone@corp.com` is not a credential
        return 0.0
    if secret.startswith(("$", "%", "{{", "<")):      # $VAR, %VAR%, {{ template }}, <placeholder>: references, not secrets
        return 0.0
    if is_noise(rule_id, secret, line, path):         # translations, unit-test fixtures, identifiers, public values
        return 0.0
    # Provider-prefixed formats (AKIA..., ghp_..., sk_live_...) are strong evidence by themselves,
    # so a learned model must not veto them on a rare feature; only the ambiguous rules go to ML.
    if mode in ("ml", "auto") and rule_id in ML_RULES:
        from .classifier import load_model
        model = load_model()
        if model is not None:
            return model.predict(rule_id, secret, line, path)
        if mode == "ml":
            raise RuntimeError("no trained model: run python -m secretsentry.train")
    elif mode == "ml":
        pass  # provider-prefixed rule: falls through to the heuristic below
    return classify_heuristic(rule_id, secret, line, path)


def detect(text: str, path: str = "", mode: str | bool = "auto") -> list[Match]:
    """mode: 'none' (rules only), 'heuristic', 'ml', or 'auto' (ml if a model is trained, else heuristic)."""
    mode = {True: "auto", False: "none"}.get(mode, mode)
    out: list[Match] = []
    for rule_id, service, secret, line_no, crit, line in candidates(text):
        conf = score_candidate(mode, rule_id, secret, line, path)
        if conf >= MIN_CONFIDENCE:
            out.append(Match(rule_id, service, secret, line_no, crit, round(conf, 2)))
    return out
