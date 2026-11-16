"""Regression tests for the false-positive filters and the crypto/cookie-call rules.

Every case below comes from a real scan of the OWASP Juice Shop image (bkimminich/juice-shop), where the first
version of the generic rules produced 82 findings of which about 17 were real. Secret-like literals are built at
runtime so no realistic credential sits in the repository.
"""
import pytest

from secretsentry.detector import detect
from secretsentry.pipeline import run_scan
from secretsentry.scorer import DEFAULT_SCOPE, ScoreInput, blast_radius
from secretsentry.storage import Store

HEX_KEY = "pa4q" + "acea4VK9t9nGv7yZtwmj"
AWS = "AKIA" + "J4GZ7QX2NHT5R3WK"
GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
KEY_HEADER = "-----BEGIN RSA " + "PRIVATE KEY-----"


def flagged(line: str, path: str) -> set[str]:
    return {m.rule_id for m in detect(line, path)}


# --- things that must NOT be reported -------------------------------------------------------------------------------

@pytest.mark.parametrize("path,line", [
    ("assets/i18n/ar_SA.json", '  "BTN_AUTHENTICATE": "Authenticate",'),                        # translation file
    ("assets/i18n/ja_JP.json", '  "LABEL_PASSWORD": "パスワードを入力してください",'),            # translation file, Japanese
    ("app/strings.json", '  "tfa_token": "Zwöifaktor-Token isch ungültig",'),                    # non-English words anywhere
    ("src/app/passkey.service.spec.ts", "expect(b).toEqual({ authToken: 'authToken' })"),         # unit test placeholder
    ("src/app/change-password.spec.ts", "setModel({ newPassword: 'CorporateP0licy!23' })"),       # unit test fixture
    ("build/routes/chat.js", "exports.getUserNameFromToken = getUserNameFromToken;"),             # bare identifier
    ("lib/validate.ts", "llmApiKeyEnvVarExists = checkIfEnvironmentVariableExists('LLM_API_KEY')"),   # env var name
    ("build/routes/passkey.js", "const ceremonySecret = node_crypto_1.default.randomBytes(32).toString('hex');"),  # code
    ("contracts/nft.sol", "uint256 tokenId = _tokenIdCounter.current();"),                        # code
    ("src/login.component.ts", "const oauthProviderUrl = 'https://accounts.google.com/o/oauth2/v2/auth'"),  # public URL
    ("src/faucet.component.ts", "const BeeTokenAddress = '0x36435796Ca9be2bf150CE0dECc2D8Fab5C4d6E13'"),     # public address
    ("dist/bom.json", '      "author": "awkweb.eth",'),                                           # "author" is not "auth"
    ("data/users.yml", "    credentialID: VfPGsco9UbQv4890ndfO6Go1PCtZ9yEFGWyseVvk4-Y"),          # public credential id
    ("app/config.js", "api_key = 'apiKeyValue'"),                                                 # placeholder word
])
def test_noise_is_not_reported(path, line):
    assert detect(line, path) == []


# --- things that MUST still be reported -----------------------------------------------------------------------------

@pytest.mark.parametrize("path,line", [
    ("data/users.yml", "    password: 'admin123'"),
    ("data/users.yml", "    password: 'OhG0dPlease1nsertLiquor!'"),
    ("data/users.yml", "    password: '0Y8rMnww$*9VFYE§59-!Fg1L6t&6lB'"),          # § is a symbol, not a word
    ("data/users.yml", "    totpSecret: IFTXE3SPOEYVURT2MRYGI52TKJ4HC3KH"),
    ("app/billing.spec.ts", f"const key = '{AWS}'"),                                 # provider keys count even in tests
    ("app/i18n/en.json", f'"x": "{GH}"'),                                            # ...and in translation folders
    ("app/auth.ts", f"const privateKey = '{KEY_HEADER}\\r\\nMIICXAIBAAKBgQD'"),
])
def test_real_secrets_still_reported(path, line):
    assert detect(line, path), (path, line)


def test_paseto_tokens_are_not_mistaken_for_code():
    from secretsentry.detector import is_noise
    token = "v4.local." + "Zq3Lm9XvB2nT7kRw5YcH1sDf8GjP4aUe6NhV0bXq"
    assert not is_noise("generic-unquoted", token, f"token = {token}", "app/auth.py")     # dotted, but not a code chain
    assert is_noise("generic-unquoted", "exports.helper.token", "x = exports.helper.token", "app/auth.js")
    assert detect(f"token = {token}", "app/auth.py")


# --- the new crypto / cookie / JWT call rules -----------------------------------------------------------------------

def test_hmac_literal_key_is_found():
    line = f"const hmac = (d) => crypto.createHmac('sha256', '{HEX_KEY}').update(d).digest('hex')"
    assert "hmac-literal-key" in flagged(line, "lib/insecurity.ts")
    assert flagged("crypto.createHmac('sha256', process.env.HMAC_KEY)", "lib/insecurity.ts") == set()  # not a literal


def test_cookie_secret_and_jwt_secret_are_found():
    assert "cookie-signing-secret" in flagged("app.use(cookieParser('kekse'))", "server.ts")
    assert "jwt-literal-secret" in flagged("jwt.sign(payload, 'hunter2hunter2')", "server.js")
    assert "jwt-literal-secret" in flagged("jwt.sign({ id: user.id }, 'hunter2hunter2')", "server.js")
    assert "jwt-literal-secret" in flagged("token = jwt.encode(claims, 'hunter2hunter2', algorithm='HS256')", "auth.py")
    # a payload string is not the secret, and an env var is not a literal
    assert flagged("jwt.sign({ name: 'somelongvalue' }, secretFromEnv)", "server.js") == set()
    assert flagged("jwt.sign(payload, process.env.JWT_SECRET)", "server.js") == set()


def test_call_rule_secrets_are_masked_and_deduplicated(tmp_path):
    (tmp_path / "a.js").write_text("app.use(cookieParser('kekse'))\n")
    (tmp_path / "b.ts").write_text("app.use(cookieParser('kekse'))\n")
    store = Store(":memory:")
    run_scan(store, str(tmp_path), include_history=False, alert_sink=None)
    rows = store.rows("SELECT * FROM findings")
    assert len(rows) == 1 and rows[0]["service"] == "Hardcoded Cookie Secret"
    assert "kekse" not in rows[0]["masked"]
    assert store.rows("SELECT COUNT(*) n FROM locations")[0]["n"] == 2


def test_call_rules_are_ignored_inside_installed_packages():
    from secretsentry.detector import STRICT_RULES
    assert "cookie-signing-secret" not in STRICT_RULES and "hmac-literal-key" not in STRICT_RULES


# --- private keys rank higher ---------------------------------------------------------------------------------------

def test_unvalidated_private_key_in_several_places_is_high():
    scope = DEFAULT_SCOPE["private-key"]
    assert blast_radius(ScoreInput(1.0, "unknown", scope, 3, 1))[1] == "high"
    assert blast_radius(ScoreInput(1.0, "unknown", 0.5, 3, 1))[1] == "medium"     # the old behaviour


def test_pipeline_ranks_a_spread_private_key_high(tmp_path):
    for name in ("a.js", "b.js", "c.js"):
        (tmp_path / name).write_text(f"const k = '{KEY_HEADER}\\nMIICXAIBAAKBgQDNwqLEe9wgTXCbC7'\n")
    store = Store(":memory:")
    run_scan(store, str(tmp_path), include_history=False, alert_sink=None)
    f = store.rows("SELECT * FROM findings")
    assert len(f) == 1 and f[0]["rule_id"] == "private-key" and f[0]["severity"] == "high"
