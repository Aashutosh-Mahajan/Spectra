"""Secret detection. Credentials are assembled at run time so this file contains none."""

import base64
import json
import random
import string
import time

import pytest

from spectra_audit.engine import secrets

RNG = random.Random(7)
ALNUM = string.ascii_letters + string.digits


def rand(n, alphabet=ALNUM):
    return "".join(RNG.choice(alphabet) for _ in range(n))


def jwt(**claims):
    part = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")  # noqa: E731
    return ".".join((part({"alg": "HS256", "typ": "JWT"}), part(claims), rand(43)))


HEX = "0123456789abcdef"
REAL = {
    "aws-key": "AKIA" + rand(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"),
    "github-token": "ghp_" + rand(36),
    "gitlab-token": "glpat-" + rand(20),
    "slack-token": "xoxb-" + rand(12, string.digits) + "-" + rand(24),
    "stripe-key": "sk_live_" + rand(24),
    "anthropic-key": "sk-ant-api03-" + rand(95),
    "openai-key": "sk-proj-" + rand(60),
    "npm-token": "npm_" + rand(36),
    "digitalocean-token": "dop_v1_" + rand(64, HEX),
    "telegram-token": rand(9, "123456789") + ":AA" + rand(33),
    "sendgrid-key": "SG." + rand(22) + "." + rand(43),
}


@pytest.mark.parametrize("kind", REAL)
def test_known_formats(kind):
    text = f'client = connect("{REAL[kind]}")\n'
    assert [h.kind for h in secrets.find(text)] == [kind]
    assert REAL[kind] not in secrets.redact(text)


@pytest.mark.parametrize("line", [
    'password = os.environ["DB_PASSWORD"]', 'password = "changeme"', 'api_key = "YOUR_API_KEY_HERE"',
    'publicKeyToken="30ad4fe6b2a6aeed"', 'TOKENIZER = "cl100k_base"', 'TOKEN_ALGORITHM = "HS256-RS512"',
    'const tokenAddress = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"', 'password_hasher="argon2id"',
    'existingSecret: "postgres-auth-v2"', 'SECRET = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:db-a1B2c3"',
    'token = "<your-token>"', 'SECRET = "${SECRET}"', 'password_field = "user_password_1"',
    'label = {"password": "Password"}', 'tokenUrl = "https://auth.example.com/oauth2/token1"',
    'reset_password_path = "/account/reset1"', 'key = "AKIAIOSFODNN7EXAMPLE"', 'apiKey: "{{ api_key_1 }}"',
    'token_type = "bearer_token_2"', 'password = "password123"', 'secret = "access-token"', 'secrets = ("OPENAI_*", "MY_KEY")',
])
def test_placeholders_are_ignored(line):
    assert list(secrets.find(line + "\n")) == []


def test_generic_assignment():
    value = "k9" + rand(24)
    hits = list(secrets.find(f'STRIPE_WEBHOOK_SECRET = "{value}"\n'))
    assert [(h.kind, h.confidence) for h in hits] == [("hardcoded", "high")]
    assert list(secrets.find(f'"db_password": "Tr0ub4dor&{rand(2)}",\n'))[0].confidence in ("medium", "high")


def test_supabase_roles():
    assert list(secrets.find(f'k = "{jwt(role="anon", exp=9e9)}"')) == []
    assert [h.severity for h in secrets.find(f'k = "{jwt(role="service_role", exp=9e9)}"')] == ["critical"]
    assert [h.severity for h in secrets.find(f'k = "{jwt(sub="1", exp=100)}"')] == ["low"]


def test_database_urls():
    pw = rand(14)
    remote = list(secrets.find(f"DATABASE_URL=postgres://app:{pw}@db-1.prod.acme.io:5432/x"))
    local = list(secrets.find(f"DATABASE_URL=postgres://app:{pw}@localhost:5432/x"))
    assert [h.severity for h in remote] == ["high"] and [h.severity for h in local] == ["low"]
    assert list(secrets.find("postgres://postgres:postgres@prod.acme.io/x")) == []


def test_private_key_is_hidden_without_moving_lines():
    body = "\n".join(rand(64) for _ in range(6))
    text = f"a = 1\nKEY = '''-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----'''\nb = 2\n"
    shown = secrets.redact(text)
    assert body[:20] not in shown and body[-20:] not in shown
    assert shown.split("\n").index("b = 2") == text.split("\n").index("b = 2")
    assert list(secrets.find('if "-----BEGIN PRIVATE KEY-----" in text: pass\n')) == []


@pytest.mark.parametrize("name", [
    "TOKENIZER_API_KEY", "tokenizer.auth_token", "ALGORITHMIA_API_KEY", "PASSWORD_HASHER_SECRET", "TOKEN_TYPEFORM", "secret_conversion",
    "jwt_algorithm_secret", "token_model_key", "tokenizer_api_key_prod", "hasher.token",
])
def test_a_key_is_a_key_whatever_it_is_for(name):
    line = f'{name} = "{rand(30)}k9"\n'
    assert len(list(secrets.find(line))) == 1 and "k9" not in secrets.redact(line)


@pytest.mark.parametrize("line", [
    'tokenizer_model = "cl100k_base"', 'tokenizer_repo = "meta-llama/Llama-3.1-8B-Instruct"', 'TOKENIZER_ENCODING = "o200k_base"',
    'tokenizer_revision = "9b5ad71b2ce5302211f9c61530b329a4922fc6a4"', 'token_mint_usdc = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"',
    'TOKENIZER_SHA256 = "9b5ad71b2ce5302211f9c61530b329a4922fc6a49b5ad71b2ce5302211f9c61530b3"', 'publicKeyTokenValue = "30ad4fe6b2a6aeed"',
    'jwt_token_algorithms = "RS256-HS512"', 'existingSecretPasswordKey: "auth-pw-v2"', 'tokenTypeDefault = "bearer_token_2"',
    'secret_version = "projects7/v3a"', 'apiKeyVersion = "2024-10-01a"',
])
def test_settings_around_tokens_are_no_keys(line):
    assert list(secrets.find(line + "\n")) == []


def test_prose_that_mentions_a_key_is_read_quickly():
    text = ("It has to start with -----BEGIN PRIVATE KEY----- on a line of its own, then come the lines with the key itself, and "
            "the last line has to be the matching end marker. Do not leave out any line, because the server then refuses it.\n")
    began = time.monotonic()
    assert list(secrets.find(text * 50)) == [] and secrets.redact(text) == text
    assert time.monotonic() - began < 2


def test_findings_never_contain_the_value():
    text = f'token = "{REAL["github-token"]}"\nagain = "{REAL["github-token"]}"\n'
    findings = secrets.scan("a.py", text, "source")
    assert len(findings) == 1 and findings[0].duplicates == ["a.py:2"]
    assert REAL["github-token"] not in json.dumps(findings[0].to_dict())
    assert secrets.scan("tests/a.py", text, "test")[0].severity == "low"
