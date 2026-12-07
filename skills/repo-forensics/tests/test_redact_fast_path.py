"""The redactor's trigger-word fast path must never skip a redaction the full path makes."""
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
import _redact  # noqa: E402

PIECES = ["auth", "orization", "Authorization", " ", ":", "=", "x-", "api", "-key", "_key", "key",
          "Bearer ", "BEARER ", "tok", "en", "TOKEN", "sec", "ret", "pass", "word", "wd", "p", "PWD",
          "cookie", "Cookie", "cred", "ential", "private", "client_", "abc123XYZ", "'", '"', "_", "-",
          "https://u:p@x.example/?token=1 ", "github_", "npm_", "session_", "\n", "name: release "]


def _full(text):
    if "://" in text:
        text = _redact._URL_IN_TEXT_RE.sub(lambda m: _redact.redact_url(m.group(0)), text)
    return _redact._redact_headers_and_kv(text)


def test_fast_path_matches_full_path_on_random_text():
    rng = random.Random(1337)
    for _ in range(20000):
        text = "".join(rng.choice(PIECES) for _ in range(rng.randint(1, 12)))
        if text.endswith(")"):
            continue
        assert _redact.redact_credentials(text) == _full(text), text


def test_every_credential_key_name_contains_a_trigger():
    for name in ("access_token", "refresh_token", "id_token", "auth_token", "api_token", "api_key",
                 "apikey", "secret_key", "private_key", "client_secret", "bearer_token", "session_token",
                 "github_token", "gh_token", "npm_token", "openai_api_key", "anthropic_api_key", "token",
                 "secret", "password", "passwd", "pwd", "credential", "authorization", "x-api-key",
                 "api-key", "x-auth-token", "x-access-token", "x-secret-key", "cookie", "bearer"):
        assert any(t in name for t in _redact._CRED_TRIGGERS), name


def test_non_ascii_case_folding_still_redacted():
    # U+017F (long s) folds to "s" under re.IGNORECASE, so "paſſword" is a key name.
    assert "<redacted>" in _redact.redact_credentials("paſſword=hunter2xyz")
