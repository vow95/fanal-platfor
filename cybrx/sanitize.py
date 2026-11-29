"""Sanitizing boundary for scanner-controlled text (SBD-44).

Every string that comes from a scanner (nuclei, nmap) passes through this module before it
becomes part of a Finding, an Asset or CLI output. Two layers, so safety does not rest on
regular expressions alone:

1. Allow-list (safe_value): short values (usernames, extracted values, meta values) are shown
   only if they are made of plain characters and do not look like a secret. Anything else is
   withheld. Example: "index.php" -> shown; "$6$SALT$HASH" or "eyJhbGciOi..." -> withheld.
2. Redaction (redact_text): free text that must be kept (template titles, descriptions,
   URLs) has known secret shapes masked, command output replaced by a summary, control
   characters removed and the length capped.
   Example: "password=TOPSECRET" -> "password=T*****";
            "Authorization: Bearer abc" -> "Authorization: [REDACTED]";
            "root:x:0:0:root:/root:/bin/bash" -> "[command output removed: 1 passwd-style line]".

Passwords are shown as their first character plus a fixed "*****" (length hidden):
"msfadmin" -> "m*****".
"""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

MAX_DETAIL_CHARS = 300
_STARS = "*****"

# --- Masking --------------------------------------------------------------------------------------


def mask(value: object) -> str:
    """Keep only the first character, then a fixed 5 stars, so the length is hidden too.

    Example: "msfadmin" -> "m*****", "123456" -> "1*****", "ab" -> "a*****", "" -> "".
    A first character that is not plain printable text is hidden too: "\\nabc" -> "*****".
    """
    value = str(value)
    if not value:
        return ""
    first = value[0]
    if not first.isprintable() or first.isspace() or not first.isascii():
        return _STARS
    return first + _STARS


# --- Secret-looking key names -----------------------------------------------------------------------

# Whole tokens (split on non-alphanumerics) that mark a secret: "ssh_key", "auth", "sid".
_SECRET_TOKENS = frozenset({
    "pass", "pwd", "passwd", "password", "passwords", "passphrase", "secret", "secrets", "token", "tokens",
    "key", "apikey", "privatekey", "cookie", "cookies", "session", "sessionid", "sessid", "sid", "auth",
    "authorization", "cred", "creds", "credential", "credentials", "hash", "nthash", "lmhash", "otp", "pin",
})
# Substrings that mark a secret even inside a compound name: "accessToken", "dbPassword".
_SECRET_SUBSTRINGS = ("password", "passwd", "secret", "token", "apikey", "api_key", "api-key",
                      "sessionid", "credential", "cookie", "privatekey", "private_key")
PASSWORD_KEYS = frozenset({"password", "passwords", "pass", "passwd", "pwd", "passphrase"})


def is_secret_key(name: str) -> bool:
    """True if a field name suggests its value is a secret.

    Examples: "password", "api_key", "accessToken", "PHPSESSID" -> True;
    "keyexchange", "monkey", "database", "paths" -> False.
    """
    n = str(name).lower()
    if any(s in n for s in _SECRET_SUBSTRINGS):
        return True
    if n in ("phpsessid", "jsessionid", "aspsessionid"):
        return True
    return any(t in _SECRET_TOKENS for t in re.split(r"[^a-z0-9]+", n) if t)


# --- Redaction of free text --------------------------------------------------------------------------

_PASSWD_LINE_RE = re.compile(
    r"(?m)(?:^|(?<=\s))[A-Za-z0-9_.-]{1,64}:[^:\s]*:\d+:\d+:[^:\n]*:[^:\n]*:[^:\s]*")
_SHADOW_LINE_RE = re.compile(
    r"(?m)(?:^|(?<=\s))[A-Za-z0-9_.-]{1,64}:(?:\$[^:\s]*|[*!x]{1,2}|):\d*:\d*:\d*:\d*:\d*:\d*:\d*")
_CRYPT_HASH_RE = re.compile(r"\$(?:1|2[abxy]?|5|6|y|7|md5|sha1|apr1)\$[^\s:\"']+")
_PEM_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S)
_HEADER_RE = re.compile(
    r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token)"
    r"\s*:\s*[^\r\n]*")
_SCHEME_TOKEN_RE = re.compile(r"(?i)\b(bearer|basic|digest|negotiate|ntlm)\s+[A-Za-z0-9._~+/=-]{4,}")
_SECRET_NAMES = (r"password|passwd|pwd|pass|passphrase|access_token|refresh_token|id_token|auth_token|token"
                 r"|client_secret|secret|api[_-]?key|apikey|access[_-]?key|private[_-]?key|key"
                 r"|phpsessid|jsessionid|sessionid|session|sessid|sid|auth|credentials?")
_INLINE_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(" + _SECRET_NAMES + r")(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s&;,\"'<>]+)")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_URL_RE = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^\s\"'<>]+")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]")


def _account_lines(text: str) -> int:
    """Count passwd/shadow entries; one entry matching both patterns counts once."""
    starts = {m.start() for m in _PASSWD_LINE_RE.finditer(text)}
    starts |= {m.start() for m in _SHADOW_LINE_RE.finditer(text)}
    return len(starts)


def _mask_inline(m: re.Match) -> str:
    value = m.group(3)
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    if value.endswith(_STARS) and len(value) <= len(_STARS) + 1:      # already masked
        return f"{m.group(1)}={value}"
    return f"{m.group(1)}={mask(value)}"


def clean(text: object, limit: int, *, multiline: bool = False) -> str:
    """Remove control characters, flatten newlines (unless multiline) and cap the length.

    Example: clean("a\\x1b[31mb\\nc", 10) -> "a[31mb c".
    """
    text = str(text)
    if multiline:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        text = "\n".join(_CONTROL_RE.sub("", line).replace("\t", " ").rstrip() for line in text.split("\n"))
        text = re.sub(r"\n{3,}", "\n\n", text).strip()
    else:
        text = re.sub(r"\s+", " ", _CONTROL_RE.sub("", text.replace("\n", " ").replace("\t", " "))).strip()
    return text if len(text) <= limit else text[:limit] + "…"


def redact_text(text: object, limit: int = MAX_DETAIL_CHARS, *, multiline: bool = False) -> str:
    """Remove command output and secrets from a tool string, then clean and cap it.

    Examples: "root:x:0:0:root:/root:/bin/bash" -> "[command output removed: 1 passwd-style line]";
              'password="TOP SECRET"' -> "password=T*****";
              "https://h/p?token=abc" -> "https://h/p?token=a*****".
    """
    text = str(text)
    n = _account_lines(text)
    if n:
        return f"[command output removed: {n} passwd-style line{'s' if n != 1 else ''}]"
    text = _PEM_RE.sub("[REDACTED PRIVATE KEY]", text)
    text = _HEADER_RE.sub(lambda m: f"{m.group(1)}: [REDACTED]", text)
    text = _SCHEME_TOKEN_RE.sub(lambda m: f"{m.group(1)} [REDACTED]", text)
    text = _JWT_RE.sub("[REDACTED TOKEN]", text)
    text = _AWS_KEY_RE.sub("[REDACTED KEY]", text)
    text = _CRYPT_HASH_RE.sub("[REDACTED HASH]", text)
    text = _URL_RE.sub(lambda m: sanitize_url(m.group(0), limit=10_000, _redact=False), text)
    text = _INLINE_SECRET_RE.sub(_mask_inline, text)
    return clean(text, limit, multiline=multiline)


# --- URLs and destinations ------------------------------------------------------------------------


_QUERY_KEY_RE = re.compile(r"[A-Za-z0-9_.\[\]-]{1,64}")


def sanitize_url(value: object, limit: int = MAX_DETAIL_CHARS, *, _redact: bool = True) -> str:
    """Make a URL or host:port safe to store.

    - no user:password@, no #fragment, no ;path-parameters (;jsessionid=...);
    - query parameters: a secret-looking name -> value masked; a plain value -> kept;
      anything else (odd names, values that are not plain) -> "[withheld]" (allow-list).
    Examples: "http://admin:pw@10.0.0.1/a?token=abc&x=1#f" -> "http://10.0.0.1/a?token=a*****&x=1";
              "192.168.56.104:21" -> "192.168.56.104:21".
    """
    value = str(value)
    n = _account_lines(value)
    if n:
        return f"[command output removed: {n} passwd-style line{'s' if n != 1 else ''}]"
    if "://" in value:
        try:
            parts = urlsplit(value)
            host = parts.hostname or ""
            if ":" in host:
                host = f"[{host}]"
            port = parts.port
            netloc = f"{host}:{port}" if port else host
            pairs = []
            for k, v in parse_qsl(parts.query, keep_blank_values=True):
                if not _QUERY_KEY_RE.fullmatch(k):
                    pairs.append(("[withheld]", ""))
                elif is_secret_key(k):
                    pairs.append((k, mask(v)))
                else:
                    pairs.append((k, v if v == "" or safe_value(v, 200) else "[withheld]"))
            query = urlencode(pairs, safe="*/:[]")
            path = parts.path.split(";", 1)[0]                  # drop ;jsessionid=... path parameters
            if _account_lines(path):
                path = "/[withheld]"
            value = urlunsplit((parts.scheme.lower(), netloc, quote(path, safe="/%:@!$'()*+,=-._~"), query, ""))
        except ValueError:
            value = "[unparsable URL removed]"
    return redact_text(value, limit) if _redact else value


# --- Allow-list for short values -------------------------------------------------------------------

_SAFE_VALUE_RE = re.compile(r"[A-Za-z0-9/._][A-Za-z0-9 ._/@+:,()#-]*")
_USERNAME_RE = re.compile(r"[A-Za-z0-9._@-]{1,64}")
# A run of 20+ letters/digits with no separators, mixing both: base64/hex secrets, session IDs.
_TOKEN_LIKE_RE = re.compile(r"[A-Za-z0-9+/=_]{20,}")


def safe_value(value: object, limit: int = 80) -> str | None:
    """Return the value if it is plain, short and not secret-looking; otherwise None (withhold it).

    Examples: "index.php", "/phpinfo.php", "template1", "OpenSSH 4.7p1" -> kept;
    "$6$SALT$HASH", "a\\nb", "token=abc", "dGhpc2lzYXNlY3JldHRva2VuMTIz" -> None.
    """
    value = str(value).strip()
    if not value or len(value) > limit or not _SAFE_VALUE_RE.fullmatch(value):
        return None
    if any(re.search(r"\d", w) and re.search(r"[A-Za-z]", w)
           for w in _TOKEN_LIKE_RE.findall(value)):
        return None
    if redact_text(value, limit=10_000) != value:
        return None
    return value


def safe_username(value: object) -> str | None:
    """A username is shown only if it is plain: "msfadmin" -> kept; "admin password=x" -> None."""
    value = str(value).strip()
    if not _USERNAME_RE.fullmatch(value) or redact_text(value, limit=10_000) != value:
        return None
    return value
