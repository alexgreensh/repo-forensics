#!/usr/bin/env python3
"""
vuln_feed.py - CVE + KEV enrichment for repo-forensics.

Two data sources:
  1. CISA KEV catalog — CVEs confirmed actively exploited in the wild.
     Pulled as a single ~2 MB JSON file, cached locally for 24h.
     URL: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

  2. OSV (Open Source Vulnerabilities) query API — per-package lookup.
     Called only for packages we actually see in a manifest, cached 24h.
     URL: https://api.osv.dev/v1/query

Security model:
  - Feed URLs are module constants. The public functions accept NO url override
    (prevents SSRF / ENV-var abuse of our own fetcher).
  - HTTPS only. Response size caps. JSON parse + schema gate before use.
  - Cache files written atomically (tempfile + os.replace) with 0o600.
  - Package/version/ecosystem inputs validated against strict regex before
    being sent over the wire. No shell, no subprocess.
  - Any network or parse failure returns an empty result — the scanner
    continues with local data rather than crashing.

Usage:
  from vuln_feed import get_kev_cves, check_package_vulnerabilities

  kev = get_kev_cves()                      # set[str] of CVE IDs
  vulns = check_package_vulnerabilities(
      "npm", "lodash", "4.17.20", kev_set=kev
  )
  # vulns -> list[dict] with id, aliases, summary, severity, in_kev, fixed_in

CLI:
  python3 vuln_feed.py --update          # refresh KEV cache
  python3 vuln_feed.py --show            # show cache status
  python3 vuln_feed.py --query npm lodash 4.17.20

Created by Alex Greenshpun
"""

import os
import sys
import json
import re
import time
import urllib.request
import urllib.error

# Ensure sibling forensics_core is importable regardless of load context.
_SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

import safe_cache

# ---- Hardcoded feed endpoints (NO user override at public API) ------------
KEV_FEED_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
OSV_QUERY_URL = "https://api.osv.dev/v1/query"

# ---- Limits (security: bomb/DoS protection) -------------------------------
KEV_MAX_BYTES = 20 * 1024 * 1024          # 20 MB — KEV is currently ~2 MB
OSV_RESPONSE_MAX_BYTES = 2 * 1024 * 1024  # 2 MB per OSV response
NETWORK_TIMEOUT_SEC = 10
KEV_CACHE_MAX_AGE_HOURS = 24
OSV_CACHE_MAX_AGE_HOURS = 24

KEV_CACHE_FILENAME = "kev.json"
OSV_CACHE_FILENAME = "osv-queries.json"

USER_AGENT = "repo-forensics-vuln-feed/1.0 (+https://github.com/alexgreensh/repo-forensics)"

# ---- Input validation regexes --------------------------------------------
#
# OSV accepts JSON, so shell-injection is not the concern — but a malformed
# manifest could still push 50KB of unicode junk into our POST body or be
# used to waste bandwidth. Keep names and versions to reasonable shapes.
_ECOSYSTEM_ALLOW = {
    "npm", "PyPI", "Go", "Maven", "NuGet", "RubyGems",
    "crates.io", "Packagist", "Hex", "Pub",
}
_PKG_NAME_RE = re.compile(r"^[A-Za-z0-9@/._+-]{1,214}$")
_VERSION_RE = re.compile(r"^[A-Za-z0-9._+\-:~^]{1,64}$")
_CVE_ID_RE = re.compile(r"\ACVE-\d{4}-\d{4,19}\Z", re.IGNORECASE | re.ASCII)

# Strip control chars (0x00-0x1F except \t, plus 0x7F) and BIDI overrides.
# B2 fix: also strip C1 control range (0x80-0x9F); U+009B is the single-byte
# C1 CSI that acts as \x1b[ in terminals processing 8-bit controls, and
# U+0090/009D/009E/009F are string-mode C1 controls.
# Prevents log/terminal injection when OSV summaries or package names are
# embedded in Finding titles/descriptions printed by the scanner.
_CTRL_AND_BIDI_RE = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f\x80-\x9f\u202a-\u202e\u2066-\u2069]"
)


def _sanitize_display_text(s, max_len=300):
    """Remove control chars and BIDI overrides from text that will be printed.
    Untrusted inputs: OSV summary, aliases, package names echoed in findings."""
    if not isinstance(s, str):
        return ""
    cleaned = _CTRL_AND_BIDI_RE.sub("", s)
    return cleaned[:max_len]


def canonicalize_pkg_name(ecosystem, name):
    """Canonical package identity for dedup + query.
    PyPI uses PEP 503: lowercase, any run of _ . - becomes a single -.
    Everything else: simple lowercase."""
    if not isinstance(name, str):
        return name
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower()


# ========================================================================
# Cache helpers
# ========================================================================

def _cache_dir(cache_dir=None):
    if cache_dir:
        return cache_dir
    return os.path.join(
        os.path.expanduser("~"), ".cache", "repo-forensics"
    )


def _cache_path(filename, cache_dir=None):
    return os.path.join(_cache_dir(cache_dir), filename)


def _atomic_write(path, data):
    """Write JSON atomically with mode 0o600. Delegates to the shared helper
    in forensics_core for consistent semantics across all cache writers."""
    if safe_cache.should_skip_root_write(path):
        raise PermissionError("skipping cache write as root in non-root directory")
    import forensics_core
    forensics_core.atomic_write_json(path, data, mode=0o600)


_CACHE_FILE_MAX_BYTES = 50 * 1024 * 1024  # hard ceiling for any cache read


def _load_cache(path, max_age_hours):
    data = safe_cache.read_json_cache_file(path, _CACHE_FILE_MAX_BYTES)
    if not isinstance(data, dict):
        return None
    cached_at = data.get("_cached_at")
    now = time.time()
    # Last resort waives age limit and tolerates a modest backward clock step (1h).
    max_future = 3600 if max_age_hours is None else 300
    if not safe_cache.is_valid_cached_at(cached_at, now, max_future=max_future):
        return None
    if max_age_hours is not None and cached_at < now - max_age_hours * 3600:
        return None
    return data


def cache_freshness(path, max_age_hours, now=None):
    """Describe cache age without treating unavailable evidence as clean."""
    now = time.time() if now is None else now
    data = safe_cache.read_json_cache_file(path, _CACHE_FILE_MAX_BYTES)
    if not isinstance(data, dict):
        return {"status": "RECHECK_REQUIRED", "checked_at": None}
    base = os.path.basename(path)
    if base == KEV_CACHE_FILENAME or "cve_ids" in data:
        if not _kev_cache_passes_floor(data):
            return {"status": "RECHECK_REQUIRED", "checked_at": None}
    if base == OSV_CACHE_FILENAME and "_cached_at" not in data:
        # OSV cache stores timestamps per entry rather than at top level.
        entry_ts = [
            e.get("_cached_at")
            for e in data.values()
            if isinstance(e, dict)
            and safe_cache.is_valid_cached_at(e.get("_cached_at"), now)
        ]
        if not entry_ts:
            return {"status": "RECHECK_REQUIRED", "checked_at": None}
        cached_at = max(entry_ts)
    else:
        cached_at = data.get("_cached_at")
        if not safe_cache.is_valid_cached_at(cached_at, now):
            return {"status": "RECHECK_REQUIRED", "checked_at": None}
    checked_at = float(cached_at)
    age = max(0.0, now - checked_at)
    abs_path = os.path.abspath(path)
    stale = age > max_age_hours * 3600 or any(p == abs_path for p, _ in _OSV_STALE_WARNED)
    return {
        "status": "STALE" if stale else "FRESH",
        "checked_at": checked_at,
        "age_seconds": age,
    }


# ========================================================================
# HTTPS fetch (hardened)
# ========================================================================

def _https_fetch(url, max_bytes, body=None, opener=None, timeout=None):
    """Hardened HTTPS fetch. Returns bytes or raises urllib.error.URLError.

    Hard rules (defense-in-depth, not negotiable):
      - URL must begin with "https://" — http:// is rejected.
      - Response is read with an explicit byte cap; oversize responses raise.
      - A fixed User-Agent and a tight timeout are always applied.
      - Method is inferred: POST iff body is given, else GET.

    Optional (added for the dead_anchors scanner's SSRF/redirect hardening; all
    pre-existing callers keep the historical behavior via the defaults):
      - opener: a urllib.request.OpenerDirector to use instead of the default
        global opener (e.g. a no-redirect / bounded-redirect opener). When None
        the module-global opener is used exactly as before.
      - timeout: per-call socket timeout in seconds. When None the module-wide
        NETWORK_TIMEOUT_SEC is used. Callers pass min(NETWORK_TIMEOUT_SEC,
        remaining_deadline) so one probe can never overrun the whole-pass budget.
    """
    if not isinstance(url, str) or not url.startswith("https://"):
        raise urllib.error.URLError(f"refusing non-https URL: {url!r}")

    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    data = None
    method = "GET"
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
        method = "POST"

    to = NETWORK_TIMEOUT_SEC if timeout is None else max(0.001, float(timeout))
    open_fn = opener.open if opener is not None else urllib.request.urlopen
    req = urllib.request.Request(url, headers=headers, data=data, method=method)
    with open_fn(req, timeout=to) as resp:
        # read(N+1) lets us detect overflow without loading more than needed
        raw = resp.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise urllib.error.URLError(
                f"response exceeded {max_bytes} byte cap for {url}"
            )
        return raw


# ========================================================================
# KEV (CISA Known Exploited Vulnerabilities)
# ========================================================================

def fetch_kev():
    """Download and parse the KEV catalog. Returns dict or None on failure.

    Expected shape: {catalogVersion, dateReleased, count, vulnerabilities: [...]}
    We defensively gate on the top level being a dict with a list field.
    """
    try:
        raw = _https_fetch(KEV_FEED_URL, KEV_MAX_BYTES)
        data = json.loads(raw.decode("utf-8"))
    except (urllib.error.URLError, json.JSONDecodeError, OSError, ValueError, RecursionError) as e:
        print(f"[!] KEV fetch failed: {e}", file=sys.stderr)
        return None
    if not isinstance(data, dict):
        return None
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list):
        return None
    return data


def _update_kev_cache(cache_dir=None):
    """Pull KEV catalog and write to cache. Returns (success, message, cve_ids_or_None)."""
    data = fetch_kev()
    if data is None:
        return False, "KEV fetch failed (scanner will use stale cache if present)", None
    cve_ids = []
    for v in data.get("vulnerabilities", []):
        if not isinstance(v, dict):
            continue
        cid = v.get("cveID")
        if isinstance(cid, str) and _CVE_ID_RE.fullmatch(cid):
            cve_ids.append(cid.upper())
    cve_ids = sorted(set(cve_ids))
    # Producer and consumer must share the same acceptance invariant.  The
    # public KEV catalog has 1000+ entries; fewer than 100 means truncated or
    # poisoned data and must never replace the last known-good cache.
    if len(cve_ids) < 100:
        return False, (f"KEV catalog rejected as truncated/poisoned: "
                       f"{len(cve_ids)} valid CVEs (last known-good cache preserved)"), None
    payload = {
        "_cached_at": time.time(),
        "catalogVersion": data.get("catalogVersion"),
        "dateReleased": data.get("dateReleased"),
        "count": len(cve_ids),
        "cve_ids": cve_ids,
    }
    fetched = set(cve_ids)
    try:
        _atomic_write(_cache_path(KEV_CACHE_FILENAME, cache_dir), payload)
    except OSError as e:
        return False, f"KEV cache write failed: {e}", fetched
    return True, f"KEV catalog cached: {len(cve_ids)} CVEs (v{payload['catalogVersion']})", fetched


def update_kev_cache(cache_dir=None):
    """Pull KEV catalog and write to cache. Returns (success, message)."""
    ok, msg, _fetched = _update_kev_cache(cache_dir)
    return ok, msg


_ORIG_UPDATE_KEV_CACHE = update_kev_cache


def _extract_valid_kev_cves(cached):
    """Return the set of distinct well-formed CVE IDs from a KEV cache dict,
    or None if cve_ids is missing or contains any non-string item."""
    ids = cached.get("cve_ids")
    if not isinstance(ids, list):
        return None
    valid = set()
    for cid in ids:
        if not isinstance(cid, str):
            return None
        if _CVE_ID_RE.fullmatch(cid):
            valid.add(cid.upper())
    return valid


def _kev_cache_passes_floor(cached):
    """Consumer-side mirror of update_kev_cache's acceptance invariant: the
    public KEV catalog has 1000+ entries, so fewer than 100 distinct
    well-formed CVE IDs (or non-string items) means truncated or poisoned
    data and must never be trusted."""
    valid = _extract_valid_kev_cves(cached)
    return valid is not None and len(valid) >= 100


def get_kev_cves(cache_dir=None, offline=False):
    """Return the set of CVE IDs currently in the CISA KEV catalog.

    - Uses cache if present and fresh (<24h).
    - If cache is stale or missing and offline=False, refreshes in-process.
    - If all lookups fail, returns an empty set (scanner continues gracefully).
    """
    path = _cache_path(KEV_CACHE_FILENAME, cache_dir)
    cached = _load_cache(path, KEV_CACHE_MAX_AGE_HOURS)
    # Sanity floor: real KEV catalog has 1000+ CVEs. A cache with <100 distinct
    # well-formed entries is almost certainly poisoned or truncated.
    if cached is not None and not _kev_cache_passes_floor(cached):
        print("[!] KEV cache appears truncated/poisoned; "
              + ("refreshing" if not offline else "ignoring"),
              file=sys.stderr)
        cached = None
    if cached is None and not offline:
        if update_kev_cache is _ORIG_UPDATE_KEV_CACHE:
            ok, msg, fetched = _update_kev_cache(cache_dir)
        else:
            ok, msg = update_kev_cache(cache_dir)
            fetched = None
        if not ok and fetched is not None:
            safe_cache._warn_once(path, "kev_write", f"[!] {msg}")
        if fetched is not None:
            return fetched
        if ok:
            cached = _load_cache(path, KEV_CACHE_MAX_AGE_HOURS)
            if cached is not None and not _kev_cache_passes_floor(cached):
                cached = None
    if cached is None:
        # Stale cache as last resort: the age limit is waived, but every
        # other content gate still holds (size cap, regular file, JSON object
        # shape, valid _cached_at, and >=100 distinct well-formed CVEs).
        # A cache rejected above must not be resurrected here when the
        # refresh is unavailable (offline or fetch failure).
        candidate = _load_cache(path, None)
        if candidate is not None and _kev_cache_passes_floor(candidate):
            cached = candidate
        else:
            return set()
    valid = _extract_valid_kev_cves(cached)
    return valid if valid is not None and len(valid) >= 100 else set()


# ========================================================================
# OSV (per-package query API)
# ========================================================================

def _validate_query_inputs(ecosystem, name, version):
    if ecosystem not in _ECOSYSTEM_ALLOW:
        return False
    if not isinstance(name, str) or not _PKG_NAME_RE.match(name):
        return False
    if not isinstance(version, str) or not _VERSION_RE.match(version):
        return False
    return True


def _osv_cache_key(ecosystem, name, version):
    return f"{ecosystem}::{name}::{version}"


# Per-process negative cache (ecosystem -> time of last failure).
# Short TTL: enough to avoid a retry storm for a ~500-package lockfile
# when OSV is briefly rate-limiting (429) or down (5xx). Not persisted.
_OSV_DEGRADED = {}
_OSV_DEGRADED_TTL_SEC = 60
_OSV_STALE_WARNED = set()


def _osv_note_stale_hit(ecosystem, cache_dir=None):
    key = (os.path.abspath(_cache_path(OSV_CACHE_FILENAME, cache_dir)), ecosystem)
    if key not in _OSV_STALE_WARNED:
        _OSV_STALE_WARNED.add(key)
        print(
            f"[!] OSV cache has expired entries for {ecosystem} (offline); results may be incomplete",
            file=sys.stderr,
        )


def _osv_is_degraded(ecosystem):
    ts = _OSV_DEGRADED.get(ecosystem)
    return ts is not None and (time.time() - ts) < _OSV_DEGRADED_TTL_SEC


def _osv_mark_degraded(ecosystem):
    _OSV_DEGRADED[ecosystem] = time.time()


def _load_osv_cache(cache_dir=None):
    path = _cache_path(OSV_CACHE_FILENAME, cache_dir)
    data = safe_cache.read_json_cache_file(path, _CACHE_FILE_MAX_BYTES)
    if not isinstance(data, dict):
        return {}
    return data


def _save_osv_cache(cache, cache_dir=None):
    _atomic_write(_cache_path(OSV_CACHE_FILENAME, cache_dir), cache)


def _is_valid_cached_osv_vuln(v):
    """Validate inner field types of a cached OSV vulnerability entry."""
    if not isinstance(v, dict):
        return False
    if "id" in v and not isinstance(v["id"], str):
        return False
    aliases = v.get("aliases")
    if aliases is not None and (
        not isinstance(aliases, list)
        or not all(isinstance(a, str) for a in aliases)
    ):
        return False
    fixed_in = v.get("fixed_in")
    if fixed_in is not None and (
        not isinstance(fixed_in, list)
        or not all(isinstance(f, str) for f in fixed_in)
    ):
        return False
    summary = v.get("summary")
    if summary is not None and not isinstance(summary, str):
        return False
    sev = v.get("severity")
    if sev is not None:
        if not isinstance(sev, dict):
            return False
        for k in ("type", "score"):
            if k in sev and sev[k] is not None and not isinstance(sev[k], str):
                return False
    return True


def query_osv(ecosystem, name, version, cache_dir=None, offline=False):
    """Query OSV for vulnerabilities in (ecosystem, name, version).

    Returns list[dict] with normalized shape:
      {"id": ..., "aliases": [...], "summary": ..., "severity": ...,
       "references": [...]}

    Errors and invalid inputs return []. A per-(pkg,version) 24h cache
    prevents hammering api.osv.dev on repeat scans.
    """
    if not _validate_query_inputs(ecosystem, name, version):
        return []

    cache = _load_osv_cache(cache_dir)
    key = _osv_cache_key(ecosystem, name, version)
    entry = cache.get(key)
    now = time.time()
    if entry is not None:
        cached_at = entry.get("_cached_at") if isinstance(entry, dict) else None
        vulns_cached = entry.get("vulns") if isinstance(entry, dict) else None
        if (safe_cache.is_valid_cached_at(cached_at, now)
                and isinstance(vulns_cached, list)
                and all(_is_valid_cached_osv_vuln(v) for v in vulns_cached)):
            if (now - cached_at) / 3600 <= OSV_CACHE_MAX_AGE_HOURS:
                return vulns_cached
            if offline:
                _osv_note_stale_hit(ecosystem, cache_dir)
        else:
            safe_cache._warn_once(
                _cache_path(OSV_CACHE_FILENAME, cache_dir),
                ("osv_reject", ecosystem),
                f"[!] OSV cache entry rejected for {ecosystem}/{name}@{version}",
            )
            if offline:
                _osv_mark_degraded(ecosystem)

    if offline:
        return []

    # In-process negative-cache shortcircuit: if OSV just failed for this
    # ecosystem in the last 60s, don't hammer it again in the same scan run.
    if _osv_is_degraded(ecosystem):
        return []

    body = {"package": {"ecosystem": ecosystem, "name": name}, "version": version}
    try:
        raw = _https_fetch(OSV_QUERY_URL, OSV_RESPONSE_MAX_BYTES, body=body)
        data = json.loads(raw.decode("utf-8"))
    except (urllib.error.URLError, json.JSONDecodeError, OSError, ValueError, RecursionError) as e:
        print(f"[!] OSV query failed for {ecosystem}/{name}@{version}: {e}",
              file=sys.stderr)
        _osv_mark_degraded(ecosystem)
        return []

    vulns = _normalize_osv_vulns(data)
    cache[key] = {"_cached_at": time.time(), "vulns": vulns}
    # Guard against unbounded cache growth
    if len(cache) > 5000:
        # Drop oldest entries (rough LRU by cached_at)
        def _entry_ts(kv):
            if isinstance(kv[1], dict):
                ts = kv[1].get("_cached_at")
                if safe_cache.is_valid_cached_at(ts, now):
                    return float(ts)
            return 0.0
        items = sorted(cache.items(), key=_entry_ts)
        cache = dict(items[-4000:])
    try:
        _save_osv_cache(cache, cache_dir)
    except OSError as e:
        safe_cache._warn_once(
            _cache_path(OSV_CACHE_FILENAME, cache_dir),
            "osv_write",
            f"[!] OSV cache write failed: {e}",
        )
    return vulns


def _normalize_osv_vulns(data):
    """Extract a minimal, scanner-friendly shape from an OSV response."""
    if not isinstance(data, dict):
        return []
    out = []
    vulns = data.get("vulns", [])
    if not isinstance(vulns, list):
        return []
    for v in vulns:
        if not isinstance(v, dict):
            continue
        vid = v.get("id")
        if not isinstance(vid, str) or len(vid) > 64:
            continue
        vid = _sanitize_display_text(vid, max_len=64)
        aliases = [
            _sanitize_display_text(a, max_len=64)
            for a in v.get("aliases", [])
            if isinstance(a, str) and len(a) <= 64
        ]
        summary = _sanitize_display_text(v.get("summary"), max_len=300)
        severity = _extract_severity(v)
        fixed_in = _extract_fixed_versions(v)
        out.append({
            "id": vid,
            "aliases": aliases,
            "summary": summary,
            "severity": severity,  # dict: {type, score} or None
            "fixed_in": fixed_in,  # list[str]
        })
    return out


def _extract_severity(vuln):
    sev = vuln.get("severity")
    if isinstance(sev, list):
        for s in sev:
            if isinstance(s, dict):
                t = s.get("type")
                score = s.get("score")
                if isinstance(t, str) and isinstance(score, str):
                    return {"type": t, "score": score[:64]}
    return None


def _extract_fixed_versions(vuln):
    out = []
    for aff in vuln.get("affected", []) or []:
        if not isinstance(aff, dict):
            continue
        for rng in aff.get("ranges", []) or []:
            if not isinstance(rng, dict):
                continue
            for ev in rng.get("events", []) or []:
                if isinstance(ev, dict) and isinstance(ev.get("fixed"), str):
                    out.append(ev["fixed"][:64])
    return out[:10]  # cap


# ========================================================================
# Public helper used by scan_dependencies
# ========================================================================

def check_package_vulnerabilities(ecosystem, name, version,
                                   kev_set=None, cache_dir=None, offline=False):
    """Return a list of findings (dicts) for a single package.

    Each finding:
      {"id": "GHSA-xxx", "aliases": ["CVE-2024-1234"], "summary": "...",
       "severity": {"type": "CVSS_V3", "score": "..."}, "fixed_in": [...],
       "in_kev": True/False, "suggested_severity": "critical"|"high"|"medium"}

    `suggested_severity` escalates to critical if the vuln's CVE alias
    appears in the CISA KEV catalog — that's the whole point of KEV.
    """
    vulns = query_osv(ecosystem, name, version, cache_dir=cache_dir, offline=offline)
    if not vulns:
        return []
    kev = kev_set if kev_set is not None else set()
    out = []
    for v in vulns:
        if not isinstance(v, dict):
            continue
        aliases = v.get("aliases", [])
        if not isinstance(aliases, list):
            aliases = []
        cves = [a.upper() for a in aliases if isinstance(a, str) and _CVE_ID_RE.fullmatch(a)]
        in_kev = any(c in kev for c in cves)
        out.append({
            **v,
            "in_kev": in_kev,
            "suggested_severity": _suggest_severity(v, in_kev),
        })
    return out


_SEVERITY_LABEL_MAP = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
}


def _suggest_severity(vuln, in_kev):
    """Map OSV severity + KEV presence to our scanner's severity tiers."""
    if in_kev:
        return "critical"
    sev = vuln.get("severity")
    if not isinstance(sev, dict):
        sev = {}
    score_str = sev.get("score", "")
    # OSV sometimes returns a plain label ("CRITICAL") instead of a CVSS vector.
    label = _SEVERITY_LABEL_MAP.get(score_str.upper() if isinstance(score_str, str) else "")
    if label is not None:
        return label
    # CVSS vector strings start with "CVSS:3.x/..." — extract basescore if present
    # Also tolerate plain numeric strings.
    cvss = _parse_cvss_score(score_str)
    if cvss is None:
        return "medium"
    if cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    return "low"


_CVSS_SCORE_RE = re.compile(r"\d+(?:\.\d+)?")


def _parse_cvss_score(s):
    if not isinstance(s, str) or not s:
        return None
    m = _CVSS_SCORE_RE.search(s)
    if not m:
        return None
    try:
        val = float(m.group(0))
    except ValueError:
        return None
    if 0.0 <= val <= 10.0:
        return val
    return None


# ========================================================================
# Package freshness (npm + PyPI)
# ========================================================================

FRESHNESS_CACHE_MAX_AGE_HOURS = 24
FRESHNESS_TIMEOUT_SEC = 5  # per-request timeout, shorter than vuln timeout

NPM_REGISTRY_MAX_BYTES = 2 * 1024 * 1024   # 2 MB
PYPI_REGISTRY_MAX_BYTES = 512 * 1024        # 512 KB


def _freshness_cache_path(cache_dir, ecosystem, name, version):
    """Return the cache path for a freshness result.

    Shape: {cache_dir}/freshness/{ecosystem}/{name}/{version}.json
    """
    return os.path.join(
        cache_dir, "freshness", ecosystem, name, f"{version}.json"
    )


def fetch_npm_freshness(name, version, cache_dir=None, offline=False):
    """Fetch publish metadata for an npm package version.

    Returns dict with keys:
      published      - ISO 8601 publish timestamp for this version (str|None)
      version_count  - total number of published versions (int)
      maintainer     - npm user who published this version (str|None)
      prev_maintainer- npm user who published the previous version (str|None)

    Returns None on invalid input, offline miss, network error, or parse
    failure.  All network errors are printed to stderr (not raised).
    """
    if not isinstance(name, str) or not _PKG_NAME_RE.match(name):
        return None
    if ".." in name or name.startswith("/"):
        return None
    if not isinstance(version, str) or not _VERSION_RE.match(version):
        return None

    cdir = _cache_dir(cache_dir)
    cache_path = _freshness_cache_path(cdir, "npm", name, version)

    cached = _load_cache(cache_path, FRESHNESS_CACHE_MAX_AGE_HOURS)
    if cached is not None:
        return {k: v for k, v in cached.items() if not k.startswith("_")}

    if offline:
        return None

    url = f"https://registry.npmjs.org/{name}"
    try:
        raw = _https_fetch(url, NPM_REGISTRY_MAX_BYTES)
        data = json.loads(raw.decode("utf-8"))
    except (urllib.error.URLError, json.JSONDecodeError, OSError, ValueError, RecursionError) as e:
        print(f"[!] npm freshness fetch failed for {name}@{version}: {e}",
              file=sys.stderr)
        return None
    if not isinstance(data, dict):
        return None

    try:
        time_map = data.get("time") or {}
        published = time_map.get(version)

        versions_map = data.get("versions") or {}
        version_count = len(versions_map)

        # Current version maintainer
        current_ver_meta = versions_map.get(version) or {}
        npm_user = current_ver_meta.get("_npmUser") or {}
        maintainer = npm_user.get("name") if isinstance(npm_user, dict) else None

        # Previous version: find the version published just before this one
        prev_maintainer = None
        if isinstance(time_map, dict) and published:
            # Build list of (version, timestamp) excluding metadata keys
            _META_KEYS = {"created", "modified"}
            timed_versions = [
                (v, ts) for v, ts in time_map.items()
                if v not in _META_KEYS and isinstance(ts, str)
            ]
            # Sort by timestamp string (ISO 8601 sorts lexicographically)
            timed_versions.sort(key=lambda x: x[1])
            ver_list = [v for v, _ in timed_versions]
            if version in ver_list:
                idx = ver_list.index(version)
                if idx > 0:
                    prev_ver = ver_list[idx - 1]
                    prev_meta = versions_map.get(prev_ver) or {}
                    prev_user = prev_meta.get("_npmUser") or {}
                    prev_maintainer = (
                        prev_user.get("name")
                        if isinstance(prev_user, dict) else None
                    )

        result = {
            "published": published,
            "version_count": version_count,
            "maintainer": maintainer,
            "prev_maintainer": prev_maintainer,
        }
    except (urllib.error.URLError, json.JSONDecodeError, OSError, ValueError) as e:
        print(f"[!] npm freshness parse failed for {name}@{version}: {e}",
              file=sys.stderr)
        return None

    try:
        os.makedirs(os.path.dirname(cache_path), exist_ok=True)
        payload = {**result, "_cached_at": time.time()}
        _atomic_write(cache_path, payload)
    except OSError as e:
        print(f"[!] npm freshness cache write failed: {e}", file=sys.stderr)

    return result


def fetch_pypi_freshness(name, version, cache_dir=None, offline=False):
    """Fetch publish metadata for a PyPI package version.

    Returns dict with keys:
      published      - ISO 8601 upload timestamp (str|None)
      version_count  - total number of published releases (int)
      maintainer     - package author field (str|None)
      prev_maintainer- author field of the previous release (str|None)

    Returns None on invalid input, offline miss, network error, or parse
    failure.  All network errors are printed to stderr (not raised).
    """
    if not isinstance(name, str) or not _PKG_NAME_RE.match(name):
        return None
    if ".." in name or name.startswith("/"):
        return None
    if not isinstance(version, str) or not _VERSION_RE.match(version):
        return None

    cdir = _cache_dir(cache_dir)
    cache_path = _freshness_cache_path(cdir, "pypi", name, version)

    cached = _load_cache(cache_path, FRESHNESS_CACHE_MAX_AGE_HOURS)
    if cached is not None:
        return {k: v for k, v in cached.items() if not k.startswith("_")}

    if offline:
        return None

    url = f"https://pypi.org/pypi/{name}/json"
    try:
        raw = _https_fetch(url, PYPI_REGISTRY_MAX_BYTES)
        data = json.loads(raw.decode("utf-8"))
    except (urllib.error.URLError, json.JSONDecodeError, OSError, ValueError, RecursionError) as e:
        print(f"[!] PyPI freshness fetch failed for {name}@{version}: {e}",
              file=sys.stderr)
        return None
    if not isinstance(data, dict):
        return None

    try:
        releases = data.get("releases") or {}
        version_count = len(releases)

        # Current version publish time
        version_files = releases.get(version) or []
        published = None
        if isinstance(version_files, list) and version_files:
            first_file = version_files[0]
            if isinstance(first_file, dict):
                published = first_file.get("upload_time_iso_8601")

        # Current maintainer from top-level info
        info = data.get("info") or {}
        maintainer = info.get("author") if isinstance(info, dict) else None

        # Previous version: sort releases by their earliest upload timestamp
        prev_maintainer = None
        dated_releases = []
        for rel_ver, files in releases.items():
            if not isinstance(files, list) or not files:
                continue
            first = files[0]
            if isinstance(first, dict):
                ts = first.get("upload_time_iso_8601") or first.get("upload_time")
                if isinstance(ts, str):
                    dated_releases.append((rel_ver, ts))

        dated_releases.sort(key=lambda x: x[1])
        ver_list = [v for v, _ in dated_releases]
        if version in ver_list:
            idx = ver_list.index(version)
            if idx > 0:
                # PyPI API doesn't expose per-release uploader identity,
                # so maintainer takeover detection is not possible here.
                # Leave prev_maintainer as None to avoid false signals.
                pass

        result = {
            "published": published,
            "version_count": version_count,
            "maintainer": maintainer,
            "prev_maintainer": prev_maintainer,
        }
    except (urllib.error.URLError, json.JSONDecodeError, OSError, ValueError) as e:
        print(f"[!] PyPI freshness parse failed for {name}@{version}: {e}",
              file=sys.stderr)
        return None

    try:
        os.makedirs(os.path.dirname(cache_path), exist_ok=True)
        payload = {**result, "_cached_at": time.time()}
        _atomic_write(cache_path, payload)
    except OSError as e:
        print(f"[!] PyPI freshness cache write failed: {e}", file=sys.stderr)

    return result


# ========================================================================
# CLI
# ========================================================================

def main():
    import argparse
    parser = argparse.ArgumentParser(description="repo-forensics vuln feed (KEV + OSV)")
    parser.add_argument("--update", action="store_true",
                        help="Refresh CISA KEV cache now")
    parser.add_argument("--show", action="store_true",
                        help="Show cache status")
    parser.add_argument("--query", nargs=3, metavar=("ECOSYSTEM", "NAME", "VERSION"),
                        help="Query OSV for one package (e.g. --query npm lodash 4.17.20)")
    parser.add_argument("--cache-dir", default=None, help="Override cache directory")
    args = parser.parse_args()

    if args.update:
        ok, msg = update_kev_cache(args.cache_dir)
        print(f"{'[+]' if ok else '[!]'} {msg}")
        sys.exit(0 if ok else 1)

    if args.show:
        path = _cache_path(KEV_CACHE_FILENAME, args.cache_dir)
        if os.path.lexists(path):
            data = safe_cache.read_json_cache_file(path, _CACHE_FILE_MAX_BYTES)
            now = time.time()
            if isinstance(data, dict) and safe_cache.is_valid_cached_at(data.get("_cached_at"), now):
                age = (now - data["_cached_at"]) / 3600
                print(f"KEV cache: {data.get('count', 0)} CVEs, "
                      f"v{data.get('catalogVersion')}, age {age:.1f}h")
            else:
                print("KEV cache: unreadable")
        else:
            print("KEV cache: none")
        opath = _cache_path(OSV_CACHE_FILENAME, args.cache_dir)
        if os.path.lexists(opath):
            ocache = safe_cache.read_json_cache_file(opath, _CACHE_FILE_MAX_BYTES)
            if isinstance(ocache, dict):
                print(f"OSV cache: {len(ocache)} package queries")
            else:
                print("OSV cache: unreadable")
        else:
            print("OSV cache: none")
        sys.exit(0)

    if args.query:
        eco, name, ver = args.query
        kev = get_kev_cves(cache_dir=args.cache_dir)
        findings = check_package_vulnerabilities(eco, name, ver, kev_set=kev,
                                                   cache_dir=args.cache_dir)
        if not findings:
            print(f"[+] No known vulns for {eco}/{name}@{ver}")
        else:
            for f in findings:
                flag = " [KEV!]" if f["in_kev"] else ""
                print(f"[{f['suggested_severity'].upper()}] {f['id']}{flag}: {f['summary']}")
                for c in f["aliases"]:
                    print(f"    alias: {c}")
                if f["fixed_in"]:
                    print(f"    fixed in: {', '.join(f['fixed_in'])}")
        sys.exit(0)

    parser.print_help()


if __name__ == "__main__":
    main()
