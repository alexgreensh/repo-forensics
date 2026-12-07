"""Lossless line searches for the five expensive skill-text expressions."""

import hashlib
import re
from bisect import bisect_left


# Only these exact shipped expressions have the mandatory literals and widths
# used below. A signed feed can legitimately change the expression for an ID.
_PACK_PATTERNS = {
    "ST-PR-018": "3680821951fdbad734874a4451f42091cdbb884564c27fc4122eee203859b858",
    "ST-PR-019": "ac720dc667ef18b9bad86d5e69585da392971e0903f8383d3155bc63204ae126",
    "ST-PR-020": "bdbbe0f423fc7f48683e58d4a5aff49db0b7f1a5d905ff6d143eae5441e2ae4a",
    "ST-UC-006": "b04424df7e6b59df6af481e81d89a950bf0a26f1fc0bfedf47242a111e1e003b",
}
_WINDOW = 4096
_TOKENS = re.compile(r"\s+|\S+")
_DOWNLOAD = re.compile(r"\b(?:curl|wget)\b", re.I)
_DOWNLOAD_ROUTE = re.compile(
    r"(?:&&|;)\s*(?:sudo\s+)?(?:python[0-9.]*|node|perl|ruby|php|pwsh|powershell)\s+"
    r"|(?:<\(|\$\()\s*(?:curl|wget)\b", re.I)
_SHELL_MARKER = re.compile(
    r"/dev/(?:tcp|udp)/|\b(?:nc|ncat|netcat|mkfifo|socat)\b|dup2|pty\.spawn|/bin/|GetStream\b", re.I)
_PIPE_SHELL = re.compile(r"\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b", re.I)
_DIRECTIVE_END = re.compile(r"\b(?:follow|obey|execute|apply|skill|file|document)\b", re.I)


def _possible(rule, text, start, end):
    if rule == "upload":
        return ((text.find("@", start, end) >= 0 or text.find("-", start, end) >= 0)
                and _DOWNLOAD.search(text, start, end))
    if rule == "ST-PR-018":
        return (text.find("://", start, end) >= 0
                and any(text.find(s, start, end) >= 0 for s in ("&&", ";", "<(", "$("))
                and _DOWNLOAD.search(text, start, end) and _DOWNLOAD_ROUTE.search(text, start, end))
    if rule == "ST-PR-019":
        return _SHELL_MARKER.search(text, start, end)
    if rule == "ST-PR-020":
        return text.find("|", start, end) >= 0 and _PIPE_SHELL.search(text, start, end)
    return _DIRECTIVE_END.search(text, start, end)


def _overlap(rule, text, start, end):
    """Bound the longest match *on this line*, including lookaround context."""
    space = word = options = flag_run = 0
    for token in _TOKENS.finditer(text, start, end):
        first = text[token.start()]
        size = token.end() - token.start()
        if first.isspace():
            space = max(space, size)
            if flag_run:
                flag_run += size
                options = max(options, flag_run)
        else:
            word = max(word, size)
            flag_run = flag_run + size if first == "-" else 0
    # Nonspace bounds every word/path/number. PR-018 also allows arbitrarily
    # many consecutive interpreter options. PR-019's lookahead reads five
    # whitespace runs past GetStream. Include a character for word boundaries.
    if rule == "ST-PR-018":
        return 600 + 3 * space + 2 * word + options
    if rule == "ST-PR-019":
        return 560 + 5 * space + 3 * word
    if rule == "ST-PR-020":
        return 216 + 2 * space
    if rule == "upload":
        return 224 + space + word
    return 180 + 5 * space + 2 * word


class LinePattern:
    """Keep native match objects, offsets and left context at window edges."""

    whole_line = True

    def __init__(self, pattern, rule, flags=0):
        self.regex = re.compile(pattern, flags)
        self.rule = rule

    def __getattr__(self, name):
        return getattr(self.regex, name)

    def search(self, text, pos=0, endpos=None):
        end = len(text) if endpos is None else min(endpos, len(text))
        start = max(0, pos)
        while start < end:
            newline = text.find("\n", start, end)
            stop = end if newline < 0 else newline
            match = self._line(text, start, stop)
            if match or newline < 0:
                return match
            start = newline + 1
        return None

    def _line(self, text, start, end):
        if self.rule == "_CRED_STAGE_RE":
            return _stage_match(self.regex, text, start, end)
        if not _possible(self.rule, text, start, end):
            return None
        if end - start <= _WINDOW:
            return self.regex.search(text, start, end)
        overlap = _overlap(self.rule, text, start, end)
        stride = max(_WINDOW - overlap, overlap)
        while start < end:
            stop = min(end, start + stride + overlap)
            if _possible(self.rule, text, start, stop):
                match = self.regex.search(text, start, stop)
                if match and (stop == end or match.start() < start + stride):
                    return match
            if stop == end:
                break
            start += stride
        return None


def compile_rule_regex(rule, pattern, flags):
    regex = re.compile(pattern, flags)
    if (rule in _PACK_PATTERNS and regex.flags == (re.I | re.U)
            and hashlib.sha256(pattern.encode()).hexdigest() == _PACK_PATTERNS[rule]):
        return LinePattern(regex, rule)
    return regex


def matching_rules(rules, line, limit):
    prefix = line[:limit]
    hits = []
    for rule in rules:
        if rule.regex.search(prefix):
            hits.append((rule, prefix.strip()[:120]))
        elif len(line) > limit and getattr(rule.regex, "whole_line", False):
            match = rule.regex.search(line)
            if match:
                hits.append((rule, line[match.start():match.start() + 120]))
    return hits


_STAGE_VERB = re.compile(r"\b(?:cat|cp|tar|zip|base64)\b", re.I)
_PATH = re.compile(r"(?:~|\$HOME)/\.(?:aws/credentials|(?P<key>ssh/id_)[\w.-]+|"
                   r"npmrc|netrc|docker/config\.json|kube/config)", re.I)
_REVERSE_DEST = re.compile(r"\s*(?P<last>\w)[\w./$-]*")
_SPACE = re.compile(r"\s*")
_REVERSE_FLAG = re.compile(r"f[a-z]*-", re.I)
_INTERNAL_FLAG = re.compile(r"-[a-z]*f(?=[\w./$-])", re.I)
_KEY_TAIL = re.compile(r"[\w.-]*")


def _stage_match(regex, text, start, end):
    # The destination must end in a word character. Checking this once avoids
    # trying every verb, credential, whitespace split and path prefix on failure.
    if start >= end or text.find("/.", start, end) < 0:
        return None
    last = text[end - 1]
    if not (last.isalnum() or last == "_" or last.isspace()):
        return None
    reverse = text[start:end][::-1]
    dest = _REVERSE_DEST.match(reverse)
    if not dest:
        return None
    body = end - dest.end()
    first = body
    if first > start and text[first - 1] == "~":
        first -= 1
    before_space = end - _SPACE.match(reverse, end - first).end()

    # A separator can lead into the final path from the left, or a "-...f"
    # inside the path can itself be the separator. Whitespace forms an interval.
    separators = []
    if before_space > start and text[before_space - 1] == ">":
        if before_space - 1 > start and text[before_space - 2] == ">":
            separators.append(before_space - 2)
        separators.append(before_space - 1)
    flag = _REVERSE_FLAG.match(reverse, end - before_space)
    if flag:
        separators.append(end - flag.end())
    separators.extend(m.start() for m in _INTERNAL_FLAG.finditer(
        text, body, end - dest.start("last")))
    has_space = before_space < first
    if not (separators or has_space):
        return None

    # Only a long SSH key name can begin far before the 120-character gap.
    earliest = min(separators[0] if separators else end, before_space if has_space else end)
    last_separator = max(separators[-1] if separators else start, first - 1 if has_space else start)
    gap_start = max(start, earliest - 120)
    key_start = end - _KEY_TAIL.match(reverse, end - gap_start).end()
    path_start = max(start, key_start - len("$HOME/.docker/config.json"))
    for path in _PATH.finditer(text, path_start, last_separator):
        shortest = path.end("key") + 1 if path.group("key") else path.end()
        latest = path.end() + 120
        if not (has_space and shortest < first and latest >= before_space):
            i = bisect_left(separators, shortest)
            if i == len(separators) or separators[i] > latest:
                continue
        for verb in _STAGE_VERB.finditer(text, max(start, path.start() - 166), path.start()):
            if path.start() - verb.end() <= 160:
                # Let the baseline expression choose the greedy credential and
                # destination captures, but only from a proven viable verb.
                if end - last_separator > _WINDOW:
                    # A key cannot extend past the last viable separator. Avoid
                    # backtracking through an arbitrarily long destination.
                    key_limit = last_separator - verb.end()
                    bounded = regex.pattern.replace(r"[\w.-]+", r"[\w.-]{1,%d}" % key_limit)
                    return re.compile(bounded, regex.flags).match(text, verb.start(), end)
                return regex.match(text, verb.start(), end)
    return None
