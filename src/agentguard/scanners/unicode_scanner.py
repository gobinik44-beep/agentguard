"""Scanner for hidden Unicode attacks: BiDi Trojan Source, Tag steganography, ZWSP, homoglyphs."""

from __future__ import annotations

import re

from agentguard.models import Confidence, Finding, ScannedFile
from agentguard.rules import get_rule

BIDI_CHARS: frozenset[str] = frozenset(
    {
        "\u061c",  # Arabic Letter Mark
        "\u202a",  # Left-to-Right Embedding
        "\u202b",  # Right-to-Left Embedding
        "\u202c",  # Pop Directional Formatting
        "\u202d",  # Left-to-Right Override
        "\u202e",  # Right-to-Left Override
        "\u2066",  # Left-to-Right Isolate
        "\u2067",  # Right-to-Left Isolate
        "\u2068",  # First Strong Isolate
        "\u2069",  # Pop Directional Isolate
    }
)

ZERO_WIDTH_CHARS: frozenset[str] = frozenset(
    {
        "\u200b",  # Zero-Width Space
        "\u200c",  # Zero-Width Non-Joiner
        "\u200d",  # Zero-Width Joiner
        "\u200e",  # Left-to-Right Mark
        "\u200f",  # Right-to-Left Mark
        "\u2060",  # Word Joiner
        "\ufeff",  # Zero-Width No-Break Space / BOM
    }
)

# Common Cyrillic & Greek characters that visually mimic Latin ASCII letters
CONFUSABLE_NON_LATIN: frozenset[str] = frozenset(
    "аеорсухАВЕКМНОРСТХіјѕ"  # Cyrillic lookalikes
    "αβϵορατνΑΒΕΖΗΙΚΜΝΟΡΤΧ"  # Greek lookalikes
)

_TOKEN_RE = re.compile(r"[^\s`'\"()\[\]{}<>,;:=]+")


def _escape_preview(line: str, max_len: int = 120) -> str:
    rendered: list[str] = []
    for ch in line:
        cp = ord(ch)
        if ch in BIDI_CHARS or ch in ZERO_WIDTH_CHARS or (0xE0000 <= cp <= 0xE007F):
            rendered.append(f"<U+{cp:04X}>")
        else:
            rendered.append(ch)
    out = "".join(rendered)
    return out if len(out) <= max_len else f"{out[: max_len - 3]}..."


def _decode_tag_chars(chars: list[str]) -> str:
    decoded: list[str] = []
    for ch in chars:
        cp = ord(ch) - 0xE0000
        if 0x20 <= cp <= 0x7E:
            decoded.append(chr(cp))
    return "".join(decoded)


def scan_unicode(scanned: ScannedFile, text: str) -> list[Finding]:
    """Inspect file text for hidden Unicode control characters and steganography."""
    findings: list[Finding] = []
    lines = text.splitlines()

    rule_bidi = get_rule("AG001")
    rule_tags = get_rule("AG002")
    rule_zwsp = get_rule("AG003")
    rule_homoglyph = get_rule("AG004")

    for line_no, line in enumerate(lines, start=1):
        # AG001: BiDi override/isolate characters
        bidi_hits = [(idx + 1, ch) for idx, ch in enumerate(line) if ch in BIDI_CHARS]
        if bidi_hits:
            col = bidi_hits[0][0]
            codes = ", ".join(sorted({f"U+{ord(ch):04X}" for _, ch in bidi_hits}))
            findings.append(
                Finding(
                    rule_id=rule_bidi.id,
                    title=rule_bidi.title,
                    severity=rule_bidi.severity,
                    confidence=Confidence.HIGH,
                    file_path=scanned.relative_path,
                    line=line_no,
                    column=col,
                    message=f"Found {len(bidi_hits)} bidirectional control character(s): {codes}.",
                    snippet=_escape_preview(line),
                    remediation=rule_bidi.remediation,
                    metadata={"codepoints": codes, "count": len(bidi_hits)},
                )
            )

        # AG002: Unicode Tag block steganography (U+E0000 - U+E007F)
        tag_hits = [(idx + 1, ch) for idx, ch in enumerate(line) if 0xE0000 <= ord(ch) <= 0xE007F]
        if tag_hits:
            col = tag_hits[0][0]
            decoded = _decode_tag_chars([ch for _, ch in tag_hits])
            preview_note = f" Decoded ASCII payload: {decoded!r}." if decoded else ""
            findings.append(
                Finding(
                    rule_id=rule_tags.id,
                    title=rule_tags.title,
                    severity=rule_tags.severity,
                    confidence=Confidence.HIGH,
                    file_path=scanned.relative_path,
                    line=line_no,
                    column=col,
                    message=f"Found {len(tag_hits)} hidden Unicode Tag-block character(s).{preview_note}",
                    snippet=_escape_preview(line),
                    remediation=rule_tags.remediation,
                    metadata={"count": len(tag_hits), "decoded_preview": decoded[:80]},
                )
            )

        # AG003: Suspicious zero-width characters (ignore legitimate UTF-8 BOM at line 1 col 1)
        zw_hits = [
            (idx + 1, ch)
            for idx, ch in enumerate(line)
            if ch in ZERO_WIDTH_CHARS and not (line_no == 1 and idx == 0 and ch == "\ufeff")
        ]
        # Flag when >= 2 invisible chars appear on a line, or any mid-file BOM / U+200B appears
        has_suspicious_zw = len(zw_hits) >= 2 or any(
            ch in ("\u200b", "\u2060", "\ufeff") for _, ch in zw_hits
        )
        if has_suspicious_zw:
            col = zw_hits[0][0]
            codes = ", ".join(sorted({f"U+{ord(ch):04X}" for _, ch in zw_hits}))
            findings.append(
                Finding(
                    rule_id=rule_zwsp.id,
                    title=rule_zwsp.title,
                    severity=rule_zwsp.severity,
                    confidence=Confidence.HIGH if len(zw_hits) >= 2 else Confidence.MEDIUM,
                    file_path=scanned.relative_path,
                    line=line_no,
                    column=col,
                    message=f"Found {len(zw_hits)} invisible zero-width character(s): {codes}.",
                    snippet=_escape_preview(line),
                    remediation=rule_zwsp.remediation,
                    metadata={"codepoints": codes, "count": len(zw_hits)},
                )
            )

        # AG004: Mixed Latin + Cyrillic/Greek homoglyph inside a single token
        for match in _TOKEN_RE.finditer(line):
            token = match.group(0)
            has_latin = any(("a" <= ch <= "z") or ("A" <= ch <= "Z") for ch in token)
            confusables = [ch for ch in token if ch in CONFUSABLE_NON_LATIN]
            if has_latin and confusables:
                codes = ", ".join(sorted({f"U+{ord(ch):04X}" for ch in confusables}))
                findings.append(
                    Finding(
                        rule_id=rule_homoglyph.id,
                        title=rule_homoglyph.title,
                        severity=rule_homoglyph.severity,
                        confidence=Confidence.MEDIUM,
                        file_path=scanned.relative_path,
                        line=line_no,
                        column=match.start() + 1,
                        message=(
                            f"Token '{token}' mixes ASCII Latin letters with lookalike "
                            f"non-Latin glyph(s): {codes}."
                        ),
                        snippet=line.strip()[:120],
                        remediation=rule_homoglyph.remediation,
                        metadata={"token": token, "codepoints": codes},
                    )
                )
                break  # One finding per line is sufficient for homoglyphs

    return findings
