import re

# Control characters (including newlines and tabs) and Unicode bidi/format
# characters that can hide or reorder text.
_UNSAFE_RE = re.compile(r"[\x00-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩]")
_SPACE_RE = re.compile(r"\s+")


def clean(value, limit: int = 200) -> str:
    """Make an externally supplied string safe to place in a tool result.

    Fields such as a VirusTotal file name or an NVD description are written
    by third parties, so they are flattened to one line, stripped of control
    and bidi characters, and truncated before the model sees them.
    """
    if value is None:
        return "N/A"
    text = _UNSAFE_RE.sub(" ", str(value))
    text = _SPACE_RE.sub(" ", text).strip()
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text or "N/A"
