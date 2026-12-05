from __future__ import annotations


def format_bytes_for_log(content: bytes, max_bytes: int) -> str:
    if not content:
        return ""
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        text = None

    if text is not None and len(text) < 256 and _is_human_readable_text(text):
        return text

    preview = content[:max_bytes]
    suffix = "" if len(content) <= max_bytes else f"...<{len(content) - max_bytes} bytes truncated>"
    try:
        preview_text = preview.decode("utf-8")
    except UnicodeDecodeError:
        preview_text = None

    if preview_text is not None and _is_human_readable_text(preview_text):
        return preview_text + suffix

    return f"<binary {len(content)} bytes hex={preview.hex()}>{suffix}"


def _is_human_readable_text(text: str) -> bool:
    if not text:
        return False

    readable_chars = 0
    visible_chars = 0
    for char in text:
        if char.isprintable() or char in "\r\n\t":
            readable_chars += 1
        if char.isprintable() and not char.isspace():
            visible_chars += 1

    readable_ratio = readable_chars / len(text)
    visible_ratio = visible_chars / len(text)
    return readable_ratio >= 0.95 and visible_ratio >= 0.6
