from https_mon.log import format_bytes_for_log


def test_format_bytes_for_log_keeps_short_printable_text() -> None:
    assert format_bytes_for_log(b'{"success":true}', 16) == '{"success":true}'


def test_format_bytes_for_log_does_not_emit_control_character_payload_as_text() -> None:
    assert format_bytes_for_log(b"\n0", 16) == "<binary 2 bytes hex=0a30>"


def test_format_bytes_for_log_shows_hex_for_short_binary_payload() -> None:
    assert format_bytes_for_log(b"\x08\x96\x01", 16) == "<binary 3 bytes hex=089601>"
