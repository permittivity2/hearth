from hearth_cli import render


def test_table_columns_follow_the_first_appearance():
    text = render.table([{"a": 1, "b": True}, {"a": None, "c": [1, 2]}])
    assert text.splitlines() == ["A  B    C", "1  yes", "-       1, 2"], "a key a row lacks is blank; null is -"


def test_envelope_and_footer():
    text = render.render({"items": [{"x": "y"}], "total": 1, "next": None, "counts": {"active": 2}})
    assert text == "X\ny\ntotal 1  next -  counts {\"active\":2}\n"
    assert render.render({"items": [], "total": 0}) == "(nothing)\ntotal 0\n"


def test_facts_flatten_one_level_and_show_json_for_the_rest():
    text = render.render({"email": "a@example.com", "limits": {"mail": {"limit_mb": 5, "over": False}}, "roles": ["admin", "user"], "rows": [{"k": 1}]})
    assert "limits.mail.limit_mb  5" in text and "limits.mail.over      no" in text
    assert "roles                 admin, user" in text and 'rows                  [{"k":1}]' in text


def test_scalars():
    assert render.scalar(None) == "-" and render.scalar(True) == "yes" and render.scalar(3.5) == "3.5" and render.scalar([]) == "-"


def test_control_characters_never_reach_the_terminal():
    # a chat abuse report's comment (or any text another person typed) is printed in table mode: escape sequences that
    # would retitle the terminal, move the cursor or write the clipboard become U+FFFD; newline and tab stay
    nasty = "links\x1b]0;owned\x07 \x1b[2J\x9b31m here\ttab\nline"
    assert render.scalar(nasty) == "links�]0;owned� �[2J�31m here\ttab\nline"
    text = render.table([{"report_id": 1, "comment": "\x1b[31mred\x1b[0m"}])
    assert "\x1b" not in text and "�[31mred�[0m" in text
    assert "\x1b" not in render.render({"items": [{"comment": "\x1b]52;c;ZXZpbA==\x07"}], "total": 1})
    assert "\x1b" not in render.facts({"comment": "\x1b[1m", "deep": {"x": "\x1b[2m"}})
