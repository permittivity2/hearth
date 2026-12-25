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
