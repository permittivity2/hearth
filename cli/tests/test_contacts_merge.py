"""Merge & fix through hearth-cli: the generated commands (contacts dups, merge, not-dups, merge-suggest) and the two built-ins
(contacts merge-all with its confirm, contacts ai-consent with the notice read first), against the fake API's answers."""

import json

import pytest

from hearth_cli import cli


@pytest.fixture
def answers(monkeypatch):
    """The answers to the yes-or-no questions (merge-all's confirm, ai-consent's Agree), in order."""
    queue = []
    prompts = []

    def fake_read_answer(prompt):
        prompts.append(prompt)
        if not queue:
            raise AssertionError(f"hearth-cli asked {prompt!r} and the test had no answer for it")
        return queue.pop(0)

    monkeypatch.setattr(cli, "read_answer", fake_read_answer)
    queue_obj = queue
    fake_read_answer.prompts = prompts
    fake_read_answer.queue = queue_obj
    return fake_read_answer


def test_dups_is_a_table_of_the_rule_tiers(signed_in, run):
    code, out, err = run("contacts", "dups")
    assert code == 0, err
    lines = out.splitlines()
    assert lines[0].split() == ["KEEP", "KEEP_NAME", "DROP", "DROP_NAME", "TIER", "WHY"]
    assert lines[1].startswith("8d2e1f") and "Ann Other" in lines[1] and "9a7b3c" in lines[1] and "sure" in lines[1] and "the same email address, ann@example.com" in lines[1]
    assert "likely" in lines[2] and "Bill is a short form of William, with the same last name" in lines[2]
    assert lines[-1] == "total 2"
    method, path, _, _, query = signed_in.log[-1]
    assert (method, path, query) == ("GET", "/api/v1/contacts/duplicates", {})


def test_dups_tier_travels_in_the_query(signed_in, run):
    code, out, err = run("contacts", "dups", "--tier", "likely")
    assert code == 0, err
    assert signed_in.log[-1][4] == {"tier": "likely"}
    assert "William Jones" in out and "Ann Other" not in out


def test_dups_ai_before_agreeing_is_the_servers_sentence(signed_in, run):
    code, out, err = run("contacts", "dups", "--tier", "ai")
    assert code == 1
    assert err.strip() == "hearth-cli: consent needed: agree to the notice first (POST /api/ai/consent with its sha)"


def test_dups_ai_after_agreeing_shows_the_ai_tier(signed_in, run, answers):
    code, out, err = run("contacts", "ai-consent", "--agree")
    assert code == 0, err
    assert answers.prompts == [], "--agree asks nothing"
    assert signed_in.log[-1][:2] == ("POST", "/api/v1/contacts/ai-consent") and signed_in.log[-1][3] == {"sha": "a" * 64}
    assert "you agreed to the notice" in out
    code, out, err = run("contacts", "dups", "--tier", "all")
    assert code == 0, err
    assert "ai" in out and "Lone Card" in out and "a maiden name, the same street" in out and "total 3" in out


def test_merge_sends_keep_and_drop(signed_in, run):
    code, out, err = run("contacts", "merge", "8d2e1f", "9a7b3c")
    assert code == 0, err
    method, path, _, body, _ = signed_in.log[-1]
    assert (method, path, body) == ("POST", "/api/v1/contacts/merge", {"keep": "8d2e1f", "drop": "9a7b3c"})
    assert "dropped  9a7b3c" in out and "trashed  yes" in out
    assert signed_in.merged == [("8d2e1f", "9a7b3c")]


def test_not_dups_and_merge_suggest_take_two_uids(signed_in, run):
    code, out, err = run("contacts", "not-dups", "k1", "k2")
    assert code == 0, err
    assert signed_in.log[-1][:2] == ("POST", "/api/v1/contacts/not-duplicates") and signed_in.log[-1][3] == {"a": "k1", "b": "k2"}
    assert signed_in.not_dups == [("k1", "k2")]
    code, out, err = run("contacts", "merge-suggest", "8d2e1f", "9a7b3c")
    assert code == 1 and "consent needed" in err, "the suggestion needs the agreement too"
    signed_in.consent.add("ann@example.com")
    code, out, err = run("contacts", "merge-suggest", "8d2e1f", "9a7b3c")
    assert code == 0, err
    assert signed_in.log[-1][3] == {"a": "8d2e1f", "b": "9a7b3c"}
    assert "suggestion" in out and "Ann Other" in out and "Card A has the full name; card B adds the work address." in out
    assert signed_in.merged == [], "shown, never applied"


def test_merge_all_shows_the_pairs_and_asks(signed_in, run, answers):
    answers.queue.append("n")
    code, out, err = run("contacts", "merge-all")
    assert code == 0, err
    assert "A. Other -> Ann Other (kept): the same email address, ann@example.com" in out
    assert answers.prompts == ["Merge these 1 sure pair? The card updated most recently is kept in each, the other goes to the trash [y/N] "]
    assert "nothing merged" in out
    assert [e[:2] for e in signed_in.log if e[1].startswith("/api/v1/contacts/merge")] == [], "no merge was sent"
    answers.queue.append("y")
    code, out, err = run("contacts", "merge-all")
    assert code == 0, err
    assert signed_in.log[-1][:2] == ("POST", "/api/v1/contacts/merge/all") and signed_in.log[-1][3] == {"tier": "sure"}
    assert out.splitlines()[-1] == "merged 1 pair of the sure tier"
    assert signed_in.merged == [("8d2e1f", "9a7b3c")]


def test_merge_all_yes_skips_the_question_and_tier_likely_is_sent(signed_in, run, answers):
    code, out, err = run("contacts", "merge-all", "--tier", "likely", "--yes")
    assert code == 0, err
    assert answers.prompts == []
    assert signed_in.log[-1][:2] == ("POST", "/api/v1/contacts/merge/all") and signed_in.log[-1][3] == {"tier": "likely"}
    assert "merged 1 pair of the likely tier" in out
    code, out, err = run("-j", "contacts", "merge-all", "--yes")
    assert code == 0 and json.loads(out)["merged"] == 1


def test_merge_all_in_the_background_says_the_run_and_wait_follows_it(signed_in, run, answers, monkeypatch):
    signed_in.merge_background = True
    code, out, err = run("contacts", "merge-all", "--yes")
    assert code == 0, err
    assert "in the background as run 12" in out and "contacts merge-status 12" in out
    assert signed_in.merged == [], "nothing merged by the answer itself"
    monkeypatch.setattr(cli.time, "sleep", lambda s: None)
    code, out, err = run("contacts", "merge-all", "--yes", "--wait")
    assert code == 0, err
    assert [e[1] for e in signed_in.log if e[1].startswith("/api/v1/contacts/merges/")] == ["/api/v1/contacts/merges/12", "/api/v1/contacts/merges/12"], "polled until done"
    assert out.splitlines()[-1] == "merged 1 pair of the sure tier"
    assert "0 of 1 pairs done" in err


def test_merge_status_and_cancel_are_generated(signed_in, run):
    code, out, err = run("contacts", "merge-status", "12")
    assert code == 0, err
    assert signed_in.log[-1][:2] == ("GET", "/api/v1/contacts/merges/12")


def test_merge_all_refuses_the_ai_tier_on_the_command_line(signed_in, run, capsys):
    with pytest.raises(SystemExit) as e:
        run("contacts", "merge-all", "--tier", "ai")
    assert e.value.code == 2, "argparse: not a choice"
    assert "invalid choice: 'ai'" in capsys.readouterr().err


def test_ai_consent_prints_the_notice_and_asks(signed_in, run, answers):
    answers.queue.append("no")
    code, out, err = run("contacts", "ai-consent")
    assert code == 0, err
    assert out.startswith("The contacts' AI sends parts of your address book to Anthropic, a third party.")
    assert answers.prompts == ["Agree to this notice? [y/N] "]
    assert "not agreed" in out and "ann@example.com" not in signed_in.consent
    answers.queue.append("y")
    code, out, err = run("contacts", "ai-consent")
    assert code == 0, err
    assert "ann@example.com" in signed_in.consent and signed_in.log[-1][3] == {"sha": "a" * 64}
    code, out, err = run("contacts", "ai-consent")
    assert code == 0 and "You have agreed to these words" in out and signed_in.log[-1][:2] == ("GET", "/api/v1/contacts/ai-consent")
    code, out, err = run("contacts", "ai-consent", "--withdraw")
    assert code == 0, err
    assert signed_in.log[-1][:2] == ("DELETE", "/api/v1/contacts/ai-consent") and "ann@example.com" not in signed_in.consent
    assert "the AI is off for you" in out


def test_ai_consent_json_mode_prints_the_state(signed_in, run, answers):
    code, out, err = run("-j", "contacts", "ai-consent")
    assert code == 0, err
    data = json.loads(out)
    assert data["agreed"] is False and data["sha"] == "a" * 64 and "notice" in data
    assert answers.prompts == [], "-j without --agree asks nothing and agrees to nothing"


def test_the_built_ins_are_in_the_help(signed_in, run, capsys):
    with pytest.raises(SystemExit) as e:
        run("contacts", "--help")
    assert e.value.code == 0
    out = capsys.readouterr().out
    assert "merge-all" in out and "ai-consent" in out and "dups" in out and "merge-suggest" in out and "not-dups" in out
