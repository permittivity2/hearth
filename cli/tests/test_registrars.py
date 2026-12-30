"""The registrar accounts (docs/domains.md "Registrar accounts: caps and who may buy"): `admin domains registrars add` asks
for the key at the prompt -- as many lines as the type has, never an argument -- and sends what the type takes; the rules
(cap, allow, deny, default) are generated commands that send a fresh code from the prompt after the step-up."""
import pytest


def _posts(api, path):
    return [r for r in api.log if r[0] == "POST" and r[1] == path]


def test_add_porkbun_asks_for_two_lines_and_sends_them_in_the_body(admin_signed_in, run, secrets):
    secrets.extend(["123456", "pk1_ONE", "sk1_TWO"])
    code, out, err = run("admin", "domains", "registrars", "add", "pb", "--type", "porkbun")
    assert code == 0, err
    post = _posts(admin_signed_in, "/api/v1/admin/registrars")[-1]
    assert post[3] == {"name": "pb", "type": "porkbun", "key": "pk1_ONE", "secret": "sk1_TWO"}
    assert post[2]["Authorization"].startswith("Bearer admin-")
    assert any("line 1 of 2" in p for p in secrets.prompts) and any("line 2 of 2" in p for p in secrets.prompts)
    assert "pk1_ONE" not in out and "sk1_TWO" not in out


def test_add_namecheap_one_line_and_its_fields(admin_signed_in, run, secrets):
    secrets.extend(["123456", "the-key"])
    run("admin", "domains", "registrars", "add", "nc", "--type", "namecheap", "--user", "you", "--client-ip", "203.0.113.5", "--sandbox")
    assert _posts(admin_signed_in, "/api/v1/admin/registrars")[-1][3] == {"name": "nc", "type": "namecheap", "user": "you", "client_ip": "203.0.113.5", "sandbox": True, "key": "the-key"}


def test_add_fake_no_key_and_a_field_the_type_does_not_take(admin_signed_in, run, secrets):
    secrets.append("123456")
    run("admin", "domains", "registrars", "add", "fk", "--type", "fake", "--state-file", "/var/lib/hearth/f.json")
    assert _posts(admin_signed_in, "/api/v1/admin/registrars")[-1][3] == {"name": "fk", "type": "fake", "state_file": "/var/lib/hearth/f.json"}
    before = len(_posts(admin_signed_in, "/api/v1/admin/registrars"))
    code, out, err = run("admin", "domains", "registrars", "add", "pb", "--type", "porkbun", "--user", "me")
    assert code == 2 and "takes no --user" in err
    assert len(_posts(admin_signed_in, "/api/v1/admin/registrars")) == before, "nothing sent"


def test_add_takes_no_key_argument(admin_signed_in, run, secrets):
    secrets.append("123456")
    with pytest.raises(SystemExit) as e:
        run("admin", "domains", "registrars", "add", "pb", "--type", "porkbun", "--key", "pk1_x")
    assert e.value.code == 2


def test_add_wait_prints_the_nodes_words(admin_signed_in, run, secrets, monkeypatch):
    from hearth_cli import cli
    monkeypatch.setattr(cli, "SLEEP", lambda s: None)
    secrets.extend(["123456", "pk1_ONE", "sk1_TWO"])
    code, out, err = run("admin", "domains", "registrars", "add", "pb", "--type", "porkbun", "--wait")
    assert code == 0, err
    assert "pb: ok (3 domains)" in out


def test_the_rules_send_a_fresh_code_from_the_prompt(admin_signed_in, run, secrets):
    secrets.extend(["123456", "654321"])
    run("admin", "domains", "registrars", "cap", "pb", "--max-usd", "25", "--days", "7")
    put = [r for r in admin_signed_in.log if r[0] == "PUT" and r[1] == "/api/v1/admin/registrars/pb/cap"][-1]
    assert put[3] == {"max_usd": 25, "days": 7, "code": "654321"}
    secrets.append("111111")
    run("admin", "domains", "registrars", "allow", "pb", "ann@example.com", "12")
    put = [r for r in admin_signed_in.log if r[0] == "PUT" and r[1] == "/api/v1/admin/registrars/pb/allow"][-1]
    assert put[3] == {"who": ["ann@example.com", 12], "code": "111111"}
    secrets.append("222222")
    run("admin", "domains", "registrars", "deny", "pb", "none")
    assert [r for r in admin_signed_in.log if r[1] == "/api/v1/admin/registrars/pb/deny"][-1][3] == {"who": ["none"], "code": "222222"}
    secrets.append("333333")
    run("admin", "domains", "registrars", "default", "pb")
    assert [r for r in admin_signed_in.log if r[1] == "/api/v1/admin/registrars/default"][-1][3] == {"name": "pb", "code": "333333"}


def test_reads(admin_signed_in, run, secrets):
    secrets.append("123456")
    run("admin", "domains", "registrars", "ls")
    run("admin", "domains", "registrars", "show", "pb")
    run("admin", "domains", "registrars", "verify", "pb")
    run("admin", "domains", "registrars", "status", "71")
    seen = [(r[0], r[1]) for r in admin_signed_in.log if r[1].startswith("/api/v1/admin/registrars")]
    assert ("GET", "/api/v1/admin/registrars") in seen and ("GET", "/api/v1/admin/registrars/pb") in seen
    assert ("POST", "/api/v1/admin/registrars/pb/verify") in seen and ("GET", "/api/v1/admin/registrars/requests/71") in seen
