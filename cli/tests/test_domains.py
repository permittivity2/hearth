"""The realm's domains (docs/domains.md): `admin domains add|assign|set-glue|remove` send what the abilities say -- the
positionals as the body's required fields, the switches as JSON true -- and `admin domains mail` is the mail domains' list."""


def _last(api, method):
    return [r for r in api.log if r[0] == method and "/managed-domains" in r[1]][-1]


def test_add_sends_the_domain_and_the_switches(admin_signed_in, run, secrets):
    secrets.append("123456")
    run("admin", "domains", "add", "example.org", "--owner", "ann@example.com", "--dry-run")
    method, path, headers, body, _ = _last(admin_signed_in, "POST")
    assert (method, path) == ("POST", "/api/v1/admin/managed-domains")
    assert body == {"domain": "example.org", "owner": "ann@example.com", "dry_run": True}
    assert headers["Authorization"].startswith("Bearer admin-")


def test_assign_set_glue_remove(admin_signed_in, run, secrets):
    secrets.append("123456")
    run("admin", "domains", "assign", "example.org", "none")
    assert _last(admin_signed_in, "PUT")[1:4:2] == ("/api/v1/admin/managed-domains/example.org/owner", {"owner": "none"})
    # a change that cannot be taken back: the name AND the id (identity 025) -- --confirm <domain> --id <uuid>
    uid = "3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c01"
    run("admin", "domains", "set-glue", "example.org", "registrar", "--confirm", "example.org", "--id", uid)
    assert _last(admin_signed_in, "PUT")[1:4:2] == ("/api/v1/admin/managed-domains/example.org/nameservers", {"to": "registrar", "confirm": "example.org", "id": uid})
    run("admin", "domains", "remove", "example.org", "--confirm", "example.org", "--id", uid, "--restore-registrar-dns")
    assert _last(admin_signed_in, "DELETE")[1:4:2] == ("/api/v1/admin/managed-domains/example.org", {"confirm": "example.org", "id": uid, "restore_registrar_dns": True})


def test_set_glue_and_remove_insist_on_the_id(admin_signed_in, run, secrets):
    """Without --id the command line is refused before anything is sent (the server would refuse it too)."""
    secrets.append("123456")
    before = len(admin_signed_in.log)
    code, out, err = run("admin", "domains", "remove", "example.org", "--confirm", "example.org")
    assert code == 2 and "--id" in err
    assert not [r for r in admin_signed_in.log[before:] if "/managed-domains" in r[1]]


def test_buy_sends_the_quote_and_buy_status_reads_it(admin_signed_in, run, secrets):
    secrets.append("123456")
    q = "0b7e8c2a-4f61-4d0e-8a3b-2c9d1e5f7a60"
    run("admin", "domains", "buy", "example.org", "--confirm", "example.org", "--cost", "9.73", "--quote-id", q)
    assert _last(admin_signed_in, "POST")[1:4:2] == ("/api/v1/admin/managed-domains/example.org/buy", {"confirm": "example.org", "cost": "9.73", "quote_id": q})
    run("admin", "domains", "buy-status", "example.org", "61")
    assert _last(admin_signed_in, "GET")[:2] == ("GET", "/api/v1/admin/managed-domains/example.org/buy/61")


def test_buy_settings_set_asks_for_a_fresh_code_after_the_step_up(admin_signed_in, run, secrets):
    """Changing the purchase guard (money) sends a fresh second-factor code in the body: asked for at the prompt, never an
    argument -- and AFTER the step-up's own code, in the order the server checks them."""
    secrets.extend(["123456", "654321"])
    run("admin", "domains", "buy-settings", "set", "--max-usd", "25")
    assert secrets.prompts[0].startswith("authenticator code")
    assert secrets.prompts[1].startswith("a fresh authenticator code")
    put = [r for r in admin_signed_in.log if r[0] == "PUT" and r[1] == "/api/v1/admin/settings/domains-buy"][-1]
    assert put[3] == {"max_usd": 25, "code": "654321"}
    assert put[2]["Authorization"].startswith("Bearer admin-")
    step = [r for r in admin_signed_in.log if r[1] == "/api/v1/auth/admin-token"]
    assert len(step) == 1 and step[0][3] == {"code": "123456"}


def test_buy_settings_code_is_no_argument(admin_signed_in, run, secrets):
    import pytest
    secrets.append("123456")
    with pytest.raises(SystemExit) as e:
        run("admin", "domains", "buy-settings", "set", "--max-usd", "25", "--code", "654321")
    assert e.value.code == 2


def test_the_mail_domains_moved_under_mail(admin_signed_in, run, secrets):
    secrets.append("123456")
    run("admin", "domains", "mail")
    assert [r for r in admin_signed_in.log if r[1].startswith("/api/v1/admin/domains")][-1][:2] == ("GET", "/api/v1/admin/domains")


def test_restore_and_the_smart_admin_domain(admin_signed_in, run, secrets):
    """`admin domains restore <d>` undoes a removal (domain-restore); `admin domain <d>` is the one domain's view, whatever
    the realm knows of it (show-domain: its status, and the mail block when it is a mail domain)."""
    secrets.append("123456")
    run("admin", "domains", "restore", "example.org")
    assert [r for r in admin_signed_in.log if r[0] == "POST" and r[1].endswith("/restore")][-1][1] == "/api/v1/admin/managed-domains/example.org/restore"
    run("admin", "domain", "zone-only.example")
    assert [r for r in admin_signed_in.log if r[1].startswith("/api/v1/admin/domains/")][-1][:2] == ("GET", "/api/v1/admin/domains/zone-only.example")


def test_the_words_say_realm_not_suite():
    from hearth_cli import abilities
    help_text = abilities.group_help(("admin", "domains"))
    assert "realm" in help_text and "suite" not in help_text
    assert "restore" in help_text


def test_ls_takes_the_search_filters_and_paging(admin_signed_in, run, secrets):
    """`admin domains ls` carries domains-list's query parameters as options (the search, the filters, sort, paging) and
    prints the table with the total under it."""
    secrets.append("123456")
    code, out, err = run("admin", "domains", "ls", "--q", "exam", "--level", "problem", "--glue", "bad", "--sort=-expires", "--limit", "50", "--offset", "100")
    assert code == 0, err
    method, path, _, _, query = [r for r in admin_signed_in.log if r[1] == "/api/v1/admin/managed-domains"][-1]
    assert method == "GET"
    assert query == {"q": "exam", "level": "problem", "glue": "bad", "sort": "-expires", "limit": "50", "offset": "100"}
    assert "example.org" in out and "total 7" in out


def test_ls_format_csv_prints_the_csv(admin_signed_in, run, secrets):
    """--format csv: the server answers text/csv; it goes to standard output like a table (no file is written)."""
    secrets.append("123456")
    code, out, err = run("admin", "domains", "ls", "--format", "csv", "--registrar", "none")
    assert code == 0, err
    assert out == "domain,owner\r\nexample.org,ann@example.com\r\n"
    assert [r for r in admin_signed_in.log if r[1] == "/api/v1/admin/managed-domains"][-1][4] == {"format": "csv", "registrar": "none"}
