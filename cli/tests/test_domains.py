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
    run("admin", "domains", "set-glue", "example.org", "registrar", "example.org")
    assert _last(admin_signed_in, "PUT")[1:4:2] == ("/api/v1/admin/managed-domains/example.org/nameservers", {"to": "registrar", "confirm": "example.org"})
    run("admin", "domains", "remove", "example.org", "example.org", "--restore-registrar-dns")
    assert _last(admin_signed_in, "DELETE")[1:4:2] == ("/api/v1/admin/managed-domains/example.org", {"confirm": "example.org", "restore_registrar_dns": True})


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
