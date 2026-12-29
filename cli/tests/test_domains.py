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
