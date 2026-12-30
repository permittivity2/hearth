"""Leasing domains (docs/domains.md "Leasing domains"): `hearth-cli domains ...` sends what the abilities say -- the
domain in the path, `lease --years`, `renew --years`, `give <domain> <to>`, `remove --confirm`, `offer accept|decline|withdraw`, `request ask|approve|decline|withdraw`,
`search <regex>` as the query, `check <name> [tlds...]` as a list -- and the administrator's `admin domains offers|requests|give|
revoke|answer-request|account-settings`."""


def _last(api, method, part="/domains"):
    return [r for r in api.log if r[0] == method and part in r[1]][-1]


def test_list_search_status(signed_in, run):
    run("domains", "list")
    assert _last(signed_in, "GET")[1] == "/api/v1/domains"
    run("domains", "search", "^shop")
    method, path, _, _, *rest = _last(signed_in, "GET")
    assert path.startswith("/api/v1/domains/search")
    run("domains", "status", "example.org")
    assert _last(signed_in, "GET")[1] == "/api/v1/domains/example.org"


def test_lease_remove_give(signed_in, run):
    run("domains", "lease", "example.org", "--years", "2")
    assert _last(signed_in, "POST")[1:4:2] == ("/api/v1/domains/example.org/lease", {"years": 2})
    run("domains", "renew", "example.org")
    assert _last(signed_in, "POST")[1:4:2] == ("/api/v1/domains/example.org/renew", {})
    run("domains", "remove", "example.org", "--confirm", "example.org")
    assert _last(signed_in, "DELETE")[1:4:2] == ("/api/v1/domains/example.org", {"confirm": "example.org"})
    run("domains", "give", "example.org", "ann@example.com", "--note", "yours")
    assert _last(signed_in, "POST")[1:4:2] == ("/api/v1/domains/example.org/offer", {"to": "ann@example.com", "note": "yours"})


def test_remove_insists_on_confirm(signed_in, run):
    before = len(signed_in.log)
    code, out, err = run("domains", "remove", "example.org")
    assert code == 2 and "--confirm" in err
    assert not [r for r in signed_in.log[before:] if "/domains" in r[1]]


def test_offers_and_requests(signed_in, run):
    run("domains", "offer", "accept", "example.org")
    assert _last(signed_in, "POST")[1] == "/api/v1/domains/example.org/offer/accept"
    run("domains", "offer", "decline", "example.org")
    assert _last(signed_in, "POST")[1] == "/api/v1/domains/example.org/offer/decline"
    run("domains", "offer", "withdraw", "example.org")
    assert _last(signed_in, "DELETE")[1] == "/api/v1/domains/example.org/offer"
    run("domains", "request", "ask", "example.org", "--message", "please")
    assert _last(signed_in, "POST")[1:4:2] == ("/api/v1/domains/example.org/request", {"message": "please"})
    run("domains", "request", "approve", "example.org", "bob@example.com")
    assert _last(signed_in, "POST")[1:4:2] == ("/api/v1/domains/example.org/request/approve", {"account": "bob@example.com"})
    run("domains", "request", "decline", "example.org")
    assert _last(signed_in, "POST")[1] == "/api/v1/domains/example.org/request/decline"
    run("domains", "request", "withdraw", "example.org")
    assert _last(signed_in, "DELETE")[1] == "/api/v1/domains/example.org/request"
    run("domains", "offers", "--all")
    assert _last(signed_in, "GET")[1].startswith("/api/v1/domains/offers")


def test_check_sends_the_endings_as_a_list(signed_in, run):
    run("domains", "check", "example", "org", "net")
    assert _last(signed_in, "POST")[1:4:2] == ("/api/v1/domains/check", {"name": "example", "tlds": ["org", "net"]})
    run("domains", "check-status", "61")
    assert _last(signed_in, "GET")[1] == "/api/v1/domains/check/61"


def test_admin_side(admin_signed_in, run, secrets):
    secrets.append("123456")
    run("admin", "domains", "give", "example.org", "ann@example.com")
    assert _last(admin_signed_in, "POST", "/managed-domains")[1:4:2] == ("/api/v1/admin/managed-domains/example.org/offer", {"to": "ann@example.com"})
    run("admin", "domains", "revoke", "example.org", "--confirm", "example.org")
    assert _last(admin_signed_in, "POST", "/managed-domains")[1:4:2] == ("/api/v1/admin/managed-domains/example.org/revoke", {"confirm": "example.org"})
    run("admin", "domains", "answer-request", "9", "approve")
    assert _last(admin_signed_in, "POST", "/domain-requests")[1:4:2] == ("/api/v1/admin/domain-requests/9", {"answer": "approve"})
    run("admin", "domains", "lease-settings", "set", "--lease-grace-days", "30")
    assert _last(admin_signed_in, "PUT", "/settings/domains-lease")[1:4:2] == ("/api/v1/admin/settings/domains-lease", {"lease_grace_days": 30})
    run("admin", "domains", "account-settings", "set", "--pool", "unassigned")
    assert _last(admin_signed_in, "PUT", "/settings/domains-account")[1:4:2] == ("/api/v1/admin/settings/domains-account", {"pool": "unassigned"})
