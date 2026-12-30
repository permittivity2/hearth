"""This box as a device of the realm (docs/notifications.md): the uuid derived from a seed and the base domain, sent at the
sign-in and kept in the profile; `devices ls|show|rename|rm|register`; `notifications check|get|ack` with this profile's own
device when none is named, the cursor, --wait."""

import json
import os
import re
import stat

import pytest

from hearth_cli import cli, store

UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


def test_the_device_uuid_is_derived_per_realm_from_a_private_seed(home):
    a = store.derive_device_uuid("seed-one", "example.com")
    assert UUID.match(a), "a version-8 uuid, the RFC 9562 variant"
    assert a == store.derive_device_uuid("seed-one", "Example.COM "), "the same realm, the same uuid"
    assert a != store.derive_device_uuid("seed-one", "example.org"), "another realm, an unrelated uuid"
    assert a != store.derive_device_uuid("seed-two", "example.com"), "another box, another uuid"
    seed = store.device_seed()
    assert len(seed) == 64 and seed == store.device_seed(), "made once, then read"
    assert stat.S_IMODE(os.stat(store.config_dir() / "device-seed").st_mode) == 0o600
    assert store.device_uuid("example.com") == store.derive_device_uuid(seed, "example.com")
    assert store.device_uuid(None) is None


def test_login_names_the_device_and_keeps_it_across_sign_ins(api, run, secrets):
    secrets.append("ann-password-1")
    assert run("login", "--api", api.url, "ann@example.com")[0] == 0
    first = [r for r in api.log if r[1] == "/api/v1/auth/login"][-1][3]["device"]
    assert first["kind"] == "cli" and UUID.match(first["uuid"]) and first["name"]
    assert store.profile("example.com")["device_uuid"] == first["uuid"]
    run("logout")
    secrets.append("ann-password-1")
    assert run("login", "--api", api.url, "ann@example.com")[0] == 0
    again = [r for r in api.log if r[1] == "/api/v1/auth/login"][-1][3]["device"]
    assert again["uuid"] == first["uuid"], "a logout and a sign-in: the same device"


def test_devices_commands(signed_in, run):
    me = store.device_uuid("example.com")
    code, out, err = run("devices", "ls")
    assert code == 0, err
    assert me in out
    code, out, err = run("-j", "devices", "show", me)
    assert code == 0, err
    assert json.loads(out)["current"] is True
    code, out, err = run("devices", "rename", me, "work laptop")
    assert code == 0, err
    assert signed_in.log[-1][:2] == ("PATCH", f"/api/v1/devices/{me}") and signed_in.log[-1][3] == {"name": "work laptop"}
    code, out, err = run("devices", "register", "--name", "box")
    assert code == 0, err
    assert signed_in.log[-1][3] == {"uuid": me, "name": "box", "kind": "cli"}, "register sends this profile's own device"
    assert "this box is the device" in out
    code, out, err = run("devices", "rm", me)
    assert code == 0, err
    assert signed_in.log[-1][:2] == ("DELETE", f"/api/v1/devices/{me}")


def test_notifications_check_get_ack(signed_in, run):
    me = store.device_uuid("example.com")
    signed_in.notes_for[me].extend([
        {"uuid": "8b1d2c3e-4f50-4a61-9b72-83c4d5e6f708", "kind": "security", "seq": 1, "created_at": "2026-12-30T11:00:00Z", "summary": "A new sign-in", "needs_ack": True, "acked_at": None, "payload": {"event": "login.new-place"}},
        {"uuid": "9c2e3d4f-5061-4b72-8c83-94d5e6f70819", "kind": "mail", "seq": 2, "created_at": "2026-12-30T11:05:00Z", "summary": "1 new message in INBOX", "needs_ack": False, "acked_at": None, "payload": {"count": 1}},
    ])
    code, out, err = run("notifications", "check")
    assert code == 0, err
    assert signed_in.log[-1][4] == {"device": me}, "this profile's own device when none is named"
    assert "A new sign-in" in out and "cursor: 2" in out
    code, out, err = run("-j", "notifications", "check", me, "--after", "1", "--wait", "20")
    assert code == 0, err
    assert signed_in.log[-1][4] == {"device": me, "after": "1", "wait": "20"}
    assert [i["seq"] for i in json.loads(out)["items"]] == [2]
    code, out, err = run("notifications", "check", "--after", "2")
    assert code == 0 and "nothing new" in out
    code, out, err = run("-j", "notifications", "get", "8b1d2c3e-4f50-4a61-9b72-83c4d5e6f708")
    assert code == 0, err
    assert json.loads(out)["payload"] == {"event": "login.new-place"}
    code, out, err = run("notifications", "ack", "8b1d2c3e-4f50-4a61-9b72-83c4d5e6f708")
    assert code == 0, err
    assert signed_in.log[-1][:2] == ("POST", "/api/v1/notifications/8b1d2c3e-4f50-4a61-9b72-83c4d5e6f708/ack") and signed_in.log[-1][3] == {"device": me}
    assert "acknowledged" in out
    other = "11111111-2222-4333-8444-555555555555"
    code, out, err = run("notifications", "ack", other, "8b1d2c3e-4f50-4a61-9b72-83c4d5e6f708")
    assert code != 0 and "no such device of yours" in err, "a device the account does not have: the server's 404 in words"
    with pytest.raises(SystemExit) as e:
        run("notifications", "check", "--wait", "99")
    assert e.value.code == 2, "wait is 0 to 50"


def test_the_wait_lengthens_the_read_timeout(signed_in, run, monkeypatch):
    seen = {}
    real = cli.Context.session

    def spy(self):
        s = real(self)
        seen["session"] = s
        return s
    monkeypatch.setattr(cli.Context, "session", spy)
    assert run("notifications", "check", "--wait", "50")[0] == 0
    assert seen["session"].client.timeout >= 65
