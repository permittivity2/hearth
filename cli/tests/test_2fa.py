"""hearth-cli 2fa status | enrol | confirm | disable against the fake's second-factor abilities."""

import json
import re


def test_status_enrol_confirm_disable(signed_in, run, secrets):
    code, out, err = run("2fa", "status")
    assert code == 0, err
    assert re.search(r"^enrolled\s+-$", out, re.M) and re.search(r"^recovery_codes_left\s+0$", out, re.M)
    code, out, err = run("2fa", "enrol")
    assert code == 0, err
    assert "otpauth://totp/example.com:ann@example.com?secret=JBSWY3DPEHPK3PXP" in out
    assert "key: JBSWY3DPEHPK3PXP" in out
    assert "rc00-aaaa-bbbb" in out and "rc09-aaaa-bbbb" in out and "shown once" in out
    assert "hearth-cli 2fa confirm" in out
    code, out, err = run("2fa", "confirm", "000000")
    assert code == 1 and "that code is not right" in err
    secrets.append("123 456")
    code, out, err = run("2fa", "confirm")
    assert code == 0, err
    assert signed_in.log[-1][3] == {"code": "123456"}, "spaces dropped, the code from the prompt when not given"
    assert "enrolled" in out
    code, out, err = run("-j", "2fa", "status")
    status = json.loads(out)
    assert status["required"] is True and status["enrolled"] == ["totp"] and status["recovery_codes_left"] == 10
    secrets.append("123456")
    code, out, err = run("2fa", "disable")
    assert code == 0, err
    assert signed_in.log[-1][:2] == ("DELETE", "/api/v1/auth/second-factor/totp") and signed_in.log[-1][3] == {"code": "123456"}
    assert "off" in out


def test_enrol_json_is_the_raw_answer(signed_in, run):
    code, out, err = run("-j", "2fa", "enrol")
    assert code == 0
    assert json.loads(out)["secret"] == "JBSWY3DPEHPK3PXP"


def test_mail_factor_on_send_off_and_new_recovery_codes(signed_in, run, secrets):
    """2fa mail on needs a confirmed recovery address; 2fa send mails a code for the session, which then counts as the
    current code; 2fa mail off and 2fa recovery-codes take a current code."""
    api = signed_in
    api.factor["ann@example.com"] = {"enrolled": True, "recovery": ["rc00-aaaa-bbbb"], "recovery_email": None, "confirmed": False}
    code, out, err = run("2fa", "mail", "on")
    assert code == 1 and "set a recovery address first" in err
    api.factor["ann@example.com"].update(recovery_email="ann.backup@example.net")
    code, out, err = run("2fa", "mail", "on")
    assert code == 1 and "confirm the recovery address first" in err
    code, out, err = run("2fa", "confirm-address")
    assert code == 0 and "confirmation mail is on its way to a***@example.net" in out
    assert api.mailed[-1] == ("confirm", "ann@example.com", None)
    api.factor["ann@example.com"]["confirmed"] = True
    code, out, err = run("2fa", "mail", "on")
    assert code == 0, err
    assert "code by mail is on" in out and api.factor["ann@example.com"]["mail"] is True
    code, out, err = run("-j", "2fa", "status")
    status = json.loads(out)
    assert status["enrolled"] == ["totp", "mail"] and status["mail_to"] == "a***@example.net" and status["recovery_email_confirmed"] is True
    # a code mailed for this session is the current code of the next command
    code, out, err = run("2fa", "send")
    assert code == 0 and "a code was mailed to a***@example.net" in out
    assert api.mailed[-1] == ("send", "ann@example.com", "1234567890")
    secrets.append("1234 567 890")
    code, out, err = run("2fa", "recovery-codes")
    assert code == 0, err
    assert api.log[-1][3] == {"code": "1234567890"}, "ten digits with spaces: the mailed code, spaces dropped"
    assert "nc00-aaaa-bbbb" in out and "nc09-aaaa-bbbb" in out and "shown once" in out
    assert api.mailed[-1] == ("used", "ann@example.com", "1234567890")
    # the mail factor off with the app's code
    secrets.append("123456")
    code, out, err = run("2fa", "mail", "off")
    assert code == 0, err
    assert api.log[-1][:2] == ("DELETE", "/api/v1/auth/second-factor/mail") and api.log[-1][3] == {"code": "123456"}
    assert "code by mail is off" in out and api.factor["ann@example.com"]["mail"] is False
    # and a wrong code is the server's words
    secrets.append("000000")
    code, out, err = run("2fa", "recovery-codes")
    assert code == 1 and "that code is not right" in err


def test_trusted_browsers_list_and_forget(signed_in, run):
    api = signed_in
    api.browsers["browser-0001-" + "b" * 40] = {"email": "ann@example.com", "id": "7a1c2e3f4b01", "name": "Firefox on Linux"}
    api.browsers["browser-0002-" + "b" * 40] = {"email": "bob@example.com", "id": "7a1c2e3f4b02", "name": "Chrome on Android"}
    code, out, err = run("2fa", "browsers")
    assert code == 0, err
    assert "Firefox on Linux" in out and "7a1c2e3f4b01" in out and "Chrome on Android" not in out, "ann's alone"
    code, out, err = run("2fa", "forget", "7a1c2e3f4b01")
    assert code == 0 and "is forgotten" in out
    assert api.log[-1][:2] == ("DELETE", "/api/v1/auth/browsers/7a1c2e3f4b01")
    code, out, err = run("2fa", "forget", "7a1c2e3f4b01")
    assert code == 1 and "no such trusted browser" in err
    code, out, err = run("2fa", "forget")
    assert code == 2 and "give a browser's id" in err
    api.browsers["browser-0003-" + "b" * 40] = {"email": "ann@example.com", "id": "7a1c2e3f4b03", "name": "Safari on an iPhone"}
    code, out, err = run("2fa", "forget", "--all")
    assert code == 0 and "forgot 1 trusted browser:" in out
    assert api.log[-1][:2] == ("DELETE", "/api/v1/auth/browsers")
    code, out, err = run("-j", "2fa", "browsers")
    assert json.loads(out) == {"items": [], "total": 0}
