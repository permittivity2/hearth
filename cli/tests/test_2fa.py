"""hearth-cli 2fa status | enrol | confirm | disable against the fake's second-factor abilities."""

import json


def test_status_enrol_confirm_disable(signed_in, run, secrets):
    code, out, err = run("2fa", "status")
    assert code == 0, err
    assert "enrolled             -" in out and "recovery_codes_left  0" in out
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
    assert json.loads(out) == {"required": True, "enrolled": ["totp"], "recovery_codes_left": 10}
    secrets.append("123456")
    code, out, err = run("2fa", "disable")
    assert code == 0, err
    assert signed_in.log[-1][:2] == ("DELETE", "/api/v1/auth/second-factor/totp") and signed_in.log[-1][3] == {"code": "123456"}
    assert "off" in out


def test_enrol_json_is_the_raw_answer(signed_in, run):
    code, out, err = run("-j", "2fa", "enrol")
    assert code == 0
    assert json.loads(out)["secret"] == "JBSWY3DPEHPK3PXP"
