"""hearth_chat_cli (python3-hearth-chat): the chat core's commands in hearth-cli, against a fake hearth-chat
(tests/fake_hearth_chat.py, which behaves like hearth-chat 0.3.0: no passcode, no lock). How the token and the text
travel; the alpha notice; the 401 retry; the argument parsing of every command; the QR encoder; the commands gone with the
passcode; and `interactive` driven through a pty (start, receive, send, no unlock asked) with the standard library's pty
module."""

import json
import os
import pty
import re
import select
import shutil
import signal
import struct
import sys
import termios
import fcntl
import time
import types
from pathlib import Path

import pytest

import hearth_chat_cli
from hearth_chat_cli import qr, runner
from hearth_cli import cli

HERE = Path(__file__).resolve().parent
INDEX = json.loads((HERE.parent / "abilities.json").read_text())
NOTICE = "Hearth Chat is alpha software. Use it at your own risk: messages can be lost, and it can change or break without notice."


@pytest.fixture
def fake(tmp_path, monkeypatch):
    b = tmp_path / "hearth-chat"
    b.write_text(f"#!{sys.executable}\nimport runpy, sys; sys.path.insert(0, {str(HERE)!r}); runpy.run_path({str(HERE / 'fake_hearth_chat.py')!r}, run_name='__main__')\n")
    b.chmod(0o755)
    monkeypatch.setenv("HEARTH_CHAT_BIN", str(b))
    monkeypatch.setenv("FAKE_CHAT_DIR", str(tmp_path))
    monkeypatch.delenv("HEARTH_CHAT_NO_ALPHA_NOTICE", raising=False)
    monkeypatch.delenv("HEARTH_CHAT_EXTRA_ARGS", raising=False)
    return tmp_path


def calls(d):
    p = d / "calls.jsonl"
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


class Sess:
    def __init__(self, token="tok-1"):
        self.tokens = {"token": token, "refresh_token": "r", "email": "Ann@Example.com", "expires_at": "2999-01-01T00:00:00Z"}
        self.refreshed = 0

    def _refresh(self):
        self.refreshed += 1
        self.tokens["token"] = f"tok-new-{self.refreshed}"
        return self.tokens["token"]


def ctx_for(sess=None, as_json=False):
    s = sess or Sess()
    return types.SimpleNamespace(profile="example.com", entry={"api": "https://api.example.com", "email": "ann@example.com", "ca": None},
                                 json=as_json, session=lambda: s)


def parser():
    return cli.build_parser({"hearthd": "test", "abilities": [a for a in INDEX["abilities"] if a.get("who") != "admin"]}, [])


def run(words, ctx, capsys=None):
    args = parser().parse_args(["chat"] + words)
    args.json = ctx.json
    return args.func(args, ctx)


# ---- parsing --------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("words", [
    ["setup", "--label", "laptop"], ["setup", "--join"], ["status"], ["unlock"], ["lock"], ["words"], ["wipe-local"], ["start-again", "--yes"],
    ["lock-settings", "--window", "every-open"], ["passcode", "change", "--new-passcode-fd", "5"], ["ls"], ["ls", "--offline"],
    ["requests"], ["requests", "ls"], ["requests", "accept", "G1"], ["accept", "G1"], ["decline", "G1"], ["block", "G1"],
    ["new", "bob@example.com", "cat@example.com", "--name", "Lunch"], ["send", "G1", "hello", "there"], ["send", "bob@example.com", "-"],
    ["read", "G1", "--since", "3", "--follow"], ["watch", "--quiet"], ["verify", "bob@example.com", "--mark"], ["members", "G1"],
    ["add", "G1", "cat@example.com"], ["remove", "G1", "cat@example.com"], ["remove-stale", "G1"], ["leave", "G1"], ["name", "G1", "New", "name"],
    ["devices"], ["devices", "approve", "D2", "KEY=", "--label", "tablet"], ["devices", "remove", "D2"], ["interactive"],
    ["send", "G1", "x", "--passcode-fd", "4"], ["ls", "--passcode-file", "/tmp/p"],       # the old options: accepted, ignored
    ["lookup", "bob@example.com"], ["settings", "show"],          # the generated server verbs stay
])
def test_every_command_parses(words):
    assert callable(parser().parse_args(["chat"] + words).func)


def test_the_core_takes_over_the_requests_group():
    args = parser().parse_args(["chat", "requests", "block", "G1"])
    assert args.func.__module__ == "hearth_chat_cli" and args.action == "block" and args.conversation == "G1"


def test_setup_asks_nothing_and_hands_on_only_the_label(fake, capsys):
    run(["setup"], ctx_for())
    assert calls(fake)[-1]["words"] == ["setup"]
    run(["setup", "--label", "laptop", "--join", "--window", "daily", "--wipe-after", "10"], ctx_for())
    c = calls(fake)[-1]
    assert c["words"] == ["setup", "--label", "laptop", "--join"], "the old lock options are accepted and dropped"
    assert not any(a in c["argv"] for a in ("--window", "--wipe-after", "--passcode-fd", "--passcode-file"))


def test_remove_stale_and_members_go_to_hearth_chat_as_they_are(fake, capsys):
    # the member view, the old devices of someone who set chat up again, and their removal are hearth-chat's (core 0.1.1)
    assert run(["remove-stale", "G1"], ctx_for()) == 0
    assert calls(fake)[-1]["words"] == ["remove-stale", "G1"]
    assert run(["members", "G1"], ctx_for()) == 0
    assert calls(fake)[-1]["words"] == ["members", "G1"]


def test_the_tui_shows_old_devices_apart_in_members():
    from hearth_chat_cli import tui
    assert "/remove-stale" in tui.HELP


def test_the_commands_gone_with_the_passcode_answer_a_note_and_exit_zero(fake, capsys):
    for words in (["unlock"], ["lock"], ["lock-settings"], ["lock-settings", "--window", "daily", "--wipe-after", "5"], ["passcode", "change"]):
        assert run(words, ctx_for()) == 0, words
        err = capsys.readouterr().err
        assert "hearth-cli chat" in err and "Vault" in err, words
    assert calls(fake) == [], "nothing is run: the notes are said here"
    assert run(["unlock"], ctx_for(as_json=True)) == 0
    o = json.loads(capsys.readouterr().out)
    assert o["type"] == "deprecated" and o["command"] == "unlock"


def test_no_passcode_is_asked_or_handed_on_anywhere():
    src = "".join(f.read_text() for f in Path(hearth_chat_cli.__file__).parent.glob("*.py"))
    for bad in ("/dev/tty", "passcode_fd", "--passcode-fd\"", "unlock\")", "\"locked\"", "lock_now", "Unlock Hearth Chat"):
        assert bad not in src.replace("--passcode-fd\", {\"type\"", ""), bad


def test_extra_arguments_from_the_environment_count_only_in_a_test(fake, monkeypatch):
    # HEARTH_CHAT_EXTRA_ARGS is the sandbox proof's (--kdf-min, another data directory): nothing in a person's environment
    # may add arguments to the program that holds their keys unless HEARTH_CHAT_TEST=1 says this is a test
    monkeypatch.setenv("HEARTH_CHAT_EXTRA_ARGS", "--kdf-min")
    monkeypatch.delenv("HEARTH_CHAT_TEST", raising=False)
    run(["status"], ctx_for())
    assert "--kdf-min" not in calls(fake)[-1]["argv"]
    monkeypatch.setenv("HEARTH_CHAT_TEST", "1")
    run(["status"], ctx_for())
    assert "--kdf-min" in calls(fake)[-1]["argv"]


# ---- how things travel -------------------------------------------------------------------------------------------------

def test_send_hands_the_token_on_a_pipe_and_the_text_on_stdin(fake, capsys):
    assert run(["send", "G1", "secret", "words"], ctx_for()) == 0
    c = calls(fake)[-1]
    assert c["token"] == "tok-1" and c["text"] == "secret words"
    assert "secret" not in " ".join(c["argv"]) and "tok-1" not in " ".join(c["argv"])
    assert "--token-fd" in c["argv"] and c["argv"][c["argv"].index("--realm") + 1] == "example.com"
    assert c["argv"][c["argv"].index("--account") + 1] == "ann@example.com"
    assert c["argv"][c["argv"].index("--api") + 1] == "https://api.example.com/api/v1"


def test_the_token_is_not_in_the_childs_environment(fake, monkeypatch):
    seen = {}
    real = runner.subprocess.Popen

    def spy(argv, **kw):
        seen["env"] = kw.get("env")
        return real(argv, **kw)
    monkeypatch.setattr(runner.subprocess, "Popen", spy)
    run(["ls"], ctx_for())
    assert "tok-1" not in json.dumps(seen["env"])


def test_a_refused_token_is_refreshed_once_and_the_run_repeated(fake, capsys):
    s = Sess(token="expired")
    assert run(["ls"], ctx_for(s)) == 0
    assert s.refreshed == 1
    assert [c["token"] for c in calls(fake)] == ["expired", "tok-new-1"]


def test_text_from_stdin_with_a_dash(fake, monkeypatch):
    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(isatty=lambda: False, read=lambda: "piped text\n"))
    run(["send", "bob@example.com", "-"], ctx_for())
    assert calls(fake)[-1]["text"] == "piped text"


def test_missing_binary_names_the_package(monkeypatch, capsys):
    monkeypatch.setenv("HEARTH_CHAT_BIN", "")
    monkeypatch.setattr(runner.shutil, "which", lambda n: None)
    monkeypatch.setattr(runner, "LIBEXEC", "/nonexistent/hearth-chat")
    assert run(["ls"], ctx_for()) == 2
    assert "sudo apt install hearth-chat" in capsys.readouterr().err


def test_the_program_is_found_in_libexec_and_never_hearthds_daemon(monkeypatch, tmp_path):
    # /usr/bin/hearth-chat on a realm's node is hearthd's relay daemon (a Perl script): never run it as the client
    daemon = tmp_path / "bin" / "hearth-chat"
    daemon.parent.mkdir()
    daemon.write_text("#!/usr/bin/perl\n")
    daemon.chmod(0o755)
    monkeypatch.setenv("HEARTH_CHAT_BIN", "")
    monkeypatch.setattr(runner.shutil, "which", lambda n: str(daemon))
    monkeypatch.setattr(runner, "LIBEXEC", str(tmp_path / "nonexistent"))
    with pytest.raises(runner.ChatError):
        runner.binary()
    client = tmp_path / "libexec" / "hearth-chat"
    client.parent.mkdir()
    client.write_bytes(b"\x7fELF" + b"\0" * 60)
    client.chmod(0o755)
    monkeypatch.setattr(runner, "LIBEXEC", str(client))
    assert runner.binary() == str(client)


# ---- the alpha notice -----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("words", [["send", "G1", "hi"], ["new", "bob@example.com"], ["setup"]])
def test_the_alpha_notice_once_for_setup_new_send(fake, capsys, words):
    run(words, ctx_for())
    err = capsys.readouterr().err
    assert err.count(NOTICE) == 1
    assert calls(fake)[-1]["notice_env"] == "1", "the child is told not to say it again"


def test_setup_explains_alpha_before_its_result_on_one_stream(fake, capsys, tmp_path):
    """stdout and stderr into one file (2>&1): the notice, then the child's explanation, then the result -- the child's
    standard error is said as it comes, not after it ended"""
    merged = tmp_path / "merged"
    with capsys.disabled():
        sys.stdout.flush()
        sys.stderr.flush()
        saved = os.dup(1), os.dup(2)
        fd = os.open(merged, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.dup2(fd, 1)
        os.dup2(fd, 2)
        try:
            run(["setup"], ctx_for())
        finally:
            sys.stdout.flush()
            sys.stderr.flush()
            os.dup2(saved[0], 1)
            os.dup2(saved[1], 2)
            for x in (fd, *saved):
                os.close(x)
    text = merged.read_text()
    assert text.index(NOTICE) < text.index("What alpha means here") < text.index("setup done"), text


def test_no_alpha_notice_with_json_or_the_env_var(fake, capsys, monkeypatch):
    run(["send", "G1", "hi"], ctx_for(as_json=True))
    assert "alpha" not in capsys.readouterr().err
    monkeypatch.setenv("HEARTH_CHAT_NO_ALPHA_NOTICE", "1")
    run(["send", "G1", "hi"], ctx_for())
    assert "alpha" not in capsys.readouterr().err


def test_no_alpha_notice_for_reading(fake, capsys):
    run(["ls"], ctx_for())
    assert "alpha" not in capsys.readouterr().err


def test_one_constant():
    assert hearth_chat_cli.ALPHA_NOTICE == runner.ALPHA_NOTICE == NOTICE


# ---- verify and the QR code ---------------------------------------------------------------------------------------------

def test_verify_prints_the_digits_and_a_qr_code(fake, capsys):
    assert run(["verify", "bob@example.com"], ctx_for()) == 0
    out = capsys.readouterr().out
    assert "01234  56789" in out and "hcsn1:" in out and "▀" in out and "--mark" in out


def test_qr_finder_patterns_and_version():
    m = qr.matrix("hcsn1:" + "7" * 60)
    assert len(m) == 37, "66 bytes at level M is version 5 (37 modules)"
    for (x0, y0) in ((0, 0), (30, 0), (0, 30)):
        assert all(m[y0][x0 + i] for i in range(7)) and all(m[y0 + 6][x0 + i] for i in range(7))
        assert not m[y0 + 1][x0 + 1] and m[y0 + 3][x0 + 3]


def test_qr_equals_the_reference_encoder_when_it_is_here():
    qrcode = pytest.importorskip("qrcode")
    for text in ("hcsn1:" + "0123456789" * 6, "hi", "x" * 120):
        for mask in range(8):
            q = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, border=0, mask_pattern=mask)
            q.add_data(text.encode(), optimize=0)
            q.make(fit=True)
            assert qr.matrix(text, version=q.version, mask=mask) == q.get_matrix()


# ---- serve ----------------------------------------------------------------------------------------------------------------

def test_serve_requests_and_a_fresh_token(fake):
    chat = runner.Chat(ctx_for())
    s = runner.Serve(chat)
    assert s.wait_ready()["version"] == "fake"
    code, lines, err = s.cmd("send", "G1", text="via serve")
    assert code == 0 and err is None and lines[0]["type"] == "sent"
    s.close()
    cs = calls(fake)
    assert any(c.get("serve_token") == "tok-1" for c in cs)
    assert any(c.get("serve_cmd") == ["send", "G1"] and c.get("text") == "via serve" for c in cs)
    assert "via serve" not in json.dumps([c.get("argv") for c in cs])


# ---- interactive through a pty -------------------------------------------------------------------------------------------

DRIVER = r"""
import sys, types, json
sys.path.insert(0, {cli!r})
from hearth_cli import cli
import hearth_chat_cli
s = types.SimpleNamespace(tokens={{"token": "tok-1", "email": "ann@example.com", "expires_at": "2999-01-01T00:00:00Z"}}, _refresh=lambda: "tok-1")
ctx = types.SimpleNamespace(profile="example.com", entry={{"api": "https://api.example.com", "email": "ann@example.com"}}, json=False, session=lambda: s)
args = types.SimpleNamespace(json=False)
sys.exit(hearth_chat_cli.cmd_interactive(args, ctx) or 0)
"""


class Pty:
    def __init__(self, env):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.execve(sys.executable, [sys.executable, "-c", DRIVER.format(cli=str(HERE.parent))], env)
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 110, 0, 0))
        self.out = b""

    def read(self, secs=0.5):
        end = time.time() + secs
        while time.time() < end:
            r, _, _ = select.select([self.fd], [], [], 0.05)
            if r:
                try:
                    self.out += os.read(self.fd, 65536)
                except OSError:
                    break
        return self.out

    def expect(self, text, secs=15):
        end = time.time() + secs
        while time.time() < end:
            if text.encode() in self.screen():
                return True
            self.read(0.2)
        raise AssertionError(f"{text!r} not on the screen; last output: {self.screen()[-1500:]!r}")

    def screen(self):
        return re.sub(rb"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][0-9A-B]|\x1b[=>]", b"", self.out)

    def type(self, s):
        os.write(self.fd, s.encode())

    def mark(self):
        self.out = b""

    def close(self):
        try:
            os.kill(self.pid, signal.SIGKILL)
        except OSError:
            pass
        os.waitpid(self.pid, 0)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="pty")
def test_interactive_start_receive_send_and_nothing_asked(fake):
    env = dict(os.environ, TERM="xterm", HEARTH_CHAT_LIVE_CONNECT="127.0.0.1", HEARTH_CHAT_NO_ALPHA_NOTICE="1")
    t = Pty(env)
    try:
        t.expect("Lunch")                                     # start: the list from ls, no unlock asked first
        t.expect("alpha")                                     # the status line's entry
        (fake / "incoming").write_text("a message from bob\n")
        t.expect("a message from bob")                        # receive: the fallback's wait brought it
        t.type("my answer\r")
        t.expect("my answer")
        assert any(c.get("serve_cmd") == ["send", "G1"] and c.get("text") == "my answer" for c in calls(fake))
        t.type("\x0c")                                        # Ctrl-L is a repaint now, not a lock
        t.expect("my answer")
        assert b"locked" not in t.screen().lower() and b"PIN" not in t.screen() and b"passcode" not in t.screen().lower()
        t.type("\x11")                                        # Ctrl-Q
        end = time.time() + 10
        while time.time() < end:
            pid, status = os.waitpid(t.pid, os.WNOHANG)
            if pid:
                assert os.waitstatus_to_exitcode(status) == 0
                t.pid = None
                break
            t.read(0.2)
        assert t.pid is None, "Ctrl-Q quits"
        assert not any(c.get("serve_cmd") is None and c.get("words") == ["unlock"] for c in calls(fake)), "no unlock was ever run"
    finally:
        if t.pid:
            t.close()


def test_a_missing_chat_key_stops_interactive_and_watch_with_the_way_out(fake, capsys):
    (fake / "fake_no_key").write_text("")
    assert run(["watch"], ctx_for()) == 3
    assert "chat key is missing" in capsys.readouterr().err
    assert run(["interactive"], ctx_for()) == 3
    assert "start-again" in capsys.readouterr().err


def test_the_man_page_has_the_chat_section():
    import mkman
    page = mkman.manpage("0.0.0")
    assert ".SH CHAT" in page and "interactive" in page and "start\\-again" in page and "wipe\\-local" in page
    chat = page.split(".SH CHAT", 1)[1].split(".SH ", 1)[0]
    assert "device key" in chat and "four words" not in chat and "passcode\\-fd" not in chat
    assert "Hearth Chat is alpha software" in page


# ---- chat release 1: the reset and the strict setup (hearthd 0.147.0) -------------------------------------------------------

def test_a_reset_wipes_the_chats_here_and_leads_to_setup(fake, capsys):
    (fake / "fake_reset").write_text("")
    rc = run(["ls"], ctx_for())
    err = capsys.readouterr().err
    assert rc == 5, "hearth-chat 0.3.0 says a reset with exit 5 (3 is now a missing chat key)"
    assert "Chat has been reset. Set it up again." in err and "hearth-cli chat setup" in err
    assert [c["words"][0] for c in calls(fake)] == ["ls", "wipe-local"], "the local chat store is erased (hearth-chat wipe-local)"
    assert (fake / "wiped").exists()
    # set up again: one more run, and nothing is refused any more
    assert run(["ls"], ctx_for()) == 0


def test_a_reset_in_json_mode_is_one_json_error_line(fake, capsys):
    (fake / "fake_reset").write_text("")
    assert run(["ls"], ctx_for(as_json=True)) == 5
    assert json.loads(capsys.readouterr().err.strip().splitlines()[-1])["error"].startswith("Chat has been reset. Set it up again.")


def test_setup_refused_as_out_of_date_says_to_update_and_wipes_nothing(fake, capsys):
    (fake / "fake_old_client").write_text("")
    rc = run(["setup"], ctx_for())
    err = capsys.readouterr().err
    assert rc == 4
    assert "out of date" in err and "setup_epoch" in err and "update the hearth-chat package" in err
    assert "wipe-local" not in [c["words"][0] for c in calls(fake)], "nothing was made by a refused setup: nothing to erase"


def test_setup_passes_through_and_no_word_or_passcode_is_made_here(fake, capsys):
    assert run(["setup", "--label", "laptop"], ctx_for()) == 0
    c = calls(fake)[-1]
    assert c["words"] == ["setup", "--label", "laptop"]
    assert not any(a.startswith("--passcode") or a.startswith("--new-passcode") for a in c["argv"])
    src = (Path(hearth_chat_cli.__file__).parent).glob("*.py")
    assert not any("generate_passcode_words" in f.read_text() or "wordlist" in f.read_text() for f in src if f.name in ("__init__.py", "runner.py"))


def test_an_old_format_store_is_a_reset_too_and_a_missing_key_is_not(fake, capsys):
    (fake / "fake_old_store").write_text("")
    assert run(["ls"], ctx_for()) == 5
    assert "Chat has been reset. Set it up again." in capsys.readouterr().err
    assert [c["words"][0] for c in calls(fake)] == ["ls", "wipe-local"]
    # a key that is missing is NOT wiped for the person: the core's line says what to do, start-again asks first
    (fake / "wiped").unlink(); (fake / "fake_old_store").unlink(); (fake / "calls.jsonl").unlink()
    (fake / "fake_no_key").write_text("")
    assert run(["ls"], ctx_for()) == 3
    assert "wipe-local" in capsys.readouterr().err and [c["words"][0] for c in calls(fake)] == ["ls"], "nothing erased by itself"


def test_status_words_and_wipe_local_pass_through(fake, capfd):
    assert run(["status"], ctx_for()) == 0
    assert "chat key: keyring" in capfd.readouterr().out
    assert run(["status"], ctx_for(as_json=True)) == 0
    o = json.loads(capfd.readouterr().out)
    assert o["device_key"] == "keyring" and o["format"] == 3 and "locked" not in o
    (fake / "fake_no_key").write_text("")
    assert run(["status"], ctx_for(as_json=True)) == 0
    assert json.loads(capfd.readouterr().out)["device_key"] == "missing"
    assert run(["words"], ctx_for()) == 0 and calls(fake)[-1]["words"] == ["words"]
    assert run(["wipe-local"], ctx_for()) == 0 and calls(fake)[-1]["words"] == ["wipe-local"]


def test_start_again_needs_a_yes_and_erases_only_the_local_chats(fake, capsys):
    assert run(["start-again"], ctx_for()) == 2            # stdin is not a terminal under pytest: it will not guess a yes
    assert "--yes" in capsys.readouterr().err and calls(fake) == []
    assert run(["start-again", "--yes"], ctx_for()) == 0
    assert [c["words"] for c in calls(fake)] == [["wipe-local"]]


def test_reset_sentences_and_reasons():
    assert runner.is_reset("hearth-chat: POST devices: 409 Chat has been reset. Set it up again.")
    assert runner.is_reset("x", "chat_reset_required")
    assert runner.is_reset("hearth-chat: the chat store here is from the alpha (reason: chat_reset_required)")
    assert runner.RESET_CODE == 5
    assert runner.is_reset("POST devices: 409 This version of chat is out of date: update the app, then set chat up again.")
    assert not runner.is_reset("unauthorized: the API refused the token")
