"""hearth-cli(1) from mkman.py: every generated command is in it, with the sections the contract names."""

import subprocess
import sys
from pathlib import Path

from hearth_cli import abilities

CLI_DIR = Path(__file__).resolve().parent.parent


def test_manpage_lists_every_command_and_section():
    out = subprocess.run([sys.executable, str(CLI_DIR / "mkman.py"), "--version", "1.2.3"], check=True, capture_output=True, text=True, cwd=CLI_DIR,
                         env={"PYTHONPATH": str(CLI_DIR), "PATH": "/usr/bin:/bin"}).stdout
    assert out.startswith('.TH HEARTH\\-CLI 1 ')
    assert 'hearth\\-cli 1.2.3' in out
    for section in ("NAME", "SYNOPSIS", "DESCRIPTION", "OPTIONS", "PROFILES", "LOGIN AND TOKENS", "THE ADMIN STEP-UP".replace("-", "\\-"), "COMMANDS", "ACCOUNT", "BLOCKS", "ADMIN FLEET",
                    "ADMIN REQUESTS", "OUTPUT", "FILES", "ENVIRONMENT", "EXIT STATUS", "EXAMPLES", "SEE ALSO"):
        assert f".SH {section}\n" in out, section
    for c in abilities.commands(abilities.shipped_index()):
        assert "\\fBhearth\\-cli " + " ".join(c.words).replace("-", "\\-") + "\\fR" in out, c.words
    assert "HEARTH_CLI_PROFILE" in out and "HEARTH_CLI_CONFIG" in out
    assert "tokens/<bd>.json" in out
    # a hyphen in text is a minus sign for roff, and no line starts a request by accident
    for line in out.splitlines():
        if not line.startswith((".", "\\")):
            assert " -" not in line.replace("\\-", ""), line
