"""Profiles, tokens and the ability index on disk.

Three places, kept apart on purpose:

    ~/.config/hearth-cli/config.yml         the profile in use and one entry per realm, named after its base domain:
                                            the API's address, the account's email, a CA file when the realm runs its
                                            own CA. Nothing secret, still mode 0600 in a directory of mode 0700.
    ~/.config/hearth-cli/tokens/<bd>.json   that profile's tokens, mode 0600: token, refresh_token, expires_at, and
                                            after a step-up admin_token and admin_expires_at.
    ~/.cache/hearth-cli/<bd>.json           the realm's ability index (GET /api/v1) with when it was fetched and by which
                                            hearth-cli; the command tree is built from it, so it is refreshed when a day
                                            old, when another hearth-cli version fetched it, and by
                                            `hearth-cli update`.

HEARTH_CLI_CONFIG names another config directory (tests, a second set of identities); XDG_CACHE_HOME moves the
cache as it moves every program's. A file is written to a temporary name beside it and renamed into place, so a
reader never sees half of one; the mode is set on the open, so the umask cannot widen it.
"""

import json
import os
import time
from pathlib import Path

import yaml


def config_dir():
    return Path(os.environ.get("HEARTH_CLI_CONFIG") or Path.home() / ".config" / "hearth-cli")


def cache_dir():
    base = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    return Path(base) / "hearth-cli"


def _write_private(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


# ---- config.yml: the profiles ------------------------------------------------------------------------------------

def load_config():
    """{"current": name or None, "profiles": {name: {"api": url, "email": ..., "ca": path or None}}}; a missing or
    empty file is no profiles yet, never an error."""
    path = config_dir() / "config.yml"
    data = {}
    if path.exists():
        with open(path) as f:
            data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        data = {}
    data.setdefault("current", None)
    profiles = data.get("profiles")
    data["profiles"] = profiles if isinstance(profiles, dict) else {}
    return data


def save_config(data):
    _write_private(config_dir() / "config.yml", yaml.safe_dump(data, sort_keys=True))


def profile_names():
    return sorted(load_config()["profiles"])


def current_profile():
    return load_config()["current"]


def profile(name):
    """The profile's entry, or None."""
    if not name:
        return None
    return load_config()["profiles"].get(name)


def set_profile(name, api, email, ca=None, make_current=True):
    data = load_config()
    data["profiles"][name] = {"api": api.rstrip("/"), "email": email, "ca": ca}
    if make_current or not data["current"]:
        data["current"] = name
    save_config(data)


def use_profile(name):
    """Raises KeyError when there is no such profile: the caller says so in words."""
    data = load_config()
    if name not in data["profiles"]:
        raise KeyError(name)
    data["current"] = name
    save_config(data)


def remove_profile(name):
    """The entry, its tokens and its cached index go. The current profile becomes none when it was this one, never
    another one by guess."""
    data = load_config()
    data["profiles"].pop(name, None)
    if data["current"] == name:
        data["current"] = None
    save_config(data)
    clear_tokens(name)
    clear_browser(name)
    try:
        (cache_dir() / f"{name}.json").unlink()
    except OSError:
        pass


# ---- tokens/<bd>.browser.json: this device, trusted for 30 days -----------------------------------------------------
# The browser_token a sign-in with --trust answered: sent as `browser` on the next sign-in, it skips the second factor.
# Kept apart from the tokens, so a logout (which drops them) leaves the trust; `hearth-cli 2fa forget` on the server side
# ends it, and so does its expiry.

def browser_path(name):
    return config_dir() / "tokens" / f"{name}.browser.json"


def load_browser(name):
    """The trusted-device token of the profile, or None (none, or past its day)."""
    try:
        with open(browser_path(name)) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not data.get("token"):
        return None
    until = data.get("expires_at")
    if isinstance(until, str):
        try:
            if time.mktime(time.strptime(until, "%Y-%m-%dT%H:%M:%SZ")) - time.timezone < time.time():
                return None
        except (ValueError, OverflowError):
            pass
    return data["token"]


def save_browser(name, token, expires_at=None):
    _write_private(browser_path(name), json.dumps({"token": token, "expires_at": expires_at}, indent=2) + "\n")


def clear_browser(name):
    try:
        browser_path(name).unlink()
    except OSError:
        pass


# ---- tokens/<bd>.json ----------------------------------------------------------------------------------------------

def tokens_path(name):
    return config_dir() / "tokens" / f"{name}.json"


def load_tokens(name):
    """The profile's tokens as a dict, or None when it is not signed in."""
    path = tokens_path(name)
    if not path.exists():
        return None
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and data.get("token") else None


def save_tokens(name, data):
    _write_private(tokens_path(name), json.dumps(data, indent=2) + "\n")


def clear_tokens(name):
    try:
        tokens_path(name).unlink()
    except OSError:
        pass


# ---- the ability index cache -----------------------------------------------------------------------------------------

INDEX_MAX_AGE = 86400   # a day: the tree follows a new hearthd within that, and `hearth-cli update` at once; a hearth-cli
                        # of another version than the one that fetched the cache fetches it again at once (index_stale)


def load_index(name):
    """The cached index of the realm, {"version", "abilities", ...}, or None."""
    if not name:
        return None
    path = cache_dir() / f"{name}.json"
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    return data.get("index") if isinstance(data, dict) and isinstance(data.get("index"), dict) else None


def index_age(name):
    """Seconds since the cached index was fetched; None when there is none."""
    path = cache_dir() / f"{name}.json"
    try:
        with open(path) as f:
            data = json.load(f)
        return max(0, time.time() - float(data["fetched_at"]))
    except (OSError, ValueError, KeyError, TypeError):
        return None


def index_cli_version(name):
    """The hearth-cli version that fetched the cached index; None when there is none or the cache is from before it was
    recorded."""
    path = cache_dir() / f"{name}.json"
    try:
        with open(path) as f:
            data = json.load(f)
        v = data.get("cli_version")
        return v if isinstance(v, str) else None
    except (OSError, ValueError, AttributeError):
        return None


def index_stale(name, cli_version, max_age=None):
    """Should the cached index be fetched again: there is none, it is older than max_age (INDEX_MAX_AGE), or another
    hearth-cli fetched it -- a new hearth-cli comes with a new hearthd, so its commands should show at once, not a day later."""
    age = index_age(name)
    if age is None or age > (INDEX_MAX_AGE if max_age is None else max_age):
        return True
    return index_cli_version(name) != cli_version


def save_index(name, index, cli_version=None):
    """The index, when it was fetched and by which hearth-cli (this one unless named)."""
    from . import __version__
    path = cache_dir() / f"{name}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    entry = {"fetched_at": time.time(), "index": index, "cli_version": __version__ if cli_version is None else cli_version}
    with open(tmp, "w") as f:
        json.dump(entry, f)
    os.replace(tmp, path)
