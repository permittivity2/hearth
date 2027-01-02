package Hearth::API::Abilities;
use v5.36;
use Carp ();
use JSON::PP ();

# The contract of the API: every ability's record -- id, title, method, path, who, scope, summary, description,
# parameters, example body and answer, status, notes -- in the order the reference shows them, with no code attached.
# Hearth::API::Auth, ::Account, ::Mail, ::Drive, ::Notes, ::Calendar, ::Contacts, ::Search, ::Chat, ::Devices, ::AppPasswords and ::Admin register the routes from these records
# at the API daemon's startup (Hearth::API::App's ability(), the one way a route is added), each binding the handler
# named after the id: the ability `block-address` runs Hearth::API::Account::block_address. The login daemon loads this
# module too, with no API running, for the account page's API section (docs/login.md): the abilities an account may
# use, each with its page from Hearth::API::Reference. Nothing here touches a database.
#
#   Hearth::API::Abilities::all()                 every record, in order: auth, account, mail, drive, notes, calendar, contacts, search, billing, chat, devices, admin
#   Hearth::API::Abilities::auth|account|mail|drive|notes|calendar|contacts|search|billing|chat|devices|admin()  one module's records
#   Hearth::API::Abilities::visible(@roles)       the records an account with these roles may use: every one for an
#                                                 administrator, the user ones (who anyone | signed-in) for everyone else
#   Hearth::API::Abilities::is_admin(@roles)      does the list hold the admin role
#   Hearth::API::Abilities::handler_of($class, $id)   the code ref $class::<id with _ for -> (dies when the module has none)
#   Hearth::API::Abilities::apt_source($cfg)      the apt source line hearth-cli installs from (below)
#
# A record's fields are Hearth::API::App's (the comment over ability() there): who is anyone, signed-in or admin;
# an admin ability runs on the one-hour admin token (POST /api/v1/auth/admin-token) of an account holding the admin
# role; a path placeholder is :name, or #name for a segment that may hold a dot (an address). A body parameter of
# `type => 'file'` is a multipart part carrying a file (an upload, an attachment): the index and reference.json say so,
# the MCP tool leaves it out (a tool carries no bytes) and hearth-cli takes it as a local path. The examples name
# you@example.com and nothing that looks like a token: t/63 holds the rules. A record whose generated examples would
# mislead (a multipart upload, a download of bytes) carries its own `curl` and `perl` text ($b stands for the API's
# base) and `body_type` names a body that is not JSON (Hearth::API::Reference).
#
# The apt source. The account page and getting-started say how to install hearth-cli: `sudo apt install hearth-cli`
# from the realm's apt repository, the same one hearthd comes from. features.api.apt_source names its line
# ("deb [signed-by=/etc/apt/keyrings/<name>.asc] https://<where>/apt unstable main") and features.api.apt_key_url where
# the key the line names is published; without apt_source the line is read from this node's own apt sources: the
# entry whose package list carries hearthd, else the first entry that is not the distribution's own archive.

my @AUTH = (
    {
        id => 'sign-in', title => 'Sign in', method => 'POST', path => '/auth/login', who => 'anyone',
        summary => 'Get a token for the account with its email and password.',
        description => 'Makes a session for the account, like the sign-in page, and answers an access token with a refresh token. '
                     . 'Send the access token as `Authorization: Bearer <token>` on every call; it lives `expires_in` seconds (a day by default), '
                     . 'the refresh token as long as the session. The token has the scope `write`, an administrator\'s too: the admin abilities take the one-hour admin token from admin-token, minted with a code from the authenticator app. '
                     . 'The standard form works too, with no body: `Authorization: Basic base64(email:password)`, what `curl -sS -u you@example.com -X POST` sends after '
                     . 'asking for the password (nothing on the command line or in the shell\'s history) and `curl -n` reads from a `~/.netrc` of mode 0600; when both are sent '
                     . 'the header wins. Basic is base64, not secrecy: TLS protects it, as it protects the body.',
        params => [ { name => 'email', in => 'body', required => 1, about => 'The address of the account (or both in the Basic header, with no body).', example => 'you@example.com' },
                    { name => 'password', in => 'body', required => 1, about => 'Its password.', example => '...' },
                    { name => 'browser', in => 'body', required => 0, about => 'The `browser_token` a sign-in with `trust: true` answered (sign-in-second-factor): this device is trusted and the second factor is not asked.', example => '...' },
                    { name => 'device', in => 'body', required => 0, about => 'Optional: this device, as it names itself -- {uuid (made by the device, kept by it), name, kind: cli, android, ios, web or other}. The session and its tokens then belong to the device (devices, device-remove); the answer adds `device`. A device that cannot be made (the account has 100) adds `device_error` and the sign-in goes on without one.', example => { uuid => '3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d', name => 'Pixel 9', kind => 'android' } } ],
        response => '{"token": "...", "refresh_token": "...", "expires_in": 86400, "token_type": "Bearer", "account_id": 12, "email": "you@example.com", "roles": ["user"], "scope": "write"}',
        notes => [ 'An account with a second factor (an authenticator app, or a code by mail) on a device that is not trusted answers 403 `{"error": "needs a second factor", "how": "/auth/login/second-factor", "attempt": "...", "methods": ["totp"], "expires_in": 600}` instead of a token: finish with sign-in-second-factor.',
                   'An account that must have a second factor (an administrator on a realm that asks its administrators for one -- the default -- or an account an operator marked with `hearth account 2fa require`) and has none yet gets its token with a word beside it while the grace runs: `"second_factor": {"required": true, "enrolled": [], "grace_ends_at": "2027-01-01T10:00:00Z", "days_left": 6}` (features.login.second_factor_grace_days, 7 by default). Once the grace has run the sign-in answers 403 `{"error": "set up a second factor first", "how": "https://account.example.com/#security", "grace_ended_at": "2027-01-01T10:00:00Z"}` and mints nothing: the factor is set up on the account page, in a browser.',
                   'An unknown address answers 401, the same as a wrong password.',
                   'An Authorization header that is not Basic base64(email:password) answers 400. This is the one ability that reads Basic: every other reads a bearer token and nothing else, and answers a Basic header with the usual 401.',
                   'Ten failed sign-ins in fifteen minutes from one client address (features.login.max_failures), or fifty for one account from every client together (features.login.max_failures_account), answer 429 with `Retry-After: 900` until the window passes. A trusted device\'s `browser` token of that very account goes past the account\'s count, never past the client\'s.',
                   'The sign-in shows in the account page\'s sessions list as one made through the API, with the client address and user agent.' ],
    },
    {
        id => 'refresh-token', title => 'Refresh the token', method => 'POST', path => '/auth/refresh', who => 'anyone',
        summary => 'Trade a refresh token for a new access token and refresh token.',
        description => 'The refresh token is spent and a new pair minted, in one step. A client that lost the answer (the connection dropped) may '
                     . 'present the same refresh token again within five minutes and gets a working pair, flagged `recovered`; a token that was '
                     . 'signed out, or whose successor was already used, answers 401 and the client signs in again.',
        params => [ { name => 'refresh_token', in => 'body', required => 1, about => 'The refresh token from sign-in or the last refresh.', example => '...' } ],
        response => '{"token": "...", "refresh_token": "...", "expires_in": 86400, "token_type": "Bearer", "recovered": false}',
        notes => [ 'The new pair keeps the scope of the one it replaces.' ],
    },
    {
        id => 'sign-out', title => 'Sign out', method => 'POST', path => '/auth/logout', who => 'signed-in', scope => 'read',
        summary => 'End the token\'s session: this token, its refresh token and every other token of the session stop working.',
        description => 'What the sign-in page\'s sign-out does for the session the token belongs to. A personal token has no session: it is revoked instead (revoke-token), and this answers 400.',
        response => '{"ok": true}',
        notes => [ 'Any token of the session may sign it out, whatever its scope.' ],
    },
    {
        id => 'check-token', title => 'Check the token', method => 'GET', path => '/auth/introspect', who => 'signed-in', scope => 'read',
        summary => 'What the token in the Authorization header is: whose, what kind, what scope, until when.',
        description => 'The account behind the token with the token\'s own facts: `kind` is `session` (a sign-in token), `personal`, or `admin` (the one-hour token from admin-token); `name` the personal token\'s name; `expires_at` when the token itself expires -- for an admin token, when the hour is up.',
        response => '{"active": true, "account_id": 12, "email": "you@example.com", "display_name": "You", "roles": ["user"], "scope": "write", "kind": "session", "expires_at": "2026-12-25T10:00:00Z", "name": null}',
        notes => [ 'A token that is not valid any more never gets here: the guard answers 401 `{"error": "not signed in"}`.' ],
    },
    {
        id => 'change-password', title => 'Change the password', method => 'POST', path => '/auth/password', who => 'signed-in', scope => 'write',
        summary => 'Set a new password; the current one is required.',
        description => 'As on the account page: the current password must be right, the new one at least ten characters, and every other session of the account ends (its tokens with it). The token used here keeps working. '
                     . 'With `revoke_all: true` every personal API token, connected app (its tokens and refresh tokens: the phone apps sign in again) and trusted browser goes too, as a forgot-password reset does, and the answer says how many of each in `revoked`.',
        params => [ { name => 'current', in => 'body', required => 1, about => 'The password as it is.', example => '...' },
                    { name => 'new', in => 'body', required => 1, about => 'The new password, ten characters or more.', example => '...' },
                    { name => 'revoke_all', in => 'body', required => 0, about => 'true: also revoke every personal token, disconnect every app and forget every trusted browser (off by default).', example => 'false' } ],
        response => '{"ok": true, "other_sessions_ended": 2}',
        notes => [ 'A wrong current password answers 403 `{"error": "the current password is not right"}`.',
                   'With a personal token there is no session of its own to keep: every session ends (and with revoke_all the token itself is revoked).',
                   'With revoke_all the answer carries `"revoked": {"sessions": 2, "tokens": 1, "apps": 1, "browsers": 0}` beside other_sessions_ended.',
                   'Without revoke_all the personal tokens and app passwords made in the last 24 hours go too (the time someone else with the password could have made one); the answer says how many in `"revoked_recent": {"hours": 24, "tokens": 0, "app_passwords": 0}`. Mail programs signed in with the old password are disconnected within a minute.' ],
    },
    {
        id => 'list-sessions', title => 'List the sessions', method => 'GET', path => '/auth/sessions', who => 'signed-in', scope => 'read',
        summary => 'Where the account is signed in: every live session, the API\'s and the browsers\'.',
        description => 'Newest activity first. `id` is the handle end-session takes; `via` is `api` for a session the API made, null for a browser\'s; `current` marks the session the token used here belongs to.',
        response => '{"items": [{"id": "3f9a1c2b7d4e", "created_at": "2026-12-24T09:00:00Z", "last_seen_at": "2026-12-24T09:30:00Z", "expires_at": "2027-01-23T09:00:00Z", "client": "203.0.113.9", "user_agent": "curl/8.5.0", "via": "api", "current": true}], "total": 1}',
    },
    {
        id => 'end-session', title => 'End a session', method => 'DELETE', path => '/auth/sessions/:id', who => 'signed-in', scope => 'write',
        summary => 'Sign one session out, by its id from the list.',
        description => 'The session and every token of it stop working. Ending the current session is allowed; the token used here then answers 401.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The session\'s id from list-sessions.', example => '3f9a1c2b7d4e' } ],
        response => '{"ok": true, "current": false}',
        notes => [ 'A session that is not the account\'s, or is gone already, answers 404.' ],
    },
    {
        id => 'sign-out-other-sessions', title => 'Sign out the other sessions', method => 'DELETE', path => '/auth/sessions', who => 'signed-in', scope => 'write',
        summary => 'End every session of the account but the one this token belongs to.',
        description => 'The account page\'s "sign out everywhere else". With a personal token (no session of its own) every session ends.',
        response => '{"ok": true, "ended": 2}',
    },
    {
        id => 'list-tokens', title => 'List the personal tokens', method => 'GET', path => '/auth/tokens', who => 'signed-in', scope => 'read',
        summary => 'The account\'s personal tokens: name, scope, when made, last used, until when -- never the tokens themselves.',
        description => 'Newest first. `id` is the handle revoke-token takes; `current` marks the token used for this call when it is one of them. The account page lists the same.',
        response => '{"items": [{"id": "9c1d2e3f4a5b", "name": "laptop script", "scope": "write", "created_at": "2026-12-01T10:00:00Z", "last_used_at": "2026-12-24T08:00:00Z", "expires_at": "2027-12-01T10:00:00Z", "current": false}], "total": 1}',
    },
    {
        id => 'create-token', title => 'Make a personal token', method => 'POST', path => '/auth/tokens', who => 'signed-in', scope => 'write', status => 201,
        summary => 'A token of its own for a script or an app: named, scoped, with a life of its own, shown once.',
        description => 'A personal token has no session: it keeps working after the person signs out, until it expires or is revoked (here, or on the account page). '
                     . 'Scope `read` may only read, `write` (the default) reads and writes. There is no personal token for the admin abilities: those run on the one-hour admin token from admin-token, '
                     . 'minted with a code from the authenticator app each time, never on a token that outlives sign-ins. A token cannot make one of a scope above its own.',
        params => [ { name => 'name', in => 'body', required => 1, about => 'What holds it, in a few words (up to 64 characters).', example => 'laptop script' },
                    { name => 'scope', in => 'body', required => 0, about => 'read or write; write when left out.', example => 'write' },
                    { name => 'expires_days', in => 'body', required => 0, about => 'Its life in days, 1 to 3650; 365 when left out.', example => 90 },
                    { name => 'current_password', in => 'body', required => 0, about => 'The account\'s current password, when it has no second factor: a token that outlives sign-ins is not minted on a session alone (400 without it, 403 when wrong). Asked for at the prompt by hearth-cli (--current-password).', example => '...' } ],
        response => '{"token": "...", "id": "9c1d2e3f4a5b", "name": "laptop script", "scope": "write", "expires_at": "2027-03-24T10:00:00Z"}',
        notes => [ 'Keep the token in a file of its own, mode 0600: it is not shown again.',
                   'Asking for scope `admin` answers 400 `{"error": "admin abilities run on a one-hour admin token from /auth/admin-token, never on a personal token"}`.',
                   'The token belongs to the device the calling token belongs to (the sign-in\'s `device`, or device-register): removing that device revokes it too.' ],
    },
    {
        id => 'revoke-token', title => 'Revoke a personal token', method => 'DELETE', path => '/auth/tokens/:id', who => 'signed-in', scope => 'write',
        summary => 'The token stops working now.',
        description => 'By its id from the list. Revoking the token used for this call is allowed; it then answers 401.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The token\'s id from list-tokens.', example => '9c1d2e3f4a5b' } ],
        response => '{"ok": true}',
        notes => [ 'A token that is not the account\'s, or is gone already, answers 404.' ],
    },
    {
        id => 'list-apps', title => 'List the connected apps', method => 'GET', path => '/auth/apps', who => 'signed-in', scope => 'read',
        summary => 'The apps and AI clients you allowed into your account on a consent page (OAuth): name, what they may do, since when, last used.',
        description => 'What the account page\'s "Connected apps" shows. An app is a client that registered itself with the login service and that you allowed on its consent page '
                     . '(docs/api.md "Apps and AI clients"); it acts as you within the scopes you allowed -- `read`, `write`, and `offline_access` for staying connected -- until you '
                     . 'disconnect it (revoke-app). `tokens` counts its live tokens; `client_id` is the handle revoke-app takes. An app\'s own token may not call this: the auth '
                     . 'abilities are the person\'s.',
        response => '{"items": [{"client_id": "app_k3m9x2q7w1v5n8b4c6z0a2s4", "name": "Claude", "client_uri": "https://claude.ai", "scope": "read write offline_access", "granted_at": "2026-12-25T15:00:00Z", "last_used_at": "2026-12-25T15:20:00Z", "tokens": 2}], "total": 1}',
    },
    {
        id => 'revoke-app', title => 'Disconnect an app', method => 'DELETE', path => '/auth/apps/:client_id', who => 'signed-in', scope => 'write',
        summary => 'The app\'s consent and every token of its for your account go; it asks again the next time it wants in.',
        description => 'The account page\'s Disconnect button. The app is not removed from the realm (an administrator does that with delete-oauth-client); only its way into your account is.',
        params => [ { name => 'client_id', in => 'path', required => 1, about => 'The app\'s client id from list-apps.', example => 'app_k3m9x2q7w1v5n8b4c6z0a2s4' } ],
        response => '{"ok": true}',
        notes => [ 'An app you never allowed answers 404.' ],
    },
    {
        id => 'accept-invitation', title => 'Accept an invitation', method => 'POST', path => '/auth/accept-invitation', who => 'anyone',
        summary => 'Set the first password of an invited account with the token from its invitation link.',
        description => 'The invitation link an administrator sent reads login.<base_domain>/reset/<token>; its token is what goes here, with the password to set (ten characters or more). '
                     . 'The link is spent, every session of the account ends, and the account signs in with the new password. A password-reset link\'s token works the same way, and takes everything signed in with it: '
                     . 'every session, personal API token, connected app (the phone apps sign in again) and trusted browser; `revoked` says how many of each.',
        params => [ { name => 'token', in => 'body', required => 1, about => 'The token from the link.', example => '...' },
                    { name => 'password', in => 'body', required => 1, about => 'The password to set, ten characters or more.', example => '...' } ],
        response => '{"ok": true, "email": "you@example.com", "revoked": {"sessions": 1, "tokens": 0, "apps": 1, "browsers": 0}}',
        notes => [ 'A token that was spent, has expired or is unknown answers 410 `{"error": "this link is not valid any more"}`, so does one of an account that is not active.' ],
    },
    # the second factor at the sign-in (docs/login.md "The second factor"): the attempt the sign-in answered with, and what settles it
    {
        id => 'sign-in-second-factor', title => 'Finish a sign-in with the second factor', method => 'POST', path => '/auth/login/second-factor', who => 'anyone',
        summary => 'The second step of a sign-in that answered 403 "needs a second factor": a code, a mailed code, or the mail\'s approval, then the token.',
        description => 'When the account has a second factor and the client is not a trusted device, sign-in answers 403 `{"error": "needs a second factor", "how": "/auth/login/second-factor", "attempt": "...", "methods": ["totp", "mail"], "mail_to": "a***@example.net", "expires_in": 600}` '
                     . 'instead of a token. Send the `attempt` here with `code` (the authenticator app\'s six digits, or the ten digits of a mailed code), `recovery_code`, or `send: "mail"` to have a code and an approve link mailed to the recovery address (202, three an hour); '
                     . 'with `attempt` alone the call answers 202 while the mail\'s Approve button has not been pressed and the token once it has (poll every few seconds). The answer is the sign-in\'s: the token pair, the account, the scope. '
                     . '`trust: true` adds `browser_token`, good for 30 days: sent as `browser` on the next sign-in, it skips the factor (the account page lists it under Trusted browsers, with Forget). The attempt lives ten minutes.',
        params => [ { name => 'attempt', in => 'body', required => 1, about => 'The attempt the sign-in answered with.', example => '...' },
                    { name => 'code', in => 'body', required => 0, about => 'The authenticator app\'s six digits, or the ten digits of the mailed code.', example => '492039' },
                    { name => 'recovery_code', in => 'body', required => 0, about => 'One of the recovery codes instead, used once.', example => 'K7PQ2-XM4HC' },
                    { name => 'send', in => 'body', required => 0, about => '`mail`: mail a code and an approve link to the recovery address, then poll or send the code.', example => 'mail' },
                    { name => 'trust', in => 'body', required => 0, about => 'true: trust this device for 30 days (the answer carries `browser_token`).', example => JSON::PP::true },
                    { name => 'device', in => 'body', required => 0, about => 'Optional: this device (the first step does not keep it: send it here), as it names itself -- {uuid (made by the device, kept by it), name, kind: cli, android, ios, web or other}. The session and its tokens then belong to the device (devices, device-remove); the answer adds `device`. A device that cannot be made (the account has 100) adds `device_error` and the sign-in goes on without one.', example => { uuid => '3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d', name => 'Pixel 9', kind => 'android' } } ],
        response => '{"token": "...", "refresh_token": "...", "expires_in": 86400, "token_type": "Bearer", "account_id": 12, "email": "you@example.com", "roles": ["user"], "scope": "write", "browser_token": "...", "browser_expires_at": "2027-01-24T10:00:00Z"}',
        notes => [ 'A code was mailed: 202 `{"sent": true, "to": "a***@example.net", "expires_in": 600}`; waiting for the mail\'s approval: 202 `{"waiting": true, "status": "sent", "expires_in": 540}`.',
                   'A wrong code answers 401 `{"error": "that code is not right"}` (five wrong in ten minutes: 429 with `Retry-After: 600`); an attempt that is spent, refused from the mail, or older than ten minutes answers 410 `{"error": "this sign-in attempt is over: sign in again"}`.',
                   'The approve link in the mail lands on a page with an Approve and a "This wasn\'t me" button; opening it alone does nothing, and the device that opens it is not signed in by it.' ],
    },
    # the second factor and the admin step-up (docs/login.md "The second factor"; docs/api.md "Tokens")
    {
        id => 'admin-token', title => 'Get the one-hour admin token', method => 'POST', path => '/auth/admin-token', who => 'signed-in', scope => 'write',
        summary => 'Step up: a code from the authenticator app, a mailed code (or a recovery code) with a sign-in token of an administrator buys an admin token for an hour.',
        description => 'Every admin ability takes this token and no other: not an administrator\'s sign-in token (a day on a password alone), never a personal token. '
                     . 'Send a sign-in token of an account with the admin role and the six-digit code the authenticator app shows now (or one of the recovery codes, spent by this), or -- with the mail factor on -- '
                     . '`send: "mail"` first (202: a ten-digit code and an approve link go to the recovery address) and then the code, or an empty body once the mail\'s Approve button was pressed (GET /auth/second-factor says `challenge.status`); '
                     . 'the answer is a token of scope `admin`, kind `admin`, bound to the same session, good for `expires_in` seconds (the realm\'s second-factor lifetime: an hour unless an administrator changed it, see second-factor-lifetime) -- then step up again, there is no refresh. '
                     . 'The step-up is audited (`admin.step_up`), and the account page shows the last ones.',
        params => [ { name => 'code', in => 'body', required => 0, about => 'The six digits the authenticator app shows now, or the ten of a mailed code.', example => '492039' },
                    { name => 'recovery_code', in => 'body', required => 0, about => 'One of the recovery codes instead, used once.', example => 'K7PQ2-XM4HC' },
                    { name => 'send', in => 'body', required => 0, about => '`mail`: mail a code and an approve link to the recovery address (the mail factor must be on).', example => 'mail' } ],
        response => '{"token": "...", "expires_in": 3600, "expires_at": "2026-12-24T11:00:00Z", "scope": "admin", "token_type": "Bearer"}',
        notes => [ 'Without an enrolled factor: 403 `{"error": "an administrator needs a second factor: enrol one on the account page (or POST /auth/second-factor/totp)", "how": "/auth/second-factor"}`.',
                   'A wrong code answers 401 `{"error": "that code is not right"}`; after five wrong codes in ten minutes the account answers 429 with `Retry-After: 600` until they age out.',
                   '`send: "mail"` answers 202 `{"sent": true, "to": "a***@example.net", "expires_in": 600}`; an empty body before the approval answers 400.',
                   'An account without the admin role answers 403 `{"error": "needs the admin role"}`; a personal token answers 400: the step-up starts from a sign-in.',
                   'A realm with `features.login.admin_second_factor: false` mints the token on the sign-in token alone, no code asked.' ],
    },
    {
        id => 'second-factor', title => 'Show my second factor', method => 'GET', path => '/auth/second-factor', who => 'signed-in', scope => 'write',
        summary => 'Whether this account needs a second factor, what is enrolled, the recovery address and its confirmation, a mailed code on its way, the trusted browsers.',
        description => '`required` is true for an administrator on a realm that asks admins for the factor (the default), or for an account an operator requires one of. `enrolled` lists the confirmed factors '
                     . '(`totp`: an authenticator app; `mail`: a code mailed to the recovery address, `mail_to` says where, masked); `pending` says an app enrolment was started and awaits its first code; `recovery_email` and `recovery_email_confirmed` '
                     . 'say whether a mail factor could be turned on; `challenge` is the mailed code of this session when one is out (`status` sent, approved, refused or expired, `expires_in`); `trusted_browsers` counts the devices that skip the factor at sign-in. '
                     . '`required_since` says when the account was told it must have a factor (the admin role granted, an operator\'s mark, or the upgrade that brought the rule), and `grace_ends_at` -- while nothing is enrolled -- when its grace to enrol ends or ended (features.login.second_factor_grace_days, 7): after that a sign-in without a factor may do nothing but set one up, and this API answers it 403.',
        response => '{"required": true, "enrolled": ["totp", "mail"], "required_since": "2026-12-25T10:00:00Z", "grace_ends_at": null, "mail_to": "a***@example.net", "pending": false, "recovery_codes_left": 10, "recovery_email": "a***@example.net", "recovery_email_confirmed": true, "challenge": null, "trusted_browsers": 1}',
    },
    {
        id => 'enable-mail-factor', title => 'Turn the code by mail on', method => 'POST', path => '/auth/second-factor/mail', who => 'signed-in', scope => 'write',
        summary => 'A one-time code mailed to the confirmed recovery address becomes a second factor, alone or beside the authenticator app.',
        description => 'The recovery address must be set (set-account), confirmed by the link mailed to it (confirm-recovery-address), and outside this realm\'s own domains: a mailbox the password opens cannot be the second factor. '
                     . 'From then on a sign-in from an untrusted device may ask for a code mailed there (sign-in-second-factor), and so may the admin step-up (admin-token). A notice goes to the account\'s own mailbox.',
        response => '{"enrolled": true, "to": "a***@example.net"}',
        notes => [ 'No recovery address, one not confirmed yet, or one inside the realm answers 400 with the reason in words.' ],
    },
    {
        id => 'remove-mail-factor', title => 'Turn the code by mail off', method => 'DELETE', path => '/auth/second-factor/mail', who => 'signed-in', scope => 'write',
        summary => 'The mailed code stops counting: with the admin token, or with a current code of any kind.',
        description => 'Send the one-hour admin token, or a sign-in token with `code` (the app\'s six digits, or the ten of a code mailed for this session by send-mail-code) or `recovery_code` in the body. The authenticator app, if enrolled, stays.',
        params => [ { name => 'code', in => 'body', required => 0, about => 'The app\'s six digits or a mailed code\'s ten (not needed with the admin token).', example => '492039' },
                    { name => 'recovery_code', in => 'body', required => 0, about => 'A recovery code instead.', example => 'K7PQ2-XM4HC' } ],
        response => '{"enrolled": false}',
        notes => [ 'The mail factor not on answers 404; a wrong code 401; the throttle of the step-up applies.' ],
    },
    {
        id => 'send-mail-code', title => 'Mail me a code', method => 'POST', path => '/auth/second-factor/mail/send', who => 'signed-in', scope => 'write', status => 202,
        summary => 'A ten-digit code and an approve link go to the recovery address, for this session: to turn a factor off, make new recovery codes, or step up.',
        description => 'The code works for ten minutes, once, as `code` on admin-token, remove-totp, remove-mail-factor and new-recovery-codes with this session\'s token; the mail\'s Approve button approves the session\'s challenge instead '
                     . '(GET /auth/second-factor shows `challenge.status`). Three mails an hour per account. A personal or an app\'s token has no session and cannot ask.',
        response => '{"sent": true, "to": "a***@example.net", "expires_in": 600}',
        notes => [ 'The mail factor not on answers 404; the fourth mail in an hour 429 with `Retry-After`.' ],
    },
    {
        id => 'new-recovery-codes', title => 'Make new recovery codes', method => 'POST', path => '/auth/second-factor/recovery-codes', who => 'signed-in', scope => 'write',
        summary => 'Ten fresh recovery codes for the authenticator app, shown once; the earlier ones are void.',
        description => 'With the one-hour admin token, or with a current code (`code`: the app\'s six digits or a mailed code\'s ten; or `recovery_code`, spent by this). Keep them where you keep passwords.',
        params => [ { name => 'code', in => 'body', required => 0, about => 'The app\'s six digits or a mailed code\'s ten (not needed with the admin token).', example => '492039' },
                    { name => 'recovery_code', in => 'body', required => 0, about => 'A recovery code instead.', example => 'K7PQ2-XM4HC' } ],
        response => '{"recovery_codes": ["K7PQ2-XM4HC", "..."]}',
        notes => [ 'No confirmed authenticator app answers 400: the codes belong to one.' ],
    },
    {
        id => 'confirm-recovery-address', title => 'Confirm the recovery address', method => 'POST', path => '/auth/recovery-address/confirm', who => 'signed-in', scope => 'write', status => 202,
        summary => 'Mail the recovery address its confirmation link; once its button is pressed the address may become the second factor.',
        description => 'The link lands on a page with one Confirm button and works once, for a day. The account page\'s Recovery address block does the same when an address is saved there.',
        response => '{"sent": true, "to": "a***@example.net"}',
        notes => [ 'No recovery address answers 400; one confirmed already answers 200 `{"confirmed": true}`.' ],
    },
    {
        id => 'list-browsers', title => 'List the trusted browsers', method => 'GET', path => '/auth/browsers', who => 'signed-in', scope => 'read',
        summary => 'The browsers and devices that skip the second factor at sign-in for 30 days: name, where from, trusted since, last seen, until when.',
        description => 'What the account page\'s Security block lists. `id` is the handle forget-browser takes; `current` marks the device this call came from when it is one of them (hearth-cli sends its token as `browser` at sign-in). The admin step-up never skips the factor.',
        response => '{"items": [{"id": "7a1c2e3f4b5d", "name": "Firefox on Linux", "client": "203.0.113.9", "created_at": "2026-12-25T10:00:00Z", "last_seen_at": "2026-12-25T18:00:00Z", "expires_at": "2027-01-24T10:00:00Z", "current": false}], "total": 1}',
    },
    {
        id => 'forget-browser', title => 'Forget a trusted browser', method => 'DELETE', path => '/auth/browsers/:id', who => 'signed-in', scope => 'write',
        summary => 'The browser asks for the second factor at its next sign-in.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The browser\'s id from list-browsers.', example => '7a1c2e3f4b5d' } ],
        response => '{"ok": true}',
        notes => [ 'A browser that is not the account\'s, or is gone already, answers 404.' ],
    },
    {
        id => 'forget-browsers', title => 'Forget every trusted browser', method => 'DELETE', path => '/auth/browsers', who => 'signed-in', scope => 'write',
        summary => 'Every device asks for the second factor at its next sign-in.',
        response => '{"ok": true, "forgotten": 2}',
    },
    {
        id => 'enrol-totp', title => 'Enrol an authenticator app', method => 'POST', path => '/auth/second-factor/totp', who => 'signed-in', scope => 'write',
        summary => 'Start enrolling an authenticator app: the key for it, the otpauth link a QR carries, and ten recovery codes -- shown once.',
        description => 'Add the key to the app (type `secret` in, or make a QR of `otpauth` and scan it), then send the app\'s first code to confirm-totp: the factor counts only from then. '
                     . 'Keep the recovery codes where you keep passwords: each works once in place of the app. Starting again before confirming replaces the key and the codes.',
        response => '{"secret": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", "otpauth": "otpauth://totp/example.com:you@example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=example.com&algorithm=SHA1&digits=6&period=30", "recovery_codes": ["K7PQ2-XM4HC", "..."], "confirm": "/auth/second-factor/totp/confirm"}',
        notes => [ 'While a confirmed app is enrolled this answers 409: turn that one off first (remove-totp, with a current code), so a leaked token cannot swap the factor.',
                   'The key is kept sealed under the realm\'s login secret; nothing here is shown a second time.' ],
    },
    {
        id => 'confirm-totp', title => 'Confirm the authenticator app', method => 'POST', path => '/auth/second-factor/totp/confirm', who => 'signed-in', scope => 'write',
        summary => 'The first code from the app proves it has the key; the factor counts from now on.',
        params => [ { name => 'code', in => 'body', required => 1, about => 'The six digits the app shows now.', example => '492039' } ],
        response => '{"enrolled": true}',
        notes => [ 'Nothing pending answers 400; a wrong code 401 `{"error": "that code is not right"}` (the same throttle as the step-up).' ],
    },
    {
        id => 'remove-totp', title => 'Turn the authenticator app off', method => 'DELETE', path => '/auth/second-factor/totp', who => 'signed-in', scope => 'write',
        summary => 'The app and its recovery codes stop counting: with the admin token, or with a current code.',
        description => 'Send the one-hour admin token, or a sign-in or personal token with `code` (the app\'s six digits, or the ten of a code mailed for this session) or `recovery_code` in the body. The code by mail, if on, stays the second factor. An administrator on a realm that asks for the factor and has no other is sent to enrol again at the next admin ability.',
        params => [ { name => 'code', in => 'body', required => 0, about => 'The six digits the app shows now, or a mailed code\'s ten (not needed with the admin token).', example => '492039' },
                    { name => 'recovery_code', in => 'body', required => 0, about => 'A recovery code instead.', example => 'K7PQ2-XM4HC' } ],
        response => '{"enrolled": false}',
        notes => [ 'No app enrolled answers 404; a wrong code 401; the throttle of the step-up applies.' ],
    },
    # the lock (docs/login.md "Locking an account"; Hearth::Identity::Lock): the link of a notice mail, and the ways back
    {
        id => 'lock-by-link', title => 'Lock an account with a notice mail\'s link', method => 'POST', path => '/auth/lock', who => 'anyone',
        summary => 'What the Lock button of a security notice mail does: the account the link names is locked at once, no sign-in needed.',
        description => 'A security notice mail (docs/login.md "Security notices") carries login.<base_domain>/lock/<token>; its token is what goes here. The account is LOCKED: every session, personal API token, connected app and trusted browser goes now, '
                     . 'nothing can sign in to it (the page, the API, mail programs, calendar sync) and nothing is sent from it, while mail TO it still arrives. The link is spent. The account is told by mail how to unlock it.',
        params => [ { name => 'token', in => 'body', required => 1, about => 'The token from the mail\'s Lock link.', example => '...' } ],
        response => '{"locked": true, "email": "you@example.com", "said": "you@example.com is locked: nothing can sign in to it and nothing is sent from it; mail still arrives."}',
        notes => [ 'A token that was spent, has expired or is unknown answers 410. Too many tries from one client address (10 in 15 minutes, every public lock and unlock ability together): 429.' ],
    },
    {
        id => 'unlock-send-code', title => 'Ask for a code to unlock an account', method => 'POST', path => '/auth/unlock/code', who => 'anyone',
        summary => 'A locked account with a confirmed recovery address gets a ten-digit code there, to unlock itself with unlock-with-code.',
        description => 'The answer is the same whatever the address is -- an account or not, locked or not, with a recovery address or not: nothing says which. A code goes only to a locked ordinary account\'s CONFIRMED recovery address (an administrator\'s account is unlocked by another administrator or on an operator node), three an hour, 30 seconds apart; it works ten minutes, five tries.',
        params => [ { name => 'email', in => 'body', required => 1, about => 'The account\'s address.', example => 'you@example.com' } ],
        response => '{"ok": true, "said": "If you@example.com is a locked account with a confirmed recovery address, a code is on its way there."}', status => 202,
        notes => [ 'Too many tries from one client address: 429.' ],
    },
    {
        id => 'unlock-with-code', title => 'Unlock an account with the mailed code', method => 'POST', path => '/auth/unlock', who => 'anyone',
        summary => 'The address and the code unlock-send-code mailed: the account can sign in again.',
        params => [ { name => 'email', in => 'body', required => 1, about => 'The account\'s address.', example => 'you@example.com' },
                    { name => 'code', in => 'body', required => 1, type => 'code', about => 'The ten digits from the mail.', example => '1234567890' } ],
        response => '{"unlocked": true, "email": "you@example.com"}',
        notes => [ 'A wrong, spent or expired code -- or an address that is no locked account -- answers 403 with the same words. Too many tries from one client address: 429.' ],
    },
    {
        id => 'unlock-request', title => 'Ask the administrators to unlock an account', method => 'POST', path => '/auth/unlock/request', who => 'anyone',
        summary => 'A locked account asks to be let back in: by its address, or by the token of the link in its lock mail.',
        description => 'The administrators see the request (admin-unlock-requests, the admin page\'s Accounts) and approve or turn it down; the account is told by mail either way. The answer is the same whatever the address is; a second request while one is open adds nothing.',
        params => [ { name => 'email', in => 'body', required => 0, about => 'The account\'s address (or token).', example => 'you@example.com' },
                    { name => 'token', in => 'body', required => 0, about => 'The token of the lock mail\'s request link (or email).', example => '...' },
                    { name => 'note', in => 'body', required => 0, about => 'A few words for the administrators.', example => 'I locked it by mistake.' } ],
        response => '{"ok": true, "said": "If you@example.com is a locked account, the administrators have your request now."}', status => 202,
        notes => [ 'Neither email nor token: 400. Too many tries from one client address: 429.' ],
    },
);

my @ACCOUNT = (
    {
        id => 'lock-account', title => 'Lock my account', method => 'POST', path => '/account/lock', who => 'signed-in', scope => 'write',
        summary => 'Lock your own account now: everything signed in goes, nothing can sign in or send until it is unlocked; mail still arrives.',
        description => 'For the day someone else may be in. Every session (the calling one too), personal API token, connected app and trusted browser goes at once; this token stops working with the rest -- a call that still sends it hears that the account is locked and how to unlock it. '
                     . 'The way back: unlock-send-code then unlock-with-code (a code to your confirmed recovery address), or unlock-request (the administrators); an administrator\'s own account is unlocked by another administrator or with sudo hearth account unlock on an operator node. Audited, and told by mail.',
        params => [ { name => 'confirm', in => 'body', required => 1, about => 'The word LOCK, so that nobody locks an account by accident.', example => 'LOCK' },
                    { name => 'why', in => 'body', required => 0, about => 'A few words (the mail and the administrators see them).', example => 'my laptop was stolen' } ],
        response => '{"locked": true, "email": "you@example.com", "revoked": {"sessions": 2, "tokens": 1, "apps": 1, "browsers": 0}, "said": "you@example.com is locked."}',
        notes => [ 'confirm other than LOCK: 400. An app\'s token may not lock the account (403): the person does that.' ],
    },
    {
        id => 'account', title => 'Show my account', method => 'GET', path => '/account', who => 'signed-in', scope => 'read',
        summary => 'Who the token is: the account, its roles, limits and use.',
        description => 'The account the token belongs to, as the account page shows it: address, display name, roles, status, since when, the recovery address, the own domain (every address at it is the account\'s), the mailbox and drive limits and what each holds (absent for a feature the realm does not run, or one that has not counted yet), `space` -- the same as the account page\'s Your space block says it, ready to show: for `mail` and `drive` each `used_bytes`, `used_mb`, `limit_mb` (the limit that holds: the account\'s own or the realm\'s default; 0 with `unlimited: true` for none), `own_limit`, `percent` (one decimal under 10), `over`, the count of `messages` or `files`, and `counted_at` (when the use was counted: the mailbox every ten minutes, the drive live), plus the older `counted_at` of the two at the top; a used value is null until the first count, a feature the realm does not run is absent -- `drive.webdav_url` -- where a device mounts the drive folder (the webdav feature\'s address; absent when the realm has no drive) -- `app` -- the phone app\'s connect link for this address (`connect_url`, what the account page\'s QR encodes) and where to get the app (`android_url`, `github_url`; null when the realm names none; the block is absent when the realm turned the app off) -- and the token itself (kind, scope, name, expiry).',
        response => '{"account_id": 12, "email": "you@example.com", "display_name": "You", "roles": ["user"], "status": "active", "created_at": "2026-12-01T09:00:00Z", "recovery_email": null, "domain": "you.example.com", "limits": {"mail": {"limit_mb": 102400, "own_limit": false, "over": false}, "drive": {"limit_mb": 102400, "own_limit": false, "over": false}}, "usage": {"mail": {"bytes": 3145728, "messages": 12, "counted_ago": 60}, "drive": {"bytes": 1048576, "files": 3, "counted_ago": 0}}, "space": {"mail": {"used_bytes": 3145728, "used_mb": 3, "limit_mb": 102400, "unlimited": false, "own_limit": false, "percent": 0, "over": false, "messages": 12, "counted_at": "2026-12-24T08:59:00Z"}, "drive": {"used_bytes": 1048576, "used_mb": 1, "limit_mb": 102400, "unlimited": false, "own_limit": false, "percent": 0, "over": false, "files": 3, "counted_at": "2026-12-24T09:00:00Z"}, "counted_at": "2026-12-24T08:59:00Z"}, "drive": {"webdav_url": "https://webdav.example.com/"}, "app": {"connect_url": "https://account.example.com/app/connect?u=you%40example.com", "android_url": null, "github_url": "https://github.com/permittivity2/hearth-android"}, "token": {"kind": "session", "scope": "write", "name": null, "expires_at": "2026-12-25T09:00:00Z"}}',
    },
    {
        id => 'set-account', title => 'Change my account', method => 'PATCH', path => '/account', who => 'signed-in', scope => 'write',
        summary => 'Set the display name or the recovery address.',
        description => 'A key given is set, one left out is kept; null or an empty string clears it. The recovery address is another address of yours that a forgotten-password link may go to instead of the mailbox you may be locked out of; it cannot be the account\'s own address.',
        params => [ { name => 'display_name', in => 'body', about => 'The name shown beside the address, up to 100 characters.', example => 'You' },
                    { name => 'recovery_email', in => 'body', about => 'Another address of yours, or null to clear it. A new address gets its confirmation link mailed at once; with a second factor enrolled the change needs `code` or `recovery_code`, without one the account\'s current secret (the field below). A forgot-link goes to the address only once it is confirmed, and confirmed for 7 days (or the account has a second factor); clearing it needs nothing.', example => 'me@example.com' },
                    { name => 'code', in => 'body', required => 0, about => 'With a second factor enrolled: the app\'s six digits or a mailed code\'s ten (not needed with the admin token).', example => '492039' },
                    { name => 'recovery_code', in => 'body', required => 0, about => 'A recovery code instead.', example => 'K7PQ2-XM4HC' },
                    { name => 'current_password', in => 'body', required => 0, about => 'Without a second factor: the account\'s current password, needed to set a new recovery address (400 without it, 403 when wrong). Asked for at the prompt by hearth-cli (--current-password).', example => '...' } ],
        response => '{"account_id": 12, "email": "you@example.com", "display_name": "You", "recovery_email": "me@example.com", "recovery_email_confirmed": false, "changed": ["display_name", "recovery_email", "confirmation_mailed"]}',
    },
    {
        id => 'activity', title => 'Show my activity', method => 'GET', path => '/account/activity', who => 'signed-in', scope => 'read',
        summary => 'The account\'s audit log in words, newest first.',
        description => 'Sign-ins and failures, password and status changes, addresses blocked and unblocked, the footer switch -- what the account page and the admin\'s Activity show for this account. Pages by id: pass the last item\'s id as `before` for the older ones.',
        params => [ { name => 'limit', in => 'query', about => 'How many, 50 by default, 500 at most.', example => '50' },
                    { name => 'before', in => 'query', about => 'Only rows older than this id (the last id of the previous page).', example => '1200' } ],
        response => '{"items": [{"id": 1201, "at": "2026-12-23T10:40:12Z", "event": "login.ok", "words": "signed in", "who": "you@example.com", "client": "203.0.113.9", "details": {"client": "203.0.113.9"}}], "total": 1, "next": null}',
    },
    {
        id => 'standing', title => 'Show my standing and score', method => 'GET', path => '/account/standing', who => 'signed-in', scope => 'read',
        summary => 'Your account\'s standing (good, limited), your score, every change to it and what each band of score unlocks.',
        description => 'The score starts at 0, grows every day in good standing (a quarter point times the days in a row, at most 5 a day after 20 days) and goes down only when an account in your invite tree -- someone you invited (depth 1), or someone further down -- is limited (100, halved per level, at least 10) or banned (500, halved per level, at least 30) for abuse; at most 300 in 90 days, healing over 180 days, given back at once when that account is reinstated. Below 0 your own account becomes limited. A change names nobody: `depth` says how far down. `now` is what a change counts today. The constants are the realm\'s (identity.scs_rules).',
        response => '{"score": 52.5, "standing": "good", "standing_reason": null, "standing_at": null, "changes": [{"event_id": 40, "kind": "good-day", "day": "2026-12-26", "points": 5, "now": 5, "streak": 20, "depth": null, "words": "a day in good standing (day 20 in a row)"}], "bands": [{"from": null, "to": 0, "words": "Below 0: the account is limited"}, {"from": 0, "to": 100, "words": "5 invites"}], "invites": {"open": true, "left": 5}, "whathappened": "whathappened@example.com"}',
    },
    {
        id => 'my-domains', title => 'List my domains', method => 'GET', path => '/account/domains', who => 'signed-in', scope => 'read',
        summary => 'The domains of the realm that are yours: each with its state, whether its delegation is right and when the registration runs out.',
        description => 'An administrator assigns a whole domain to an account (mail to anything at it comes to you, through its catch-all). This lists those domains with the same fields domains-list gives an administrator: '
                     . 'the state, the glue as the public resolvers see it, the registration\'s expiry and standing, and the words. An account that owns no domain gets an empty list -- its own <local>.<base_domain> is not a domain of this list (my-addresses shows it).',
        response => '{"items": [{"domain": "example.org", "state": "active", "level": "ok", "headline": "ok", "glue": {"ok": true}, "registration": {"ok": true, "expires": "2027-12-20", "days_left": 356}}], "total": 1}',
    },
# ---- leasing domains (docs/domains.md "Leasing domains"; Hearth::Domains::Account, schema identity 028). The realm registers
# each domain at a registrar and is always its registrant; an account LEASES mail at a domain from the realm for a term. The
# routes without a domain (search, offers, requests, check) come before the ones with one: /domains/search is never a domain.
    {
        id => 'domains-mine', title => 'List the domains I lease', method => 'GET', path => '/domains', who => 'signed-in', scope => 'read',
        summary => 'Your personal domain (<local>.<base_domain>, always first, never removable) and every domain you lease from the realm: the term, when it runs out, whether it is in its grace.',
        description => 'The realm registers its domains at a registrar and is always their registrant; what an account leases is the domain\'s mail -- its catch-all and every address at it -- for a term of whole years. No registrar action, no DNS of your own, no transfer, no nameservers. '
                     . 'The first item is the account\'s personal domain (`kind` personal): every address at it is yours for as long as the account is; it can never be removed, offered, renewed or requested. Then each domain you lease (`kind` leased): its `state`, `level` and `headline` as domains-list says them, the `uuid`, whether its delegation is right (`glue.ok`), '
                     . '`lease` -- `how` you came by it (lease, offer, request, admin), `leased_at`, `term_years`, `expires_at` (null: no end -- a domain an administrator assigned), `state` (active; grace: past expires_at but held for you until `grace_until`, domains-renew keeps it; expired: back to the realm at the next sweep), `days_left`, `renewed_at`, `price_cents` (0: free for now) -- or null for a domain an administrator assigned, '
                     . '`lease_state` (the same state, active for no lease), `offer`, the open offer of the lease you made (domains-give), and `open_requests`, how many accounts ask you for it. my-domains (GET /account/domains) stays as it was.',
        response => '{"personal_domain": "you.example.com", "items": [{"domain": "you.example.com", "kind": "personal", "removable": false, "uuid": null, "state": "active", "level": "ok", "headline": "your personal domain: every address at it is yours, for as long as the account is", "glue": null, "lease": null, "lease_state": "active", "offer": null, "open_requests": 0}, {"domain": "example.org", "kind": "leased", "removable": true, "uuid": "3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c01", "state": "active", "level": "ok", "headline": "ok", "glue": {"ok": true}, "lease": {"how": "lease", "leased_at": "2026-12-30T10:00:00Z", "term_years": 1, "expires_at": "2027-12-30T10:00:00Z", "state": "active", "grace_until": "2028-01-13T10:00:00Z", "days_left": 365, "renewed_at": null, "price_cents": 0}, "lease_state": "active", "offer": null, "open_requests": 0}], "total": 2}',
        notes => [ 'A realm whose database has no tables of identity 028 yet answers 503.' ],
    },
    {
        id => 'domains-search', title => 'Search the domains I could lease', method => 'GET', path => '/domains/search', who => 'signed-in', scope => 'read',
        summary => 'The realm\'s pool of domains leased to nobody (when the realm leases them) and the ones you lease, whose names match a short regex.',
        description => 'Matches the pattern against the name of every domain in the realm\'s pool -- the domains leased to nobody, when the realm\'s setting `pool` is `unassigned` (domains-account-settings; `none`, the default, leases nothing from a pool) -- and of the ones you lease and your personal domain. Each match says its `kind` (pool, leased, personal), whether it is `available` (domains-lease takes it) or `yours`. '
                     . 'The pattern is a small, safe part of a regex so that no search can stall the server: at most 64 characters; letters, digits and `-`; `\\.` `\\-` `\\d`; `.`; classes like `[a-z0-9-]`; groups `( | )` with no quantifier after them; anchors `^ $`; and at most four quantifiers `? * + {n} {n,} {n,m}` (m up to 63) after a character or a class. No backreferences, no `(?...)`, no lazy or possessive forms. Matching stops after half a second (`truncated`). '
                     . 'Whether the realm could register a name it does not hold yet is another question: domains-check.',
        params => [ { name => 'q', in => 'query', required => 1, about => 'The pattern, any case: `^shop`, `mask(er|ed)\\.org$`, `[0-9]{3}`.', example => '^shop' } ],
        response => '{"pattern": "^shop", "pool": "unassigned", "items": [{"domain": "shopfront.example.org", "kind": "pool", "yours": false, "available": true}], "total": 1, "truncated": false}',
        notes => [ 'A pattern outside the grammar answers 400 naming what is not allowed.' ],
    },
    {
        id => 'domains-offers', title => 'List the lease offers to and from me', method => 'GET', path => '/domains/offers', who => 'signed-in', scope => 'read',
        summary => 'The leases offered to you (incoming) and the ones you offered (outgoing); open ones unless all=1.',
        description => 'Each offer: the domain, who offers its lease (`from`; null with `from_realm` true when the realm\'s administrators offer a domain leased to nobody), to whom, `state` (open, accepted, declined, withdrawn, expired, void -- void when the lease changed hands meanwhile), the giver\'s `note`, when it was made and when it runs out (14 days by default: the setting `offer_days`), `direction`, and `lease`: what is handed on -- '
                     . 'the giver\'s lease as it stands (`carried` true, its `expires_at`, `days_left`, `term_years`), or the realm\'s new term (`carried` false, `term_years`).',
        params => [ { name => 'all', in => 'query', about => '1: the ended ones too (the last 500).', example => '1' } ],
        response => '{"items": [{"offer_id": 4, "domain": "example.org", "from": "ann@example.com", "from_realm": false, "to": "you@example.com", "state": "open", "note": "yours if you want it", "created_at": "2026-12-30T10:00:00Z", "expires_at": "2027-01-13T10:00:00Z", "ended_at": null, "lease": {"carried": true, "expires_at": "2027-12-30T10:00:00Z", "days_left": 365, "term_years": 1}, "direction": "incoming"}], "total": 1}',
    },
    {
        id => 'domains-requests', title => 'List the lease requests to and from me', method => 'GET', path => '/domains/requests', who => 'signed-in', scope => 'read',
        summary => 'Your requests for leases (outgoing) and the requests for leases you hold (incoming); open ones unless all=1.',
        description => 'Each request: the domain, who asks (`from`), to whom it went (`to`: the holder\'s address on the holder\'s own list, the words "the holder" on the asker\'s -- a holder\'s address is not shown to the asker -- or "the administrators" for a domain leased to nobody), `state` (open, approved, declined, withdrawn, expired, void), the asker\'s `message`, when it was made and when it runs out (14 days by default: the setting `request_days`), `direction`, and `lease`: the holder\'s lease that would be handed on (`carried` true, its end) or the term asked of the administrators (`carried` false, `term_years`).',
        params => [ { name => 'all', in => 'query', about => '1: the ended ones too (the last 500).', example => '1' } ],
        response => '{"items": [{"request_id": 9, "domain": "example.org", "from": "bob@example.com", "to": "you@example.com", "state": "open", "message": "I run the shop of that name", "created_at": "2026-12-30T10:00:00Z", "expires_at": "2027-01-13T10:00:00Z", "ended_at": null, "lease": {"carried": true, "expires_at": "2027-12-30T10:00:00Z", "days_left": 365}, "direction": "incoming"}], "total": 1}',
    },
    {
        id => 'domains-check', title => 'Ask whether the realm can register a name for me', method => 'POST', path => '/domains/check', who => 'signed-in', scope => 'write', status => 202,
        summary => 'Can the realm register this name, to lease it to you? The registrar\'s word on whether it is free and at what price -- for accounts the realm lets ask through a registrar account. A read, never a registration.',
        description => 'The realm registers domains in its own name (it is always the registrant) and leases them to accounts. This asks the realm\'s registrar whether names are free: for the accounts the realm lets ask through a registrar account (an administrator; the registrar settings say who else). The API holds no registrar key: the question is queued for the node that holds the registrar account (the fleet request `domains.available`), which asks within a minute; domains-check-status reads the answer. '
                     . '`name` is a whole domain (`example.org`) or a name to try under each of `tlds` (`example` with `["org", "net"]`); at most 10 names. `registrar` names the realm\'s registrar account; left out, the first the node holds that registers by API. '
                     . 'The realm registering a name for a lease is not built yet: an administrator registers one with domains-buy, then offers its lease (admin-domain-give).',
        params => [ { name => 'name', in => 'body', required => 1, about => 'A domain, or a name to try under tlds.', example => 'example' },
                    { name => 'tlds', in => 'body', about => 'The endings to try the name under (a list, or words with spaces or commas).', example => '["org", "net"]' },
                    { name => 'registrar', in => 'body', about => 'The realm\'s registrar account to ask; left out: the node\'s first that registers by API.', example => 'main' } ],
        body => '{"name": "example", "tlds": ["org", "net"]}',
        response => '{"request_id": 61, "names": ["example.org", "example.net"], "registrar": null, "state": "queued", "said": "The registrar is asked by the node that holds the realm\'s registrar account (request 61): domains-check-status answers within a minute. Nothing is registered."}',
        notes => [ 'An account the realm does not let ask: 403. No request queue in the realm: 503.' ],
    },
    {
        id => 'domains-check-status', title => 'Read the registrar\'s answer', method => 'GET', path => '/domains/check/:request_id', who => 'signed-in', scope => 'read',
        summary => 'What the registrar said of the names a domains-check of yours asked about: free to register or not, premium, the registrar\'s price for a year.',
        description => '`state` is queued or running until the node answered, then done (or failed with the words). Each item: `name`, `available` (null when it could not be asked), `premium`, `price` (dollars as a string: what the registration of a year costs the realm), `error`.',
        params => [ { name => 'request_id', in => 'path', required => 1, about => 'The id domains-check answered.', example => '61' } ],
        response => '{"request_id": 61, "state": "done", "registrar": "main", "names": ["example.org", "example.net"], "items": [{"name": "example.org", "available": false, "premium": false, "price": null, "error": null}, {"name": "example.net", "available": true, "premium": false, "price": "11.98", "error": null}], "said": "The registrar answered: nothing was registered."}',
        notes => [ 'Another account\'s check, or another kind of request: 404.' ],
    },
    {
        id => 'domains-status', title => 'Show a domain as I may see it', method => 'GET', path => '/domains/#domain', who => 'signed-in', scope => 'read',
        summary => 'One domain: leased by you (with everything domains-mine says of it, and `said`), free to lease, leased to someone else (who is not said), or offered to you.',
        description => 'For a domain you lease, what domains-mine says of it and `said` in a sentence (until when, or that it is in its grace). For another domain of the realm: `available` (in the pool: domains-lease takes it), `held` (leased to another account -- which one is not said: domains-request asks the holder), `requested` (you asked for it), `offer` (an open offer of its lease to you), and `said`, what you can do.',
        params => [ { name => 'domain', in => 'path', required => 1, about => 'The domain.', example => 'example.org' } ],
        response => '{"domain": "example.org", "kind": "leased", "yours": false, "available": true, "held": false, "state": "active", "requested": false, "offer": null, "said": "example.org is free to lease: hearth-cli domains lease example.org [--years N]."}',
        notes => [ 'A name that is not one of the realm\'s domains (or the realm\'s base domain): 404.' ],
    },
    {
        id => 'domains-lease', title => 'Lease a domain from the pool', method => 'POST', path => '/domains/#domain/lease', who => 'signed-in', scope => 'write', status => 201,
        summary => 'Lease a domain of the realm\'s pool for a term (1 year unless asked; at most lease_max_years): mail to any address at it comes to you from now on. Free for now.',
        description => 'The realm stays the domain\'s registrant; the lease is its mail. The domain must be leased to nobody and the realm must lease from its pool (the setting `pool` is `unassigned`). The lease begins at once through the same step an administrator\'s domain-assign takes: the holder and the catch-all @<domain> move together. It runs `years` (1 to `lease_max_years`, 10 by default) and is recorded and mailed to you; '
                     . 'a reminder comes `lease_reminder_days` (30) before the end, domains-renew extends it, and after the end it is held for you `lease_grace_days` (14) before it goes back to the realm (mail to it refused, as domains-remove). '
                     . 'An account leases at most `max_leases` domains (3 by default) and must be in good standing. A domain offered to another account cannot be leased until that offer ends. A name that is no domain of the realm: 404 -- or, for an account the realm lets ask through a registrar, 409 saying that the realm registering one for a lease is not built yet. Audited (domain.leased).',
        params => [ { name => 'domain', in => 'path', required => 1, about => 'The domain.', example => 'example.org' },
                    { name => 'years', in => 'body', about => 'The term in whole years, 1 to lease_max_years (1 when left out).', example => '2' } ],
        body => '{"years": 2}',
        response => '{"domain": "example.org", "holder": "you@example.com", "lease": {"how": "lease", "leased_at": "2026-12-30T10:00:00Z", "term_years": 2, "expires_at": "2028-12-30T10:00:00Z", "state": "active", "grace_until": "2029-01-13T10:00:00Z", "days_left": 730, "renewed_at": null, "price_cents": 0}, "said": "You lease example.org until 2028-12-30: mail to any address at it comes to you.", "mailed": ["you@example.com"], "aliases_removed": 0}',
        notes => [ 'Leased to someone else: 409 (domains-request asks the holder). The realm\'s pool is off: 403. Your personal domain: 409.', 'Two accounts leasing the same domain at once: one gets it, the other a 409 -- the domain\'s row is locked for the step.' ],
    },
    {
        id => 'domains-renew', title => 'Renew a lease', method => 'POST', path => '/domains/#domain/renew', who => 'signed-in', scope => 'write',
        summary => 'Extend a lease you hold by whole years, from where it ends now (also during its grace). Free for now.',
        description => 'The new end is the old `expires_at` plus `years` (1 unless asked), at most `lease_max_years` ahead of today. The reminder before the end is due again for the new end. A domain an administrator assigned with no end has nothing to renew (409). Audited (domain.renewed) and mailed.',
        params => [ { name => 'domain', in => 'path', required => 1, about => 'The domain.', example => 'example.org' },
                    { name => 'years', in => 'body', about => 'Whole years to add, 1 to lease_max_years (1 when left out).', example => '1' } ],
        body => '{"years": 1}',
        response => '{"domain": "example.org", "holder": "you@example.com", "lease": {"how": "lease", "leased_at": "2026-12-30T10:00:00Z", "term_years": 2, "expires_at": "2028-12-30T10:00:00Z", "state": "active", "grace_until": "2029-01-13T10:00:00Z", "days_left": 730, "renewed_at": "2026-12-31T10:00:00Z", "price_cents": 0}, "said": "Your lease of example.org runs until 2028-12-30 now.", "mailed": ["you@example.com"]}',
        notes => [ 'Not leased by you: 403. Past lease_max_years ahead: 409 naming the end it runs to now.' ],
    },
    {
        id => 'domains-remove', title => 'End a lease', method => 'DELETE', path => '/domains/#domain', who => 'signed-in', scope => 'write',
        summary => 'End your lease of a domain now: it goes back to the realm leased to nobody, and mail to addresses at it is refused from now on.',
        description => 'Type the domain\'s name again in `confirm`. The catch-all goes, and so do your own address rows at the domain (an alias or a block of an address at it): the realm\'s mail servers refuse mail to it at RCPT ("Nobody receives mail at <domain> here"). The lease ends (`removed`), an open offer of it is void; the open requests for it go to the administrators. The realm\'s registration, its DNS and your mailbox are untouched. '
                     . 'With a second factor enrolled, `code` (or `recovery_code`) is needed too. Your personal <local>.<base_domain> can never be removed. Audited (domain.released) and mailed to you. Never with an app\'s token (OAuth): an app does not hand a lease away, whether or not the account has a second factor (403).',
        params => [ { name => 'domain', in => 'path', required => 1, about => 'The domain.', example => 'example.org' },
                    { name => 'confirm', in => 'body', required => 1, about => 'The domain\'s name, typed again.', example => 'example.org' },
                    { name => 'code', in => 'body', about => 'With a second factor enrolled: the app\'s six digits or a mailed code\'s ten.', example => '492039' },
                    { name => 'recovery_code', in => 'body', about => 'A recovery code instead.', example => 'K7PQ2-XM4HC' } ],
        body => '{"confirm": "example.org"}',
        response => '{"domain": "example.org", "said": "Your lease of example.org has ended: it went back to the realm, and mail to addresses at it is refused from now on.", "aliases_removed": 0, "mailed": ["you@example.com"]}',
        notes => [ 'Not leased by you: 403. An account whose own address is at the domain: 409 (an administrator moves it first).' ],
    },
    {
        id => 'domains-give', title => 'Offer my lease to another account', method => 'POST', path => '/domains/#domain/offer', who => 'signed-in', scope => 'write', status => 201,
        summary => 'Offer the lease of a domain you hold to another account of the realm, with what is left of its term. It stays yours until they accept; the offer runs 14 days.',
        description => 'Makes an offer (domains-offers lists it) and mails both of you. The lease stays yours -- the domain\'s mail still comes to you -- until the other account accepts (domains-offer-accept), and then goes on with the same end; you may withdraw the offer until then (domains-offer-withdraw). It runs `offer_days` (14 by default) and then expires. One open offer per domain at a time. Nothing changes at the registrar: the realm stays the registrant. '
                     . 'An account makes at most `max_new_per_day` (10 by default) requests and offers together in any 24 hours, and offers a domain to the same account again only `offer_days` after its last offer to it was withdrawn or declined (429 says from when). '
                     . 'With a second factor enrolled, `code` (or `recovery_code`) is needed too. Audited (domain.offered). Never with an app\'s token (OAuth): an app does not hand a lease away, whether or not the account has a second factor (403).',
        params => [ { name => 'domain', in => 'path', required => 1, about => 'The domain.', example => 'example.org' },
                    { name => 'to', in => 'body', required => 1, about => 'The address of the account to offer the lease to.', example => 'ann@example.com' },
                    { name => 'note', in => 'body', about => 'A line for them (500 characters at most).', example => 'yours if you want it' },
                    { name => 'code', in => 'body', about => 'With a second factor enrolled: the app\'s six digits or a mailed code\'s ten.', example => '492039' },
                    { name => 'recovery_code', in => 'body', about => 'A recovery code instead.', example => 'K7PQ2-XM4HC' } ],
        body => '{"to": "ann@example.com", "note": "yours if you want it"}',
        response => '{"offer_id": 4, "domain": "example.org", "from": "you@example.com", "from_realm": false, "to": "ann@example.com", "state": "open", "note": "yours if you want it", "created_at": "2026-12-30T10:00:00Z", "expires_at": "2027-01-13T10:00:00Z", "ended_at": null, "lease": {"carried": true, "expires_at": "2027-12-30T10:00:00Z", "days_left": 365, "term_years": 1}, "direction": "outgoing", "said": "The lease of example.org is offered to ann@example.com until 2027-01-13T10:00:00Z: it stays yours until they accept.", "mailed": ["ann@example.com", "you@example.com"]}',
        notes => [ 'Not leased by you: 403. An address that is no active account of the realm: 400, the same words whether it is unknown or not active. An open offer of it already: 409. Over the day\'s limit, or offered to that account again too soon: 429.' ],
    },
    {
        id => 'domains-offer-withdraw', title => 'Withdraw an offer I made', method => 'DELETE', path => '/domains/#domain/offer', who => 'signed-in', scope => 'write',
        summary => 'Withdraw your open offer of a lease: it stays yours, and the other account is told.',
        params => [ { name => 'domain', in => 'path', required => 1, about => 'The domain.', example => 'example.org' } ],
        response => '{"domain": "example.org", "state": "withdrawn", "said": "The offer of example.org to ann@example.com is withdrawn: you still lease example.org.", "mailed": ["ann@example.com"]}',
    },
    {
        id => 'domains-offer-accept', title => 'Accept a lease offered to me', method => 'POST', path => '/domains/#domain/offer/accept', who => 'signed-in', scope => 'write',
        summary => 'Take over a lease offered to you: from now on mail to any address at the domain comes to you, until the lease\'s end.',
        description => 'The holder and the catch-all move to you in one step (the giver\'s own address rows at the domain go). An account\'s offer hands its lease on as it stands -- the same `expires_at` (`how` offer); the realm\'s offer begins a new term of the years it offered (`how` admin). Both of you are mailed. If the lease changed hands since the offer was made, the offer is void and nothing moves (409). Two accepts at once cannot both win: the domain\'s row is locked for the step. Audited (domain.offer-accepted).',
        params => [ { name => 'domain', in => 'path', required => 1, about => 'The domain.', example => 'example.org' } ],
        response => '{"domain": "example.org", "state": "accepted", "holder": "you@example.com", "lease": {"how": "offer", "leased_at": "2026-12-30T10:00:00Z", "term_years": 1, "expires_at": "2027-12-30T10:00:00Z", "state": "active", "grace_until": "2028-01-13T10:00:00Z", "days_left": 365, "renewed_at": null, "price_cents": 0}, "said": "You lease example.org now (until 2027-12-30): mail to any address at it comes to you.", "mailed": ["you@example.com", "ann@example.com"]}',
        notes => [ 'No open offer of it to you: 404.' ],
    },
    {
        id => 'domains-offer-decline', title => 'Decline a lease offered to me', method => 'POST', path => '/domains/#domain/offer/decline', who => 'signed-in', scope => 'write',
        summary => 'Turn down an offer: the lease stays with the giver, who is told.',
        params => [ { name => 'domain', in => 'path', required => 1, about => 'The domain.', example => 'example.org' } ],
        response => '{"domain": "example.org", "state": "declined", "said": "You declined the lease of example.org.", "mailed": ["ann@example.com"]}',
    },
    {
        id => 'domains-request', title => 'Ask for the lease of a domain', method => 'POST', path => '/domains/#domain/request', who => 'signed-in', scope => 'write', status => 201,
        summary => 'Ask the holder of a domain\'s lease to hand it on to you -- or the realm\'s administrators for a domain leased to nobody. Runs 14 days; at most 5 open at a time.',
        description => 'Mails the holder (who answers with domains-request-approve or -decline: approving hands the lease on with what is left of its term) or, for a domain leased to nobody that the realm does not lease from its pool, every administrator (admin-domain-request-answer: approving begins a new lease of the `years` asked). The holder\'s address is not shown to you. A domain free to lease answers 409 (domains-lease takes it). '
                     . 'One open request per domain; at most `max_open_requests` (5 by default) open at a time; each runs `request_days` (14 by default). Your personal <local>.<base_domain> cannot be requested. '
                     . 'At most `max_new_per_day` (10 by default) requests and offers together in any 24 hours, and a domain is asked for again only `request_days` after your last request for it was withdrawn or declined (429 says from when). The administrators are mailed about one account\'s requests at most 3 times a day: the rest are made all the same (`notified` false; admin-domain-requests lists them). Audited (domain.requested).',
        params => [ { name => 'domain', in => 'path', required => 1, about => 'The domain.', example => 'example.org' },
                    { name => 'message', in => 'body', about => 'A line for the holder (500 characters at most).', example => 'I run the shop of that name' },
                    { name => 'years', in => 'body', about => 'For a domain leased to nobody: the term asked for, 1 to lease_max_years (1 when left out).', example => '1' } ],
        body => '{"message": "I run the shop of that name"}',
        response => '{"request_id": 9, "domain": "example.org", "from": "you@example.com", "to": "the holder", "state": "open", "message": "I run the shop of that name", "created_at": "2026-12-30T10:00:00Z", "expires_at": "2027-01-13T10:00:00Z", "ended_at": null, "lease": {"carried": true, "expires_at": "2027-12-30T10:00:00Z", "days_left": 365}, "direction": "outgoing", "said": "Your request for example.org went to its holder; it runs until 2027-01-13T10:00:00Z.", "mailed": ["you@example.com"], "notified": true}',
        notes => [ '`mailed` names your own address only; `notified` says whether the holder (or the administrators) got theirs -- the holder\'s address is never in the answer.', 'Your personal domain, the realm\'s base domain, one you lease already: 409. A domain free to lease: 409. Over the day\'s limit, or asked again too soon after a withdrawal or a decline: 429.' ],
    },
    {
        id => 'domains-request-withdraw', title => 'Withdraw my request for a lease', method => 'DELETE', path => '/domains/#domain/request', who => 'signed-in', scope => 'write',
        summary => 'Withdraw your open request for the lease of a domain.',
        params => [ { name => 'domain', in => 'path', required => 1, about => 'The domain.', example => 'example.org' } ],
        response => '{"domain": "example.org", "state": "withdrawn", "said": "Your request for example.org is withdrawn.", "mailed": []}',
    },
    {
        id => 'domains-request-approve', title => 'Hand my lease to the account that asked', method => 'POST', path => '/domains/#domain/request/approve', who => 'signed-in', scope => 'write',
        summary => 'Approve a request for a lease you hold: it goes on to the account that asked at once, with what is left of its term (asking was its consent); both of you are mailed.',
        description => '`account` names the asker when several ask for the domain (one alone is taken by itself). The holder and the catch-all move in one step, your own address rows at the domain go, an open offer of it is void; the lease keeps its end. With a second factor enrolled, `code` (or `recovery_code`) is needed too. Audited (domain.request-approved). Never with an app\'s token (OAuth): an app does not hand a lease away, whether or not the account has a second factor (403).',
        params => [ { name => 'domain', in => 'path', required => 1, about => 'The domain.', example => 'example.org' },
                    { name => 'account', in => 'body', about => 'The address of the account that asked (needed when several ask).', example => 'bob@example.com' },
                    { name => 'code', in => 'body', about => 'With a second factor enrolled: the app\'s six digits or a mailed code\'s ten.', example => '492039' },
                    { name => 'recovery_code', in => 'body', about => 'A recovery code instead.', example => 'K7PQ2-XM4HC' } ],
        body => '{"account": "bob@example.com"}',
        response => '{"domain": "example.org", "state": "approved", "holder": "bob@example.com", "lease": {"how": "request", "leased_at": "2026-12-30T10:00:00Z", "term_years": 1, "expires_at": "2027-12-30T10:00:00Z", "state": "active", "grace_until": "2028-01-13T10:00:00Z", "days_left": 365, "renewed_at": null, "price_cents": 0}, "said": "bob@example.com leases example.org now (until 2027-12-30).", "mailed": ["bob@example.com", "you@example.com"]}',
    },
    {
        id => 'domains-request-decline', title => 'Decline a request for my lease', method => 'POST', path => '/domains/#domain/request/decline', who => 'signed-in', scope => 'write',
        summary => 'Turn down a request for a lease you hold: it stays yours, and the asker is told.',
        params => [ { name => 'domain', in => 'path', required => 1, about => 'The domain.', example => 'example.org' },
                    { name => 'account', in => 'body', about => 'The address of the account that asked (needed when several ask).', example => 'bob@example.com' } ],
        body => '{"account": "bob@example.com"}',
        response => '{"domain": "example.org", "state": "declined", "said": "You declined the request of bob@example.com for example.org.", "mailed": ["bob@example.com"]}',
    },
    {
        id => 'my-addresses', title => 'List my addresses', method => 'GET', path => '/addresses', who => 'signed-in', scope => 'read',
        summary => 'The own domain and every masked address known, with whether each is blocked.',
        description => 'Every account owns <local>.<base_domain> (you@example.com owns everything at you.example.com): the addresses listed are the ones mail has come to, as the block links recorded them, plus the alias rows an administrator made and the catch-alls pointed at you. Each says its kind (domain, alias, forward, catchall), whether it is blocked and since when, and when mail last came.',
        response => '{"domain": "you.example.com", "items": [{"address": "shop@you.example.com", "kind": "domain", "blocked": false, "blocked_at": null, "blocked_via": null, "last_seen": "2026-12-20T10:00:00Z", "messages": 3}], "total": 1}',
    },
    {
        id => 'blocked-list', title => 'List my blocked addresses', method => 'GET', path => '/blocks', who => 'signed-in', scope => 'read',
        summary => 'The addresses of yours that refuse mail, newest block first.',
        description => 'The block list every page shares: a blocked masked address is refused at the mail server\'s door. Each says when and through what it was blocked (`blocked_via`: page, block_link, cli, api) and the same in words (`why`, what a Settings screen shows: "blocked 2026-12-10 09:30 from a message\'s link"). `q` filters by part of the address. block-address adds one, unblock-address lets one through again.',
        params => [ { name => 'q', in => 'query', about => 'Part of an address.', example => 'deals' } ],
        response => '{"items": [{"address": "deals@you.example.com", "kind": "domain", "blocked": true, "blocked_at": "2026-12-10T09:30:00Z", "blocked_via": "api", "last_seen": null, "messages": null, "why": "blocked 2026-12-10 09:30 through the API"}], "total": 1}',
    },
    {
        id => 'block-address', title => 'Block an address', method => 'POST', path => '/blocks', who => 'signed-in', scope => 'write', status => 201,
        summary => 'Block one of your masked addresses: mail to it is refused from now on.',
        description => 'An address at your own domain, one your catch-all takes, or an alias of yours. Your own address cannot be blocked (400); an address that is not yours answers 404; one blocked already answers 200 and changes nothing.',
        params => [ { name => 'address', in => 'body', required => 1, about => 'The masked address.', example => 'deals@you.example.com' } ],
        response => '{"address": "deals@you.example.com", "blocked": true, "how": "added"}',
        notes => [ '`how` is `added` for an address that had no row (the own domain, a catch-all hit), `paused` for an alias row, `already` when it was blocked before.' ],
    },
    {
        id => 'unblock-address', title => 'Unblock an address', method => 'DELETE', path => '/blocks/#address', who => 'signed-in', scope => 'write',
        summary => 'Let mail through to a blocked address of yours again.',
        description => 'The paused row of yours is resumed. An address that is not blocked, or not yours, answers 404.',
        params => [ { name => 'address', in => 'path', required => 1, about => 'The blocked address.', example => 'deals@you.example.com' } ],
        response => '{"address": "deals@you.example.com", "blocked": false}',
    },
    {
        id => 'block-link', title => 'Show the footer switch', method => 'GET', path => '/settings/block-link', who => 'signed-in', scope => 'read',
        summary => 'Whether your incoming mail carries the footer: the block link and the reply line.',
        description => 'On by default. A message to one of your masked addresses gets a short footer -- a link that blocks that address in one step, and the line saying a reply goes out from the address the message came to. Off, the footer is gone and new masked addresses are no longer recorded for the addresses list. A realm without the mail feature\'s tables answers 404.',
        response => '{"enabled": true}',
    },
    {
        id => 'set-block-link', title => 'Set the footer switch', method => 'PUT', path => '/settings/block-link', who => 'signed-in', scope => 'write',
        summary => 'Turn the footer in your incoming mail on or off.',
        description => 'The same switch as the account page\'s; the change is audited. Addresses can still be blocked here with the footer off.',
        params => [ { name => 'enabled', in => 'body', required => 1, about => 'true or false.', example => 'false' } ],
        response => '{"enabled": false}',
    },
    # BEGIN pim-contacts-identities: AI approvals in one place (docs/ai.md "Your AI approvals")
    {
        id => 'ai-consents', title => 'Show my AI approvals', method => 'GET', path => '/ai/consents', who => 'signed-in', scope => 'read',
        summary => 'Every use of the realm\'s AI that needs your agreement, with the words you agree to and whether you did.',
        description => 'One item per use: `search` (Ask in the search box), `calendar` (Propose from text, Find out more), `calendar-auto` (events proposed from incoming mail as it arrives), `contacts` (Merge & fix\'s AI tier and the merged card). Each carries `name` and `what` in plain words for a Settings screen, `notice` -- the full text that says what is sent and to whom -- and its `sha` (what ai-consent-agree takes, so nobody agrees to words they did not read), `agreed`, `agreed_at`, `stale` (agreed to words that have changed since: asked again) and `available` (the realm runs an AI service and the feature is set up). Nothing is sent to the AI for a use before its agreement.',
        response => '{"items": [{"use": "search", "name": "Ask, in the search", "what": "Ask a question in the search box: your question and what the search finds for it go to the AI, which writes the answer.", "where": "search", "notice": "Ask sends your data to an AI service, Anthropic, a third party. ...", "sha": "...", "agreed": false, "stale": false, "agreed_at": null, "available": true}], "total": 4, "ai": true}',
    },
    {
        id => 'ai-consent-agree', title => 'Agree to a use of the AI', method => 'POST', path => '/ai/consents/:use', who => 'signed-in', scope => 'write',
        summary => 'Record the agreement to one use\'s notice, by the sha of the words read.',
        description => 'The same Agree as the feature\'s own page (the search page, the calendar\'s settings, Merge & fix): the record keeps the sha256 of the notice, so a stale copy cannot agree to words it never showed (400: read it again with ai-consents). Agreeing to `calendar-auto` turns the calendar\'s mail links on too, as its settings page does. hearth-cli prints the notice and asks before sending the sha.',
        params => [ { name => 'use', in => 'path', required => 1, about => 'search, calendar, calendar-auto or contacts.', example => 'search' },
                    { name => 'sha', in => 'body', required => 1, about => 'The notice\'s sha256, from ai-consents.', example => '...' } ],
        response => '{"use": "search", "name": "Ask, in the search", "what": "Ask a question in the search box: your question and what the search finds for it go to the AI, which writes the answer.", "where": "search", "notice": "Ask sends your data to an AI service, Anthropic, a third party. ...", "sha": "...", "agreed": true, "stale": false, "agreed_at": "2026-12-28T10:00:00Z", "available": true}',
        notes => [ '503 on a realm without an AI service; 404 for a use the realm does not set up (no calendar, say).' ],
    },
    {
        id => 'ai-consent-withdraw', title => 'Withdraw from a use of the AI', method => 'DELETE', path => '/ai/consents/:use', who => 'signed-in', scope => 'write',
        summary => 'The agreement goes: nothing more is sent to the AI for that use (what was sent is not recalled).',
        params => [ { name => 'use', in => 'path', required => 1, about => 'search, calendar, calendar-auto or contacts.', example => 'search' } ],
        response => '{"use": "search", "name": "Ask, in the search", "what": "Ask a question in the search box: your question and what the search finds for it go to the AI, which writes the answer.", "where": "search", "notice": "Ask sends your data to an AI service, Anthropic, a third party. ...", "sha": "...", "agreed": false, "stale": false, "agreed_at": null, "available": true}',
        notes => [ 'Withdrawing `calendar-auto` stops the proposals from incoming mail; the mail links themselves stay as they were.' ],
    },
    # END pim-contacts-identities
    # ---- invites and standing (docs/invites.md) ----
    {
        id => 'invites', title => 'List my invites', method => 'GET', path => '/invites', who => 'signed-in', scope => 'read',
        summary => 'How many invites you have left, whether you may invite now, and every invite you sent with its state.',
        description => 'What the invite box at the top of every page and the account page\'s Invites block show. `open` says whether an invite can go out now; when it cannot, `reason` says why in a sentence and `opens_in_days` how long to wait when it is a matter of time (an account invites from its 14th day; after a limit or a ban is lifted it waits 14 days more). An account may send at most `quota` (= `limit`) invites in any `window_days` days: `used` counts the ones sent in that window that are out or accepted (one that ran out unused or was withdrawn gives its place back), `left` what remains, and when none does, `next_free_in_days` and `next_free_at` say when the oldest leaves the window (and `reason` ends "Next invite in 3 days."). `quota` is the realm\'s number (5 in 30 days unless an administrator set another for everyone) plus what the score earns (`default_quota`), unless an administrator set the account\'s own number (`custom`: true) or its own window (`custom_window`: true; `default_window_days` the realm\'s). `left` is always a number; an account an administrator made unlimited reads 999 there with `unlimited`: true and `limit` null. Each item: the address as typed, `status` sent, accepted, expired or revoked, and the account it became.',
        response => '{"open": true, "left": 4, "quota": 5, "used": 1, "unlimited": false, "custom": false, "default_quota": 5, "opens_in_days": null, "reason": null, "limit": 5, "window_days": 30, "custom_window": false, "default_window_days": 30, "next_free_in_days": null, "next_free_at": null, "items": [{"invite_id": 3, "address": "friend@example.org", "status": "accepted", "created_at": "2026-12-27T10:00:00Z", "expires_at": "2027-01-10T10:00:00Z", "accepted_at": "2026-12-27T12:00:00Z", "account": "friend@example.com"}], "total": 1}',
    },
    {
        id => 'invite-send', title => 'Invite someone', method => 'POST', path => '/invites', who => 'signed-in', scope => 'write', status => 201,
        summary => 'Send an invite to a person outside the realm: they get a mail with a link to make an account.',
        description => 'The address must be outside the realm: not at the base domain or under it, not at a domain the realm manages (its mail domains, the zones its DNS serves). One invite per person across the realm: an address that is similar to one invited already -- the same letters in another case, with a +tag, or for gmail.com and googlemail.com with dots in other places -- is refused while that invite is out or once it was accepted. Your own address (and your recovery address) cannot be invited. The link works once, for features.login.invites.days (14) days.',
        params => [ { name => 'address', in => 'body', required => 1, about => 'The person\'s email address.', example => 'friend@example.org' } ],
        response => '{"invite_id": 4, "address": "friend@example.org", "mailed": true, "left": 3, "expires_at": "2027-01-10T10:00:00Z"}',
        notes => [ 'An account that may not invite now answers 403 with the reason: `{"error": "Invites open in 12 days."}` (the first 14 days), "You have no invites left.", "Your account is limited: no invites while it lasts."',
                   'An address of the realm, or one that is not an address, answers 400; a similar address with an invite out or accepted answers 409.',
                   'When the mail cannot go out the invite is still made: the answer carries `mail_error` and the `link`, to hand over yourself.' ],
    },
    {
        id => 'invite-revoke', title => 'Withdraw an invite', method => 'DELETE', path => '/invites/:id', who => 'signed-in', scope => 'write',
        summary => 'Withdraw an invite that is out: its link stops working and the invite is yours again.',
        description => 'Only an invite of yours that is still out (sent, not expired, not accepted). The address may be invited again afterwards.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The invite_id from invites.', example => '4' } ],
        response => '{"invite_id": 4, "withdrawn": true}',
        notes => [ 'An invite that is not yours, or not out any more, answers 404.' ],
    },
    {
        id => 'invite-accept', title => 'Take an invite', method => 'POST', path => '/invites/accept', who => 'anyone', status => 201,
        summary => 'Make the account an invite offers: a name at the base domain and a password.',
        description => 'What the page behind the invite\'s link does. The account is `<name>@<base_domain>`, invited by the sender (the invite tree), with the invited address as its recovery address. A name is 2 to 32 letters, digits or hyphens; the names the realm keeps for itself (whathappened, postmaster, abuse, admin, root, hostmaster, webmaster, security and a few more) are refused. Sign in afterwards with sign-in.',
        params => [ { name => 'token', in => 'body', required => 1, about => 'The token at the end of the invite\'s link (.../invite/<token>).', example => '...' },
                    { name => 'name', in => 'body', required => 1, about => 'The name for the address.', example => 'friend' },
                    { name => 'password', in => 'body', required => 1, about => 'The password, ten characters or more.', example => '...' },
                    { name => 'display_name', in => 'body', required => 0, about => 'The name shown beside the address.', example => 'A Friend' } ],
        response => '{"account_id": 14, "email": "friend@example.com", "recovery_email": "friend@example.org"}',
        notes => [ 'A link that was used, withdrawn or is too old answers 404; a name that is taken answers 409.' ],
    },
);

my @MAIL = (
# ---- the mailbox, as the person: IMAP and submission with a two-minute token of the API's own (docs/api.md, "Mail") ----
    {
        id => 'mailboxes', title => 'List my mailboxes', method => 'GET', path => '/mail/mailboxes', who => 'signed-in', scope => 'read',
        summary => 'The folders of the mailbox with how many messages each holds, and how many are unread.',
        description => 'INBOX first, then Drafts, Sent, Archive, Junk and Trash, then the rest by name. `role` names the special folders (inbox, drafts, sent, archive, junk, trash; null for an ordinary one) whatever they are called on the server, so a client finds the Trash without guessing. Names are the folder names a mail client shows (decoded); pass them back as they are.',
        response => '{"items": [{"name": "INBOX", "role": "inbox", "messages": 120, "unseen": 3}, {"name": "Trash", "role": "trash", "messages": 7, "unseen": 0}], "total": 2}',
        notes => [ 'The API opens the mailbox as you, over IMAP with a token it mints for the call and deletes after it; nothing of your mail is kept on the API node.',
                   'The node finds the mail server by itself (the fleet overview says which node holds the mail vip; features.api.mail_host names one by hand); with none known every mail ability answers 503, and a mailbox that cannot be opened answers 502 with the reason.' ],
    },
    {
        id => 'mail-list', title => 'List messages', method => 'GET', path => '/mail/messages', who => 'signed-in', scope => 'read',
        summary => 'The messages of one folder, newest first: the headers, never the bodies.',
        description => 'Fifty at a time by UID, newest first; `before` pages (the `next` of the previous answer). `q` searches the folder with the server\'s own search (every word in the headers or the text, through the full-text index when the mail server has one); `unseen=1` answers only the unread messages (IMAP UNSEEN), paged the same way and combinable with `q`. Each item: `uid` (the handle every other mail ability takes, together with the folder), `from`, `to`, `cc`, `subject` as the headers spell them, `date` (the Date header, ISO 8601 UTC; the arrival time when there is none), `flags` (seen, flagged, answered, draft), `size` in bytes and `has_attachments`; and the addresses already parsed: `from_parsed` ({name, address}, null without a From), `to_list` and `cc_list` ([{name, address}]; `name` null when none was given) -- show those, never split the strings yourself.',
        params => [ { name => 'mailbox', in => 'query', about => 'The folder; INBOX when left out.', example => 'INBOX' },
                    { name => 'limit', in => 'query', about => 'How many, 50 by default, 200 at most.', example => '50' },
                    { name => 'before', in => 'query', about => 'Only messages with a UID below this one (the previous page\'s `next`).', example => '4021' },
                    { name => 'q', in => 'query', about => 'Words to search the folder for.', example => 'invoice december' },
                    { name => 'unseen', in => 'query', about => '1: only the unread messages.', example => '1' } ],
        response => '{"mailbox": "INBOX", "items": [{"uid": 4120, "from": "Ann <ann@example.com>", "to": "you@example.com", "cc": null, "subject": "Lunch on Friday?", "date": "2026-12-24T10:40:12Z", "flags": {"seen": false, "flagged": false, "answered": false, "draft": false}, "size": 4812, "has_attachments": false, "from_parsed": {"name": "Ann", "address": "ann@example.com"}, "to_list": [{"name": null, "address": "you@example.com"}], "cc_list": []}], "total": 120, "next": 4120}',
        notes => [ '`has_attachments` reads the message\'s type (multipart/mixed carries attachments); the exact list is in mail-read.',
                   '`total` is the folder\'s count, or the number of matches with `q` or `unseen`; `next` is the last UID of the page when there are older ones, null at the end.',
                   'A folder that does not exist answers 404.' ],
    },
    {
        id => 'mail-changes', title => 'What came since', method => 'GET', path => '/mail/changes', who => 'signed-in', scope => 'read',
        summary => 'One call for a poll: every mailbox\'s counts and the messages that arrived since the cursor of your last call.',
        description => 'Made for a phone that asks every few minutes. The first call, without `since`, answers every mailbox (the subscribed ones; or the ones `mailboxes` names) with its `total`, `unseen`, `uidvalidity` and `uidnext`, an empty `changed` list, and a `cursor`. '
                     . 'Send that cursor back as `since` and each mailbox answers in `changed` the messages with a UID from the cursor\'s `uidnext` up -- the ones that arrived meanwhile -- oldest first, 200 at a time (`more` says there are further ones; the new cursor then stands after the last one reported, so the next call goes on from there), each with `uid`, `seen`, `flags`, `date`, `from` (and `from_parsed`: {name, address}), `subject`, `size` and `has_attachments`; and a new cursor. '
                     . 'The cursor is this API\'s own (per mailbox `uidvalidity:uidnext`, compact JSON, base64url): keep it, send it back, read nothing into it. A mailbox whose `uidvalidity` changed (the server rebuilt it) is reported whole again. A message read, flagged or deleted does not show here: `changed` is what arrived; the counts say the rest.',
        params => [ { name => 'since', in => 'query', about => 'The cursor of an earlier answer; left out, the call establishes one and reports no messages.', example => 'eyJJTkJPWCI6IjE3MDAwMDAwMDA6NDEyMSJ9' },
                    { name => 'mailboxes', in => 'query', about => 'The folders to ask about, separated by commas; every subscribed one when left out.', example => 'INBOX,Archive' } ],
        response => '{"cursor": "eyJJTkJPWCI6IjE3MDAwMDAwMDA6NDEyMyJ9", "mailboxes": [{"name": "INBOX", "total": 122, "unseen": 4, "uidvalidity": 1700000000, "uidnext": 4123, "more": false, "changed": [{"uid": 4121, "seen": false, "flags": {"seen": false, "flagged": false, "answered": false, "draft": false}, "date": "2026-12-26T09:12:00Z", "from": "Ann <ann@example.com>", "from_parsed": {"name": "Ann", "address": "ann@example.com"}, "subject": "The plan", "size": 4812, "has_attachments": true}, {"uid": 4122, "seen": false, "flags": {"seen": false, "flagged": false, "answered": false, "draft": false}, "date": "2026-12-26T09:40:12Z", "from": "shop@example.com", "from_parsed": {"name": null, "address": "shop@example.com"}, "subject": "Your order", "size": 2210, "has_attachments": false}]}]}',
        notes => [ 'A `since` that is not a cursor this API made answers 400; a folder named in `mailboxes` that is not there 404.',
                   'One IMAP session per call, as the person (as mail-list); the counts come from STATUS and cost no listing.' ],
    },
    {
        id => 'mail-read', title => 'Read a message', method => 'GET', path => '/mail/messages/:uid', who => 'signed-in', scope => 'read',
        summary => 'One message: the headers, its text, and the list of its attachments.',
        description => 'The text is the message\'s text/plain part; a message with only HTML is given with the tags stripped (`text_from` says which: plain, html or none), its links kept as `label (address)`. '
                     . '`html` is the message\'s text/html part decoded to UTF-8 as it came -- nothing cleaned, so show it sandboxed (no scripts, no remote loads unless the person asks) -- or null when the message has none; past 1 MiB of characters it is cut there and `html_truncated` is true. '
                     . 'Attachments are listed with an index, name, type and size, `content_id` (the part\'s Content-ID without the angle brackets, what a `cid:` link in the HTML names; null when none) and `inline` (true for a part marked inline, one inside multipart/related with a Content-ID, or one the HTML references by `cid:` even when marked attachment: an image the HTML shows) -- the bytes come from mail-attachment by the index, inline parts too. Reading leaves the message as it was: it is not marked read unless `seen=1` says so (what opening it in a mail client does; mail-flag does it on its own too), and the flags answered are the ones afterwards. '
                     . 'The whole message is reachable too (new fields; `parts=0` leaves them out): `headers` -- the header section as received, folded lines kept, LF line ends, each line UTF-8 when its bytes are, else Latin-1, encoded words as written (a client\'s "show the headers"); `headers_list` -- the same as a list of `{name, value}` in order, each value unfolded and its encoded words decoded; `parts` -- every MIME part, multipart containers included, each `{id, parent, type, charset, encoding, size, disposition, filename, content_id, inline, role, attachment, alternative}`: `id` the IMAP section number (`1`, `1.2` ...; a message that is not multipart is part `1`), `parent` its container\'s id (null at the top), `size` the decoded bytes (null for a container), `role` text (where `text` comes from), html (where `html` comes from), attachment (listed in `attachments`, `attachment` its index there) or multipart, `alternative` true for one version of a multipart/alternative. mail-part serves any part by its id; mail-raw the message as stored. '
                     . 'For a reply: `reply_from` is the address a reply goes out from by default -- the masked address of yours the message came to (first on To, else Cc, else the envelope, so a Bcc to an alias counts), as the realm recorded it on arrival -- or null for your own address (nothing recorded, or that address blocked or no longer yours); put it in the From menu as the choice made for the person. `delivered_to` and `original_to` list the addresses of the message\'s Delivered-To and X-Original-To lines, top first (empty lists when it has none). '
                     . 'The addresses parsed, so a client splits no header itself (docs/api.md "Names and addresses"): `from_parsed` ({name, address}; null without a From), `to_list`, `cc_list`, `reply_to_list` ([{name, address}], empty when there is no such line; `name` null when none was given) -- read from the header as stored, Outlook\'s unquoted "Last, First" and encoded names with commas included. `from`, `to`, `cc` and `reply_to` stay the strings they always were.',
        params => [ { name => 'uid', in => 'path', required => 1, about => 'The message\'s UID in the folder.', example => '4120' },
                    { name => 'mailbox', in => 'query', about => 'The folder; INBOX when left out.', example => 'INBOX' },
                    { name => 'seen', in => 'query', about => '1: mark the message read in the same call (a write token).', example => '1' },
                    { name => 'parts', in => 'query', about => '0: leave out headers, headers_list and parts (a smaller answer); they are in by default.', example => '0' } ],
        response => '{"uid": 4120, "mailbox": "INBOX", "from": "Ann <ann@example.com>", "from_address": "ann@example.com", "to": "you@example.com", "cc": null, "reply_to": null, "subject": "Lunch on Friday?", "date": "2026-12-24T10:40:12Z", "message_id": "<a1b2c3@example.com>", "in_reply_to": null, "flags": {"seen": true, "flagged": false, "answered": false, "draft": false}, "size": 4812, "text": "Are you free at noon?\n", "text_from": "plain", "html": "<p>Are you free at noon?</p><img src=\\"cid:logo1@example.com\\">", "html_truncated": false, "attachments": [{"index": 1, "name": "menu.pdf", "type": "application/pdf", "size": 20480, "content_id": null, "inline": false}, {"index": 2, "name": "logo.png", "type": "image/png", "size": 2048, "content_id": "logo1@example.com", "inline": true}], "delivered_to": "you@example.com", "original_to": null, "reply_from": "lunch@you.example.com", "from_parsed": {"name": "Ann", "address": "ann@example.com"}, "to_list": [{"name": null, "address": "you@example.com"}], "cc_list": [], "reply_to_list": [], '
                  . '"headers": "From: Ann <ann@example.com>\\nTo: you@example.com\\nSubject: Lunch on Friday?\\nContent-Type: multipart/mixed;\\n boundary=\\"b1\\"\\n", '
                  . '"headers_list": [{"name": "From", "value": "Ann <ann@example.com>"}, {"name": "To", "value": "you@example.com"}, {"name": "Subject", "value": "Lunch on Friday?"}, {"name": "Content-Type", "value": "multipart/mixed; boundary=\\"b1\\""}], '
                  . '"parts": [{"id": "1", "parent": null, "type": "multipart/alternative", "charset": null, "encoding": null, "size": null, "disposition": null, "filename": null, "content_id": null, "inline": false, "role": "multipart", "attachment": null, "alternative": false}, '
                  . '{"id": "1.1", "parent": "1", "type": "text/plain", "charset": "utf-8", "encoding": "quoted-printable", "size": 22, "disposition": null, "filename": null, "content_id": null, "inline": true, "role": "text", "attachment": null, "alternative": true}, '
                  . '{"id": "1.2", "parent": "1", "type": "text/html", "charset": "utf-8", "encoding": "quoted-printable", "size": 64, "disposition": null, "filename": null, "content_id": null, "inline": true, "role": "html", "attachment": null, "alternative": true}, '
                  . '{"id": "2", "parent": null, "type": "application/pdf", "charset": null, "encoding": "base64", "size": 20480, "disposition": "attachment", "filename": "menu.pdf", "content_id": null, "inline": false, "role": "attachment", "attachment": 1, "alternative": false}]}',
        notes => [ 'A message that is not in the folder answers 404.', '`seen=1` with a read token answers 403: marking is a write.',
                   'Every field earlier releases answered is there with its type unchanged; `headers`, `headers_list`, `parts`, `from_parsed`, `to_list`, `cc_list` and `reply_to_list` are additions.' ],
    },
    {
        id => 'mail-attachment', title => 'Download an attachment', method => 'GET', path => '/mail/messages/:uid/attachments/:n', who => 'signed-in', scope => 'read',
        mcp => 0,                 # bytes in or out: not an MCP tool (docs/api.md "Apps and AI clients")
        summary => 'The bytes of one attachment, by its index from mail-read.',
        description => 'Not JSON: the answer is the file itself, with its own Content-Type and a Content-Disposition naming it, so `curl -OJ` or hearth-cli write it to disk as it was attached.',
        params => [ { name => 'uid', in => 'path', required => 1, about => 'The message\'s UID in the folder.', example => '4120' },
                    { name => 'n', in => 'path', required => 1, about => 'The attachment\'s index from mail-read, 1 for the first.', example => '1' },
                    { name => 'mailbox', in => 'query', about => 'The folder; INBOX when left out.', example => 'INBOX' } ],
        response => '{"note": "the answer is the attachment itself (bytes), not JSON"}',
        notes => [ 'An index the message does not have answers 404.' ],
    },
    {
        id => 'mail-raw', title => 'Download a whole message', method => 'GET', path => '/mail/messages/:uid/raw', who => 'signed-in', scope => 'read',
        summary => 'The message exactly as stored -- every header, every part, byte for byte (an .eml) -- or the same as base64 in JSON.',
        description => 'Not JSON by default: the answer is the message itself, `Content-Type: message/rfc822`, with a Content-Disposition naming it `<subject>.eml` (ASCII in `filename`, the real name in `filename*`) and `X-Hearth-Sha256` the bytes\' SHA-256 -- what "view source", "save as .eml", "forward as attachment" or an import into another mail program needs. A `Range` header is answered with 206 and that slice. '
                     . 'Read with BODY.PEEK[]: the message is not marked read. `format=b64` answers JSON for a client that cannot take bytes: `{uid, mailbox, size, content_type, filename, sha256, encoding: "base64", data}`. '
                     . 'The cap: `features.api.mail_raw_max_mb` (64 MB) -- the size the server keeps is asked first, so a bigger message is refused with 413 without being read. Through the MCP server the tool always answers `format=b64`, under `features.api.mail_raw_mcp_max_kb` (512 KB).',
        params => [ { name => 'uid', in => 'path', required => 1, about => 'The message\'s UID in the folder.', example => '4120' },
                    { name => 'mailbox', in => 'query', about => 'The folder; INBOX when left out.', example => 'INBOX' },
                    { name => 'format', in => 'query', about => 'raw (the bytes, the default) or b64 (base64 in JSON).', example => 'b64' } ],
        response => '{"uid": 4120, "mailbox": "INBOX", "size": 4812, "content_type": "message/rfc822", "filename": "Lunch on Friday.eml", "sha256": "9f2c...e1", "encoding": "base64", "data": "RnJvbTogQW5uIDxhbm5AZXhhbXBsZS5jb20+DQo..."}',
        notes => [ 'A message that is not in the folder answers 404; one over the cap 413 with the sizes in words.', 'Without `format=b64` the answer is the message itself (bytes), not JSON.' ],
    },
    {
        id => 'mail-part', title => 'Download one part of a message', method => 'GET', path => '/mail/messages/:uid/parts/#id', who => 'signed-in', scope => 'read',
        mcp => 0,                 # bytes out: not an MCP tool (docs/api.md "Apps and AI clients")
        summary => 'One MIME part\'s decoded bytes, by its id from mail-read\'s `parts`: the text, the HTML, an inline image, an attached message -- any part.',
        description => 'Not JSON: the part itself, its transfer encoding undone, with its own Content-Type (and its charset, for text). `charset=utf-8` converts a text part to UTF-8 first (the answer then says `charset=utf-8`). '
                     . 'Safe by rule, whatever the part claims: `X-Content-Type-Options: nosniff` and `Content-Security-Policy: default-src \'none\'; sandbox` on every answer, and `Content-Disposition: inline` only for images (png, jpeg, gif, webp, bmp, avif, heic), audio, video, PDF and text/plain -- HTML, SVG, XML and everything else always go as `attachment`, so nothing of a message runs on the API\'s address. `download=1` makes every part an attachment. A `Range` header is answered with 206. '
                     . 'The message is read with BODY.PEEK[] (not marked read), under the same cap as mail-raw.',
        params => [ { name => 'uid', in => 'path', required => 1, about => 'The message\'s UID in the folder.', example => '4120' },
                    { name => 'id', in => 'path', required => 1, about => 'The part\'s id from mail-read\'s parts: its IMAP section number, like 1 or 1.2.', example => '1.2' },
                    { name => 'mailbox', in => 'query', about => 'The folder; INBOX when left out.', example => 'INBOX' },
                    { name => 'charset', in => 'query', about => 'utf-8: a text part converted to UTF-8.', example => 'utf-8' },
                    { name => 'download', in => 'query', about => '1: always Content-Disposition attachment.', example => '1' } ],
        response => '{"note": "the answer is the part itself (bytes), not JSON"}',
        notes => [ 'An id the message does not have answers 404; a multipart container\'s id 400 naming its parts.' ],
    },
    {
        id => 'mail-headers', title => 'Show a message\'s headers', method => 'GET', path => '/mail/messages/:uid/headers', who => 'signed-in', scope => 'read',
        summary => 'The header section alone, as received and as a list -- without fetching the body.',
        description => 'Read with BODY.PEEK[HEADER]: cheap for a big message, and not marked read. `headers` is the header section as received (folded lines kept, LF line ends, UTF-8 where the bytes are, encoded words as written); `headers_list` the same as `{name, value}` in order, unfolded and decoded -- what mail-read answers under the same names.',
        params => [ { name => 'uid', in => 'path', required => 1, about => 'The message\'s UID in the folder.', example => '4120' },
                    { name => 'mailbox', in => 'query', about => 'The folder; INBOX when left out.', example => 'INBOX' } ],
        response => '{"uid": 4120, "mailbox": "INBOX", "headers": "Received: from mx.example.net\\n\\tby mail.example.com; Tue, 29 Dec 2026 10:40:12 +0000\\nFrom: Ann <ann@example.com>\\nSubject: =?UTF-8?Q?Caf=C3=A9?=\\n", "headers_list": [{"name": "Received", "value": "from mx.example.net\\tby mail.example.com; Tue, 29 Dec 2026 10:40:12 +0000"}, {"name": "From", "value": "Ann <ann@example.com>"}, {"name": "Subject", "value": "Caf\u00e9"}]}',
        notes => [ 'A message that is not in the folder answers 404.' ],
    },
    {
        id => 'mail-identities', title => 'List the addresses I may send from', method => 'GET', path => '/mail/identities', who => 'signed-in', scope => 'read',
        summary => 'Every address you may write from: your own (the default), any address at your own domain, your aliases, and any address at a domain whose catch-all is yours.',
        description => 'What a mail app offers in its From menu, and what mail-send\'s `from` accepts. Each item: `address`, `kind`, `name` (the display name the From line carries), `default` (true for your own address), `note` in words, and `identity` -- the one address to put in a From menu for that item (null for a pattern with no single address, and for an alias at a domain whose catch-all is yours: the domain\'s item stands for it). '
                     . 'The kinds: `own` -- your address; `own-domain-pattern` -- `*@<you>.<domain>`: every address at your own domain is yours (the masked addresses you hand out), so any of them may be typed as `from`; `alias` -- an alias an administrator made for you on another domain (not paused, delivering to you); `catch-all-domain` -- `*@<domain>`: everything at that domain reaches you, so any address at it may be `from`, and `identity` suggests `<your name>@<domain>` (null when that address is someone else\'s). '
                     . '`own_domain` repeats the pattern of your own domain (null when your address is not under a mail domain of the realm); `rule` says the same in a sentence. A paused alias or catch-all is not listed (a blocked address of yours may still be written from).',
        response => '{"default": "you@example.com", "own_domain": "*@you.example.com", "items": [{"address": "you@example.com", "kind": "own", "name": "You", "default": true, "note": "your address", "identity": "you@example.com"}, {"address": "*@you.example.com", "kind": "own-domain-pattern", "name": "You", "default": false, "note": "any address at you.example.com: every one reaches your mailbox (your masked addresses)", "identity": null}, {"address": "sales@example.net", "kind": "alias", "name": "You", "default": false, "note": "an alias of yours", "identity": "sales@example.net"}, {"address": "*@example.org", "kind": "catch-all-domain", "name": "You", "default": false, "note": "any address at example.org: its catch-all is yours", "identity": "you@example.org"}], "total": 4, "rule": "you may send from you@example.com, any address at you.example.com, sales@example.net or any address at example.org"}',
        notes => [ 'The same list fills the webmail\'s identities (Settings > Identities) at each sign-in; the mail server enforces the rule at the submission port whatever a client sends.',
                   'Read from the realm\'s accounts, not the mailbox: it answers without a mail server.' ],
    },
    {
        id => 'mail-recipients', title => 'Suggest recipients', method => 'GET', path => '/mail/recipients', who => 'signed-in', scope => 'read',
        summary => 'The people to offer as you type a To, Cc or Bcc: your contacts and the addresses you wrote to lately, merged and ranked.',
        description => 'Two sources, `kinds` says which (both by default): `contacts` -- your address book (the contacts app\'s cards, the trash apart; one row for every email address of a card, `contact_id` the card\'s uid for contacts-get, `label` the address\'s type such as work or home, `favorite` true for a starred card); `recent` -- the addresses you wrote to, from the To, Cc and Bcc lines of the newest 300 messages of your Sent folder, scored by how often and how lately (each message counts half as much for every 30 days of its age; `last_used` the newest). Your own addresses are never suggested from Sent: your address, any address at your own domain, your aliases (blocked ones too) and any address at a domain whose catch-all is yours. '
                     . 'A contact you also wrote to is one row with `source` contact, the card\'s name and your last use. Matching ignores case and accents: `q` matches the name, the address or the company from its start, or every word typed starts a word of them (`ann ot` finds Ann Other, `exa` ann@example.com). '
                     . 'Ranked: an exact match first (the whole address or name), then a prefix of the name, address or company, then a word prefix; within each, favorites, then how often and how lately, then the name. An empty `q` answers the top rows by the same order -- what a phone shows before anything is typed. `total` counts every match, `items` holds `limit` of them. '
                     . '`unavailable` names a source that could not answer (its reason in words; empty when both did): the other source\'s rows still come. Every answer says `Cache-Control: no-store`.',
        params => [ { name => 'q', in => 'query', about => 'What was typed so far: 0 to 100 characters.', example => 'ann' },
                    { name => 'limit', in => 'query', about => 'How many, 8 by default, 25 at most.', example => '8' },
                    { name => 'kinds', in => 'query', about => 'contacts, recent, or both separated by a comma (the default).', example => 'contacts,recent' } ],
        response => '{"items": [{"name": "Ann Other", "address": "ann@example.com", "source": "contact", "last_used": "2026-12-28T16:02:11Z", "contact_id": "8d2e1f", "label": "work", "favorite": true}, {"name": "Annabel Lee", "address": "annabel@example.org", "source": "recent", "last_used": "2026-12-20T09:15:00Z", "contact_id": null, "label": null, "favorite": false}], "total": 2, "q": "ann", "unavailable": {}}',
        notes => [ 'Each source is read once a minute at most per account and kept that long on the API node (a card added shows within a minute); the answer itself is never kept, and the words of `q` are never logged.',
                   'A `q` over 100 characters, or a `kinds` that is neither contacts nor recent, answers 400; more than 10 calls a second from one account 429 with `Retry-After`.',
                   'When neither source can answer, the first one\'s reason: 503 (no contacts node, no mail server known) or 502.' ],
    },
    # BEGIN pim-contacts-identities: the person's identities as the webmail keeps them (docs/webmail.md "Your identities, over the API and on the account page")
    {
        id => 'mail-identity-list', title => 'List my identities', method => 'GET', path => '/mail/identities/list', who => 'signed-in', scope => 'read',
        summary => 'Your identities -- each From line with its name, organization, reply-to, Bcc and signature -- as the webmail keeps them, the default first.',
        description => 'The rows of the webmail\'s Settings > Identities, the same ones the account page\'s "Your identities" shows and changes. Before answering, the list is filled in as a sign-in to the webmail fills it (one identity for every address mail-identities gives an identity address for; never one you removed, never over your names and signatures), so an app sees every address even before the webmail was opened. Each item: `id` (what the other mail-identity abilities take), `email`, `name`, `organization`, `reply_to`, `bcc`, `signature` (text; `html_signature` true when it is HTML), `default` (the one a new message starts from), `made_by` (`hearth` -- filled in by the realm -- or `you`), `changed`. `q` filters by address or name (an account with a thousand aliases has a thousand identities); `limit` and `offset` page.',
        params => [ { name => 'q', in => 'query', about => 'Part of an address or a name.', example => 'shop' },
                    { name => 'limit', in => 'query', about => 'How many, 100 by default, 500 at most.', example => '100' },
                    { name => 'offset', in => 'query', about => 'Skip this many (the previous answer\'s `next`).', example => '0' } ],
        response => '{"items": [{"id": 40, "email": "you@example.com", "name": "You", "organization": "", "reply_to": "", "bcc": "", "signature": "", "html_signature": false, "default": true, "made_by": "you", "changed": "2026-12-20T09:00:00Z"}, {"id": 41, "email": "shop@you.example.com", "name": "You", "organization": "", "reply_to": "", "bcc": "", "signature": "-- \\nYou", "html_signature": false, "default": false, "made_by": "you", "changed": "2026-12-28T10:00:00Z"}], "total": 2, "offset": 0, "limit": 100, "next": null, "default": "you@example.com", "synced": 0}',
        notes => [ 'A realm without the webmail answers 404; a node that cannot reach the webmail\'s identities 503 with the fix (sudo hearth apply on a webmail node).',
                   'An account that never opened the webmail gets its webmail user here, as its first sign-in there would make it (409 in words when the realm\'s webmail has no user yet to copy the mail server from).' ],
    },
    {
        id => 'mail-identity', title => 'Show an identity', method => 'GET', path => '/mail/identities/:id', who => 'signed-in', scope => 'read',
        summary => 'One identity, every field.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The identity\'s id, from mail-identity-list.', example => '41' } ],
        response => '{"id": 41, "email": "shop@you.example.com", "name": "You", "organization": "", "reply_to": "", "bcc": "", "signature": "-- \\nYou", "html_signature": false, "default": false, "made_by": "you", "changed": "2026-12-28T10:00:00Z"}',
        notes => [ 'An id that is not one of your identities answers 404.' ],
    },
    {
        id => 'mail-identity-create', title => 'Add an identity', method => 'POST', path => '/mail/identities', who => 'signed-in', scope => 'write', status => 201,
        summary => 'A new From line: an address you may write from, with its name, reply-to, Bcc and signature.',
        description => 'The address must be one you may write from (mail-identities: your own, any address at your own domain, your aliases, any address at a domain whose catch-all is yours) -- the rule the mail server enforces when you send -- and not one you have an identity for already. A field left out is empty; `name` is your display name when left out. `default: true` makes it the identity new messages start from.',
        params => [ { name => 'email', in => 'body', required => 1, about => 'The address.', example => 'shop@you.example.com' },
                    { name => 'name', in => 'body', about => 'The name on the From line, 128 characters at most.', example => 'You' },
                    { name => 'organization', in => 'body', about => 'The organization.', example => '' },
                    { name => 'reply_to', in => 'body', about => 'Where replies go: an address (several with commas), or empty.', example => '' },
                    { name => 'bcc', in => 'body', about => 'An address every message from this identity is copied to (several with commas), or empty.', example => '' },
                    { name => 'signature', in => 'body', about => 'The signature, 20000 characters at most.', example => "-- \nYou" },
                    { name => 'html_signature', in => 'body', about => 'true: the signature is HTML.', example => 'false' },
                    { name => 'default', in => 'body', about => 'true: make it the default.', example => 'false' } ],
        response => '{"id": 41, "email": "shop@you.example.com", "name": "You", "organization": "", "reply_to": "", "bcc": "", "signature": "-- \\nYou", "html_signature": false, "default": false, "made_by": "you", "changed": "2026-12-28T10:00:00Z"}',
        notes => [ 'An address that is not yours answers 400 with what you may write from; one you have an identity for 409.' ],
    },
    {
        id => 'mail-identity-update', title => 'Change an identity', method => 'PATCH', path => '/mail/identities/:id', who => 'signed-in', scope => 'write',
        summary => 'Change what is given of an identity -- name, organization, reply-to, Bcc, signature, the address -- or make it the default.',
        description => 'A key given is set, one left out is kept; an empty string clears a field. `default: true` makes it the default (the old default stops being one); `default: false` on the default answers 400 -- make another one the default instead. A new `email` is held to the rule of mail-identity-create. The realm never writes over what you set here.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The identity\'s id.', example => '41' },
                    { name => 'name', in => 'body', about => 'The name on the From line.', example => 'You at the shop' },
                    { name => 'organization', in => 'body', about => 'The organization.', example => '' },
                    { name => 'reply_to', in => 'body', about => 'Where replies go, or empty.', example => '' },
                    { name => 'bcc', in => 'body', about => 'A copy of every message to this address, or empty.', example => '' },
                    { name => 'signature', in => 'body', about => 'The signature.', example => "-- \nYou" },
                    { name => 'html_signature', in => 'body', about => 'true: the signature is HTML.', example => 'false' },
                    { name => 'email', in => 'body', about => 'Another address you may write from.', example => 'shop@you.example.com' },
                    { name => 'default', in => 'body', about => 'true: make it the default.', example => 'true' } ],
        response => '{"id": 41, "email": "shop@you.example.com", "name": "You at the shop", "organization": "", "reply_to": "", "bcc": "", "signature": "-- \\nYou", "html_signature": false, "default": false, "made_by": "you", "changed": "2026-12-28T10:00:00Z"}',
    },
    {
        id => 'mail-identity-delete', title => 'Remove an identity', method => 'DELETE', path => '/mail/identities/:id', who => 'signed-in', scope => 'write',
        summary => 'The identity goes from the From menu -- and stays gone: the realm does not fill it in again.',
        description => 'Removed the way the webmail removes one. The address stays yours to write from (any mail client may still use it); only the From line with its name and signature goes. The default identity cannot be removed: make another one the default first.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The identity\'s id.', example => '41' } ],
        response => '{"id": 41, "removed": true}',
        notes => [ 'The default answers 409; an id that is not yours 404.' ],
    },
    # END pim-contacts-identities
    {
        id => 'mail-send', title => 'Send a message', method => 'POST', path => '/mail/send', who => 'signed-in', scope => 'write', status => 202,
        summary => 'Send plain text from one of your own addresses, with files attached or not; a copy lands in Sent.',
        description => 'The message goes out through the realm\'s submission port as you: the Date and Message-ID set here, the text as UTF-8, and with attachments as multipart/mixed, each file its own part. '
                     . 'The body has two shapes. A JSON object with the fields below, plus `attachments` -- a list of `{"drive_id": <id>}` naming files already in your drive (drive-list says the ids), attached as they are -- or `drive_id` repeated; '
                     . 'or `multipart/form-data` (as drive-upload takes it) with the same text fields, one or more parts named `file` (each part\'s filename and content type are the attachment\'s) and `drive_id` fields beside them. '
                     . '`from` is one of the addresses that are yours -- your address, anything at your own domain, an alias or any address at a domain whose catch-all is yours (what mail-identities lists) -- or left out for your address; any other answers 400 with a sentence naming what you may use. A blocked address of yours may still be written from. The display name on the From line is your account\'s, unless `from` is `Name <address>`. '
                     . 'Recipients are taken as people and mail clients write them (docs/api.md "Names and addresses"): each of `to`, `cc`, `bcc` a list or one string, a string holding one or several -- `ann@example.com`, `Ann <ann@example.com>`, `"Example, Ann" <ann@example.com>`, Outlook\'s `Example, Ann <ann@example.com>; Bob <bob@example.org>` -- or `{name, address}` objects; the headers carry the names (quoted or RFC 2047 encoded as needed), the envelope only the bare addresses.',
        params => [ { name => 'to', in => 'body', about => 'The recipients: a list, or one string; each entry an address, Name <address>, or several separated by commas or semicolons. Required, unless draft_uid sends a saved draft.', example => '["Ann Example <ann@example.com>", "bob@example.org"]' },
                    { name => 'cc', in => 'body', about => 'Copy recipients, a list (or one string) like to.', example => '[]' },
                    { name => 'bcc', in => 'body', about => 'Blind copies, a list (or one string) like to (delivered, not written in the headers).', example => '[]' },
                    { name => 'subject', in => 'body', about => 'The subject line.', example => 'Lunch on Friday?' },
                    { name => 'text', in => 'body', about => 'The message, plain text.', example => 'The menu is attached.' },
                    { name => 'from', in => 'body', about => 'One of your own addresses, or Name <address> with one; yours when left out.', example => 'shop@you.example.com' },
                    { name => 'in_reply_to', in => 'body', about => 'The Message-ID this answers, for a reply.', example => '<a1b2c3@example.com>' },
                    { name => 'file', in => 'body', type => 'file', about => 'A file to attach, as a multipart part named file (the body is then multipart/form-data); one or more.', example => '@menu.pdf' },
                    { name => 'drive_id', in => 'body', about => 'The id of a file in your drive to attach as it is (from drive-list), repeatable; `attachments`, a JSON list of {"drive_id": <id>}, says the same.', example => 57 },
                    { name => 'draft_uid', in => 'body', about => 'The uid of a saved draft (from mail-drafts) to send as it is, then delete; given alone, without the other fields.', example => 12 },
                    { name => 'from_chosen', in => 'body', about => 'true or false: the From is the person\'s choice: the realm keeps it as written. True when `from` is given, false otherwise; false lets the realm\'s reply identity pick the masked address the original came to.', example => 'true' } ],
        body => '{"to": ["ann@example.com"], "subject": "Lunch on Friday?", "text": "The menu is attached.", "attachments": [{"drive_id": 57}]}',
        curl => "curl -s -X POST '\$b/api/v1/mail/send' \\\n  -H \"Authorization: Bearer \$TOKEN\" \\\n  -H 'Content-Type: application/json' \\\n  -d '{\"to\": [\"ann\@example.com\"], \"subject\": \"Lunch on Friday?\", \"text\": \"The menu is attached.\", \"attachments\": [{\"drive_id\": 57}]}'\n# a file from this machine goes as a form: the same fields, the file as a part named file (-F file=\@... may repeat)\ncurl -s -X POST '\$b/api/v1/mail/send' \\\n  -H \"Authorization: Bearer \$TOKEN\" \\\n  -F to=ann\@example.com -F 'subject=Lunch on Friday?' -F 'text=The menu is attached.' -F file=\@menu.pdf",
        perl => "use Mojo::UserAgent;\nmy \$ua  = Mojo::UserAgent->new;\nmy \$res = \$ua->post('\$b/api/v1/mail/send' => {Authorization => \"Bearer \$ENV{TOKEN}\"} => form => {to => 'ann\@example.com', subject => 'Lunch on Friday?', text => 'The menu is attached.', file => {file => 'menu.pdf'}})->result;\ndie \$res->json->{error} // \$res->message unless \$res->is_success;\nprint \$res->body;",
        response => '{"message_id": "<1766572812.8f3a@you.example.com>", "from": "shop@you.example.com", "from_chosen": true, "to": ["ann@example.com"], "cc": [], "bcc": [], "to_list": [{"name": "Ann Example", "address": "ann@example.com"}], "cc_list": [], "bcc_list": [], "queued": "2.0.0 Ok: queued as 4F2B1C0D3E", "saved_to": "Sent", "attachments": [{"name": "menu.pdf", "type": "application/pdf", "size": 20480, "drive_id": 57}], "size": 28912}',
        notes => [ 'Up to 100 recipients in all; a piece that is not an address answers 400 naming it (`to: \'xyz\' is not an address`), a name with a control character in it 400 too; one the server refuses answers 400 with the server\'s words. Duplicates go once.',
                   '`to`, `cc`, `bcc` in the answer stay lists of the bare addresses; `to_list`, `cc_list`, `bcc_list` carry the names ([{name, address}], name null when none was given).',
                   'The attachments may add up to 36 MB in one message (the mail server takes 50 MB once they are encoded) and 50 files; beyond that 413 with a sentence. The request itself is capped at 64 MB by the site. A `drive_id` that is not a file of yours answers 404; the answer lists what was attached (`attachments`: name, type, size, the drive id) and the message\'s size on the wire.',
                   'A reply to mail that came to one of your masked addresses leaves from that address by itself when `in_reply_to` names it and the reply identity is on in the realm (docs/mail.md, "Reply from the alias") -- unless the From was chosen: a request that names `from` (or says `from_chosen: true`) goes out From exactly that address, your own one included. Send `from_chosen: false` with a From you only defaulted to let the realm decide; mail-read\'s `reply_from` is the address it would pick. The answer says `from_chosen`.',
                   '`{"draft_uid": 12}` (with `from_chosen` beside it, or what the draft was saved with) sends a draft saved with mail-draft-save (or by webmail) as it is -- its recipients, the Bcc line into the envelope only, its text and its own attachments -- with a new Date and Message-ID and the From line set as above, then deletes it; the answer carries `draft_uid` and `draft_deleted`. draft_uid with any other field answers 400 (one or the other); a draft that is not there 404; a draft with no recipient 400.',
                   'The send is audited (`mail.sent`: from, how many recipients, how many attachments, the Message-ID -- never the text).' ],
    },
# ---- drafts: the Drafts folder, as webmail keeps them ----
    {
        id => 'mail-drafts', title => 'List my drafts', method => 'GET', path => '/mail/drafts', who => 'signed-in', scope => 'read',
        summary => 'The drafts in the Drafts folder, newest first: who they are for, the subject, the size -- never the text.',
        description => 'The Drafts folder is the one the mail server flags \\Drafts, else the one named Drafts; it is made when there is none. Drafts saved by webmail are here too. Read one whole with mail-read (`mailbox` = the answer\'s `mailbox`); change one with mail-draft-save and its `uid`; send one with mail-send and `draft_uid`.',
        params => [ { name => 'limit', in => 'query', about => 'How many, 50 by default, 200 at most.', example => '50' },
                    { name => 'before', in => 'query', about => 'Only drafts with a uid below this one (the `next` of the last answer).', example => '40' } ],
        response => '{"mailbox": "Drafts", "items": [{"uid": 12, "subject": "Lunch on Friday?", "to": "ann@example.com", "cc": null, "bcc": null, "date": "2026-12-26T10:00:00Z", "size": 612, "has_attachments": false, "to_list": [{"name": null, "address": "ann@example.com"}], "cc_list": [], "bcc_list": []}], "total": 1, "next": null}',
    },
    {
        id => 'mail-draft-save', title => 'Save a draft', method => 'POST', path => '/mail/drafts', who => 'signed-in', scope => 'write',
        summary => 'Keep a message being written in the Drafts folder -- a new draft, or one that replaces an earlier draft by its uid.',
        description => 'The fields are mail-send\'s, and every one may be left out (a draft may have no recipient yet). The draft is stored as the message it would be -- the From line, To, Cc and a Bcc line, the subject, the text -- with the \\Draft and \\Seen flags. '
                     . 'IMAP changes no message in place, so a save with `uid` stores the new draft and then deletes the old one: the answer\'s `uid` is the new draft\'s, the one to send or save over next time. '
                     . 'Attachments are not in this version: a draft holds text only (a `file` part, `drive_id` or `attachments` answers 400 with a sentence) -- attach the files when you send with mail-send\'s fields.',
        params => [ { name => 'uid', in => 'body', about => 'The uid of an earlier draft this one replaces (from mail-drafts or an earlier save).', example => 12 },
                    { name => 'to', in => 'body', about => 'The recipients as mail-send takes them: a list, or one string; addresses, Name <address>, or several separated by commas or semicolons.', example => '["Ann Example <ann@example.com>"]' },
                    { name => 'cc', in => 'body', about => 'Copy recipients, a list (or one string) like to.', example => '[]' },
                    { name => 'bcc', in => 'body', about => 'Blind copies, a list (or one string) like to (kept in the draft, never in the message sent).', example => '[]' },
                    { name => 'subject', in => 'body', about => 'The subject line.', example => 'Lunch on Friday?' },
                    { name => 'text', in => 'body', about => 'The message so far, plain text.', example => 'Noon at the usual place?' },
                    { name => 'from', in => 'body', about => 'One of your own addresses, or Name <address> with one; yours when left out.', example => 'shop@you.example.com' },
                    { name => 'in_reply_to', in => 'body', about => 'The Message-ID this answers, for a reply.', example => '<a1b2c3@example.com>' },
                    { name => 'from_chosen', in => 'body', about => 'true or false: the From is the person\'s choice (kept when the draft is sent); true when `from` is given.', example => 'true' } ],
        body => '{"to": ["ann@example.com"], "subject": "Lunch on Friday?", "text": "Noon at the usual place?"}',
        response => '{"uid": 13, "mailbox": "Drafts", "replaced": 12, "message_id": "<1766742000.9c1d@you.example.com>", "from_chosen": false, "size": 612}',
        notes => [ '`replaced` is the uid of the draft deleted (null for a new one). A `uid` that is no draft answers 404 and nothing is saved.',
                   'An address that is not an address answers 400, a `from` that is not yours 400 (the rule mail-send keeps).' ],
    },
    {
        id => 'mail-draft-delete', title => 'Delete a draft', method => 'DELETE', path => '/mail/drafts/:uid', who => 'signed-in', scope => 'write',
        summary => 'Throw a draft away: it is gone for good, not moved to the Trash.',
        params => [ { name => 'uid', in => 'path', required => 1, about => 'The draft\'s uid (from mail-drafts).', example => '12' } ],
        response => '{"uid": 12, "mailbox": "Drafts", "deleted": true}',
        notes => [ 'A uid that is no draft answers 404.' ],
    },
    {
        id => 'mail-move', title => 'Move a message', method => 'POST', path => '/mail/messages/:uid/move', who => 'signed-in', scope => 'write',
        summary => 'Move one message to another folder.',
        description => 'The folder is made when it does not exist. The message gets a new UID in the folder it lands in; `new_uid` says it when the server tells.',
        params => [ { name => 'uid', in => 'path', required => 1, about => 'The message\'s UID in the folder it is in.', example => '4120' },
                    { name => 'mailbox', in => 'body', about => 'The folder it is in; INBOX when left out.', example => 'INBOX' },
                    { name => 'to', in => 'body', required => 1, about => 'The folder to move it to.', example => 'Archive' } ],
        response => '{"uid": 4120, "mailbox": "INBOX", "to": "Archive", "new_uid": 88}',
    },
    {
        id => 'mail-flag', title => 'Set the flags of a message', method => 'POST', path => '/mail/messages/:uid/flags', who => 'signed-in', scope => 'write',
        summary => 'Mark a message read or unread, flagged or not, answered or not.',
        description => 'Each key given is set true or false; one left out is kept. The answer is the message\'s flags as they are afterwards.',
        params => [ { name => 'uid', in => 'path', required => 1, about => 'The message\'s UID in the folder.', example => '4120' },
                    { name => 'mailbox', in => 'body', about => 'The folder; INBOX when left out.', example => 'INBOX' },
                    { name => 'seen', in => 'body', about => 'true: read; false: unread.', example => 'true' },
                    { name => 'flagged', in => 'body', about => 'true: flagged (starred); false: not.', example => 'false' },
                    { name => 'answered', in => 'body', about => 'true: answered; false: not.', example => 'false' } ],
        response => '{"uid": 4120, "mailbox": "INBOX", "flags": {"seen": true, "flagged": false, "answered": false, "draft": false}}',
        notes => [ 'Nothing to change (no key given) answers 400.' ],
    },
    {
        id => 'mail-delete', title => 'Delete a message', method => 'DELETE', path => '/mail/messages/:uid', who => 'signed-in', scope => 'write',
        summary => 'Move a message to the Trash; a message already in the Trash is deleted for good.',
        description => 'What a mail client\'s Delete does: the message goes to the Trash folder (made when missing), and from the Trash itself it is gone for good -- that step is audited (`mail.deleted`).',
        params => [ { name => 'uid', in => 'path', required => 1, about => 'The message\'s UID in the folder.', example => '4120' },
                    { name => 'mailbox', in => 'query', about => 'The folder; INBOX when left out.', example => 'INBOX' } ],
        response => '{"uid": 4120, "mailbox": "INBOX", "trashed": true, "to": "Trash", "new_uid": 9, "deleted": false}',
    },
    {
        id => 'mail-usage', title => 'Show my mailbox use', method => 'GET', path => '/mail/usage', who => 'signed-in', scope => 'read',
        summary => 'How much the mailbox holds against its limit, live from the mail server, and the folder counts.',
        description => '`bytes` and `limit_bytes` come from the mail server\'s quota as it stands now (null when it keeps none); `messages` and `unseen` sum the folders. `limits` and `usage` are what the account ability says, counted by the realm on its own clock.',
        response => '{"bytes": 3145728, "limit_bytes": 1099511627776, "percent": 0, "messages": 127, "unseen": 3, "mailboxes": 2, "limits": {"mail": {"limit_mb": 1048576, "own_limit": false, "over": false}}, "usage": {"mail": {"bytes": 3145728, "messages": 127, "counted_ago": 60}}}',
    },
);

# ---- the drive, notes and search: relayed to the apps' own routes (Hearth::API::Relay; docs/api.md "Drive", "Notes", "Search") --------------
my $RELAYED = 'The answer is the drive app\'s own, relayed as it is: its status, its JSON, its words.';
# every item of the drive's answers carries its id (docs/drive.md "The layout on disk": the row's own, stable across renames and
# moves), parent_id, is_dir, kind, size, modified and created (ISO 8601 UTC)
my $IDS = 'Each item carries `id` and `parent_id` (the row\'s own, which a rename or a move never changes), `is_dir`, `kind`, `size`, `modified` and `created` (ISO 8601, UTC).';
my $BY_ID = 'Named by `path` or by `id` (an item\'s id from drive-list or drive-find); an id that is not one of your items answers 404, whoever\'s it is.';
my @DRIVE = (
    {
        id => 'drive-list', title => 'List a folder', method => 'GET', path => '/drive/list', who => 'signed-in', scope => 'read',
        summary => 'What is in one folder of your drive: its folders first, then its files, in listing order.',
        description => 'Every entry of the folder, folders first (alphabetical regardless of case) then files, each with its name, its path inside your folder (`rel`), its kind (`folder`, or what the quick view knows of a file: image, video, pdf, text, or null), its size (null for a folder), `is_dir` and `modified` (ISO 8601, UTC). ' . $IDS . ' Names starting with a dot (macOS\'s `._*` and `.DS_Store`, what a synced device hid) are left out unless `all=1`. At most 20,000; `truncated` says when there were more. ' . $RELAYED,
        params => [ { name => 'path', in => 'query', about => 'The folder, relative to your top folder; empty or left out for the top (this or id).', example => 'Photos' },
                    { name => 'id', in => 'query', about => 'The folder\'s id instead of its path (from an earlier listing).', example => '12' },
                    { name => 'viewable', in => 'query', about => '1: only the files the quick view can show, no folders (the page\'s own use).', example => '1' },
                    { name => 'all', in => 'query', about => '1: the dot names too (._*, .DS_Store), which the page leaves out.', example => '1' } ],
        response => '{"total": 3, "truncated": false, "items": [{"id": 41, "parent_id": 12, "name": "2026", "rel": "Photos/2026", "kind": "folder", "size": null, "is_dir": true, "modified": "2026-12-01T09:12:44Z", "created": "2026-11-30T20:00:00Z"}, {"id": 57, "parent_id": 12, "name": "a.jpg", "rel": "Photos/a.jpg", "kind": "image", "size": 123456, "is_dir": false, "modified": "2026-12-20T18:03:10Z", "created": "2026-12-20T18:03:10Z"}, {"id": 58, "parent_id": 12, "name": "notes.txt", "rel": "Photos/notes.txt", "kind": "text", "size": 1024, "is_dir": false, "modified": "2026-12-21T07:40:00Z", "created": "2026-12-21T07:40:00Z"}]}',
        notes => [ 'A folder that is not there answers 404 `{"error": "no such folder"}`; a path that will not do (`..`, a control character, the trash) 400.',
                   'Every drive ability answers 503 `{"error": "no node runs drive in this realm"}` when the realm has no drive node, 502 when none of them can be reached, and 503 `{"error": "Drive is being upgraded, back in a few minutes"}` (Retry-After) while `hearth drive maintenance` is on.' ],
    },
    {
        id => 'drive-tree', title => 'List the sub-folders', method => 'GET', path => '/drive/tree', who => 'signed-in', scope => 'read',
        summary => 'The sub-folders of a folder, and whether each has folders of its own.',
        description => 'Each folder carries its `id`, `parent_id`, `is_dir`, `kind` ("folder"), `modified` and `created` too. The folder is named by `dir` (a path) or by `id`.',
        params => [ { name => 'dir', in => 'query', about => 'The folder; empty or left out for the top (this or id).', example => 'Photos' },
                    { name => 'id', in => 'query', about => 'The folder\'s id instead of its path.', example => '12' } ],
        response => '{"dir": "Photos", "folders": [{"id": 41, "parent_id": 12, "name": "2026", "rel": "Photos/2026", "children": true, "is_dir": true, "kind": "folder", "modified": "2026-12-01T09:12:44Z", "created": "2026-11-30T20:00:00Z"}, {"id": 42, "parent_id": 12, "name": "Scans", "rel": "Photos/Scans", "children": false, "is_dir": true, "kind": "folder", "modified": "2026-12-01T09:12:44Z", "created": "2026-11-30T20:00:00Z"}]}',
    },
    {
        id => 'drive-item', title => 'Show a file\'s facts', method => 'GET', path => '/drive/item', who => 'signed-in', scope => 'read',
        summary => 'What one file (or folder) says about itself: size, when changed, its type, and what the drive\'s index read from it.',
        description => 'For a file the index has read (a photo\'s camera and date, a document\'s title, people and tags): `indexed` true, `rows` the facts as the details pane shows them, `bar` the one-line summary, `taken` the photo\'s date. A file not read yet is read now. A folder answers its name and when it changed. ' . $BY_ID . ' ' . $IDS,
        params => [ { name => 'path', in => 'query', about => 'The file or folder inside your drive (this or id).', example => 'Photos/a.jpg' },
                    { name => 'id', in => 'query', about => 'The item\'s id instead of its path.', example => '57' } ],
        response => '{"id": 57, "parent_id": 12, "path": "Photos/a.jpg", "name": "a.jpg", "is_dir": false, "kind": "image", "size": 123456, "mtime": 1766486412, "modified": "2026-12-20T18:03:10Z", "created": "2026-12-20T18:03:10Z", "mime": "image/jpeg", "indexed": true, "taken": "2026-12-20 10:15", "bar": "4000 x 3000", "rows": [{"label": "Camera", "text": "A camera", "sensitive": false}], "people": [], "tags": []}',
        notes => [ 'Neither path nor id given answers 400; an unknown one 404.' ],
    },
    {
        id => 'drive-find', title => 'Find files', method => 'GET', path => '/drive/find', who => 'signed-in', scope => 'read',
        summary => 'Files and folders anywhere in your drive whose name -- or whose facts, once indexed -- hold the words.',
        description => 'The drive\'s index answers once your folder has been swept (words match the facts too: a camera, a place, a tag, a person), else the folder is walked; `indexed` says which. Newest first; `limit` 20 by default, 200 at most. The filters (`kind`, `camera`, `person`, `tag`, `since`, `until`) narrow by the facts.',
        params => [ { name => 'q', in => 'query', about => 'The words.', example => 'holiday' }, { name => 'limit', in => 'query', about => 'How many, 20 by default, 200 at most.', example => '20' },
                    { name => 'kind', in => 'query', about => 'image, video, audio, pdf, doc or archive.', example => 'image' }, { name => 'camera', in => 'query', about => 'Part of the camera\'s name.', example => 'Pixel' },
                    { name => 'person', in => 'query', about => 'A person the index knows in a photo.', example => 'Ada' }, { name => 'tag', in => 'query', about => 'A tag.', example => 'beach' },
                    { name => 'since', in => 'query', about => 'Changed since this unix time.', example => '1766000000' }, { name => 'until', in => 'query', about => 'Changed until this unix time.', example => '1767000000' } ],
        response => '{"total": 1, "more": false, "truncated": false, "indexed": true, "hits": [{"id": 57, "parent_id": 12, "name": "a.jpg", "rel": "Photos/a.jpg", "is_dir": false, "size": 123456, "mtime": 1766486412, "modified": "2026-12-20T18:03:10Z", "created": "2026-12-20T18:03:10Z", "kind": "image"}]}',
        notes => [ 'Each hit carries `id` and `parent_id` (the row\'s), `modified` and `created` as drive-list says them.' ],
    },
    {
        id => 'drive-download', title => 'Download a file', method => 'GET', path => '/drive/file', who => 'signed-in', scope => 'read',
        mcp => 0,                 # bytes in or out: not an MCP tool (docs/api.md "Apps and AI clients")
        summary => 'The file\'s bytes, as the drive serves them.',
        description => 'The answer is the file itself: its Content-Type, `Content-Disposition: attachment; filename=...`, its length and an `ETag` come from the drive, and Range requests work as there. Ten minutes are allowed for it. ' . $BY_ID,
        params => [ { name => 'path', in => 'query', about => 'The file inside your drive (this or id).', example => 'Photos/a.jpg' },
                    { name => 'id', in => 'query', about => 'The file\'s id instead of its path.', example => '57' } ],
        response => '"the file\'s bytes, with the drive\'s Content-Type and Content-Disposition (attachment; filename=a.jpg)"',
        curl => "curl -s -OJ '\$b/api/v1/drive/file?path=Photos%2Fa.jpg' \\\n  -H \"Authorization: Bearer \$TOKEN\"       # -OJ: saved under the name the drive gives",
        perl => "use Mojo::UserAgent;\nmy \$ua  = Mojo::UserAgent->new;\nmy \$res = \$ua->get('\$b/api/v1/drive/file?path=Photos%2Fa.jpg' => {Authorization => \"Bearer \$ENV{TOKEN}\"})->result;\ndie \$res->json->{error} // \$res->message unless \$res->is_success;\n\$res->save_to('a.jpg');",
        notes => [ 'No such file answers 404 `{"error": "no such file"}`; a folder is not a file (404): drive-zip takes a folder.' ],
    },
    {
        id => 'drive-upload', title => 'Upload files', method => 'POST', path => '/drive/upload', who => 'signed-in', scope => 'write',
        mcp => 0,                 # bytes in or out: not an MCP tool (docs/api.md "Apps and AI clients")
        summary => 'One or more files into a folder, as multipart/form-data.',
        description => 'The body is `multipart/form-data`, as a browser sends a form: `dir` the folder (empty for the top), one `file` part per file, and with `tree=1` a part\'s filename may carry a path inside the folder (`Trip/Day 1/a.jpg`: the folders are made on the way; `folder` parts name empty folders to make). A file bigger than the drive allows (`features.drive.max_file_mb`), over your quota, or with a name that will not do is skipped and named in `skipped`; the rest go in. The API takes bodies up to 64 MB in one request. '
                     . 'A name already in the folder is settled by `on_conflict` (a form field, or in the query): `replace` (the default) puts the new bytes into that file, `rename` gives the new one the next free name -- `a (2).jpg`, `a (3).jpg` ... -- and `fail` answers 409 naming the taken names before anything is written. Each item says the `name` it got, `requested_name` (the one it came with) and `renamed`.',
        params => [ { name => 'dir', in => 'body', about => 'The folder to upload into; empty for the top (this or id).', example => 'Photos' },
                    { name => 'id', in => 'body', about => 'The folder\'s id instead of its path.', example => '12' },
                    { name => 'file', in => 'body', type => 'file', required => 1, about => 'The file(s): one or more multipart parts named file.', example => '@a.jpg' },
                    { name => 'tree', in => 'body', about => '1: the filenames carry paths inside the folder.', example => '0' },
                    { name => 'folder', in => 'body', about => 'With tree=1: an empty folder to make (may repeat).', example => 'Trip/Empty' },
                    { name => 'on_conflict', in => 'body', about => 'A name already there: replace (the default: a file of that name takes the new bytes and keeps its id), rename (the file goes in as \'name (2).ext\', (3) ..., the numbering drive-copy uses) or fail (409 with a sentence, nothing written).', example => 'rename' } ],
        body_type => 'multipart/form-data', body => "dir=Photos\nfile=\@a.jpg\nfile=\@b.jpg",
        curl => "curl -s -X POST '\$b/api/v1/drive/upload' \\\n  -H \"Authorization: Bearer \$TOKEN\" \\\n  -F dir=Photos -F file=\@a.jpg -F file=\@b.jpg",
        perl => "use Mojo::UserAgent;\nmy \$ua  = Mojo::UserAgent->new;\nmy \$res = \$ua->post('\$b/api/v1/drive/upload' => {Authorization => \"Bearer \$ENV{TOKEN}\"} => form => {dir => 'Photos', file => {file => 'a.jpg'}})->result;\ndie \$res->json->{error} // \$res->message unless \$res->is_success;\nprint \$res->body;",
        response => '{"ok": true, "uploaded": 2, "folders": 0, "skipped": [], "notice": "2 files uploaded.", "items": [{"id": 57, "path": "Photos/a.jpg", "name": "a.jpg", "size": 123456, "renamed": false, "requested_name": "a.jpg"}, {"id": 59, "path": "Photos/b (2).jpg", "name": "b (2).jpg", "size": 234567, "renamed": true, "requested_name": "b.jpg"}], "on_conflict": "rename"}',
        notes => [ 'A body that is not multipart answers 400; a folder that is not there 404; an on_conflict that is not replace, rename or fail 400.', '`items` is the id, path, name and size of each file that went in, with `renamed` (true when on_conflict=rename gave it another name) and `requested_name`.',
                   'on_conflict=fail with a name taken answers 409 `{"error": "There is already something called a.jpg there (on_conflict=fail): nothing was uploaded."}`.' ],
    },
    # an upload in parts, for a file over the request cap (docs/drive.md "Large files"): start, the parts, finish -- or cancel
    {
        id => 'drive-upload-start', title => 'Start an upload in parts', method => 'POST', path => '/drive/uploads', who => 'signed-in', scope => 'write', status => 201,
        summary => 'Begin a file too big for one request: say where it goes, its name and size, and get an upload id and the part size.',
        description => 'The API takes 64 MB in one request; a bigger file comes in parts. Start here with the folder (`parent_id`, or `path`), the file\'s name and its size in bytes -- and its SHA-256 when you have it, which finish then checks -- '
                     . 'and get `upload_id`, `part_size` (32 MB unless the realm set another) and `parts`, how many to send. Then PUT every part with drive-upload-part and call drive-upload-finish. The parts are kept a day (`expires`); an upload not finished by then is dropped. '
                     . 'A file of that name in the folder is replaced at the finish (it keeps its id); a folder of that name answers 409 -- unless `on_conflict` says otherwise: the choice is made at the finish (drive-upload-finish takes it too), and one given here is what the finish does when it is given none; `fail` here answers 409 at once when the name is taken, `rename` lets the upload start beside a folder of the name. ' . $RELAYED,
        params => [ { name => 'parent_id', in => 'body', about => 'The folder\'s id (this or path); from drive-list or drive-tree.', example => 12 },
                    { name => 'path', in => 'body', about => 'The folder by its path instead; empty for the top.', example => 'Videos' },
                    { name => 'name', in => 'body', required => 1, about => 'The file\'s name.', example => 'holiday.mp4' },
                    { name => 'size', in => 'body', required => 1, about => 'Its length in bytes.', example => 104857600 },
                    { name => 'sha256', in => 'body', about => 'Its SHA-256, 64 hexadecimal characters; checked at the finish when given.', example => '...' },
                    { name => 'on_conflict', in => 'body', about => 'What the finish does with a name already there when it is given none itself: replace (the default: a file of that name takes the new bytes and keeps its id), rename (the file goes in as \'name (2).ext\', (3) ..., the numbering drive-copy uses) or fail (409 with a sentence, nothing written).', example => 'rename' } ],
        response => '{"upload_id": "m3Kq8vZ2pL0xR7tWb4Yn6Qa1", "part_size": 33554432, "parts": 4, "expires": "2026-12-27T10:00:00Z", "name": "holiday.mp4", "size": 104857600, "parent_id": 12, "path": "Videos/holiday.mp4"}',
        notes => [ 'A file bigger than the drive allows (features.drive.max_file_mb), or one that would take you over your quota, answers 413 with a sentence; a folder that is not there 404.',
                   'hearth-cli does all of this by itself: `drive put` sends a file over 60 MB in parts (`--chunked` makes it do so for any file).' ],
    },
    {
        id => 'drive-upload-part', title => 'Send one part of an upload', method => 'PUT', path => '/drive/uploads/:upload_id/:n', who => 'signed-in', scope => 'write',
        mcp => 0,                 # bytes in or out: not an MCP tool (docs/api.md "Apps and AI clients")
        summary => 'The raw bytes of part n of an upload started with drive-upload-start; the answer says which parts are there and which are missing.',
        description => 'The body is the part itself (`Content-Type: application/octet-stream`), `part_size` bytes for every part but the last, which is what is left; `n` counts from 1. Parts may come in any order, and one sent twice is the same part -- so a client that lost a connection sends the missing ones again and nothing else. ' . $RELAYED,
        params => [ { name => 'upload_id', in => 'path', required => 1, about => 'The upload\'s id from drive-upload-start.', example => 'm3Kq8vZ2pL0xR7tWb4Yn6Qa1' },
                    { name => 'n', in => 'path', required => 1, about => 'Which part, 1 for the first.', example => '1' } ],
        body_type => 'application/octet-stream', body => 'the bytes of part n',
        curl => "curl -s -X PUT '\$b/api/v1/drive/uploads/m3Kq8vZ2pL0xR7tWb4Yn6Qa1/1' \\\n  -H \"Authorization: Bearer \$TOKEN\" \\\n  -H 'Content-Type: application/octet-stream' --data-binary \@part-1     # part-1: bytes 0 .. part_size-1 of the file (split -b 33554432 holiday.mp4 part-)",
        perl => "use Mojo::UserAgent;\nuse Mojo::Asset::File;\nmy \$ua  = Mojo::UserAgent->new;\nmy \$tx  = \$ua->build_tx(PUT => '\$b/api/v1/drive/uploads/m3Kq8vZ2pL0xR7tWb4Yn6Qa1/1' => {Authorization => \"Bearer \$ENV{TOKEN}\", 'Content-Type' => 'application/octet-stream'});\n\$tx->req->content->asset(Mojo::Asset::File->new(path => 'part-1'));   # streamed from disk\nmy \$res = \$ua->start(\$tx)->result;\ndie \$res->json->{error} // \$res->message unless \$res->is_success;\nprint \$res->body;",
        response => '{"upload_id": "m3Kq8vZ2pL0xR7tWb4Yn6Qa1", "part_size": 33554432, "parts": 4, "size": 104857600, "name": "holiday.mp4", "parent_id": 12, "expires": "2026-12-27T10:00:00Z", "received": [1, 2], "missing": [3, 4]}',
        notes => [ 'A part of the wrong length answers 400 (`part 2 is 33554432 bytes, got 100`); a part number the upload does not have 400; an upload that is not yours, or gone, 404; one older than a day 410.' ],
    },
    {
        id => 'drive-upload-status', title => 'Show where an upload in parts stands', method => 'GET', path => '/drive/uploads/:upload_id', who => 'signed-in', scope => 'read',
        summary => 'The parts of an upload that are there and the ones still missing -- what a client needs to go on after a lost connection.',
        description => 'The upload as start made it (`name`, `size`, `part_size`, `parts`, `sha256` when one was given, `expires`) with `received` and `missing`, the part numbers there and not there. A client that stopped midway sends the missing parts with drive-upload-part and finishes; the parts already sent stay. ' . $RELAYED,
        params => [ { name => 'upload_id', in => 'path', required => 1, about => 'The upload\'s id from drive-upload-start.', example => 'm3Kq8vZ2pL0xR7tWb4Yn6Qa1' } ],
        response => '{"upload_id": "m3Kq8vZ2pL0xR7tWb4Yn6Qa1", "name": "holiday.mp4", "size": 104857600, "part_size": 33554432, "parts": 4, "parent_id": 12, "received": [1, 2], "missing": [3, 4], "expires": "2026-12-27T10:00:00Z", "sha256": null}',
        notes => [ 'An upload that is not yours, or gone (finished, cancelled, dropped), answers 404; one older than a day 410.',
                   'hearth-cli: `drive put --resume <upload_id> <file>` asks this, sends the missing parts and finishes.' ],
    },
    {
        id => 'drive-upload-finish', title => 'Finish an upload in parts', method => 'POST', path => '/drive/uploads/:upload_id/finish', who => 'signed-in', scope => 'write',
        summary => 'Every part is there: the file is made from them, checked, and answered as drive-upload answers a file.',
        description => 'The parts are put together into the file -- its size checked against what start was told, and its SHA-256 against `sha256` when one was given -- and the file takes its place in the folder as one request\'s upload would: the same row, the same facts read into the index. The answer is the file\'s row (`id`, `parent_id`, `name`, `path`, `kind`, `size`, `modified`, `created`) with its `sha256`, `requested_name` (the name start was given), `renamed` and the `on_conflict` used. The parts are gone afterwards. '
                     . 'A name already in the folder is settled here by `on_conflict` (else the one start was given, else replace). ' . $RELAYED,
        params => [ { name => 'upload_id', in => 'path', required => 1, about => 'The upload\'s id from drive-upload-start.', example => 'm3Kq8vZ2pL0xR7tWb4Yn6Qa1' },
                    { name => 'on_conflict', in => 'body', about => 'A name already there: replace (the default: a file of that name takes the new bytes and keeps its id), rename (the file goes in as \'name (2).ext\', (3) ..., the numbering drive-copy uses) or fail (409 with a sentence, nothing written).', example => 'rename' } ],
        response => '{"ok": true, "upload_id": "m3Kq8vZ2pL0xR7tWb4Yn6Qa1", "id": 61, "parent_id": 12, "name": "holiday (2).mp4", "path": "Videos/holiday (2).mp4", "rel": "Videos/holiday (2).mp4", "kind": "video", "size": 104857600, "is_dir": false, "modified": "2026-12-26T10:12:44Z", "created": "2026-12-26T10:12:44Z", "sha256": "...", "renamed": true, "requested_name": "holiday.mp4", "on_conflict": "rename"}',
        notes => [ 'Parts still missing answer 409 naming them (`missing parts: 3, 4 (of 4)`): send those and finish again. Bytes that do not match the sha256 given answer 409 too, and the upload stays for another try. The folder gone meanwhile answers 404; an upload that is not yours 404; one older than a day 410.',
                   'on_conflict=fail with the name taken answers 409 and keeps the parts: finish again with rename or replace.' ],
    },
    {
        id => 'drive-upload-cancel', title => 'Cancel an upload in parts', method => 'DELETE', path => '/drive/uploads/:upload_id', who => 'signed-in', scope => 'write',
        summary => 'The parts sent so far are dropped now (an upload left alone is dropped after a day anyway).',
        params => [ { name => 'upload_id', in => 'path', required => 1, about => 'The upload\'s id from drive-upload-start.', example => 'm3Kq8vZ2pL0xR7tWb4Yn6Qa1' } ],
        response => '{"ok": true, "upload_id": "m3Kq8vZ2pL0xR7tWb4Yn6Qa1"}',
        notes => [ 'An upload that is not yours, or gone already, answers 404.' ],
    },
    {
        id => 'drive-mkdir', title => 'Make a folder', method => 'POST', path => '/drive/mkdir', who => 'signed-in', scope => 'write',
        summary => 'A new folder inside one of yours.',
        description => 'The folder to make it in is named by `dir` (a path) or by `id`.',
        params => [ { name => 'dir', in => 'body', about => 'The folder to make it in; empty for the top (this or id).', example => 'Photos' }, { name => 'id', in => 'body', about => 'That folder\'s id instead of its path.', example => '12' }, { name => 'name', in => 'body', required => 1, about => 'The new folder\'s name.', example => '2027' } ],
        response => '{"ok": true, "path": "Photos/2027", "id": 61, "parent_id": 12, "notice": "Folder 2027 created."}',
        notes => [ 'A name already there answers 409 `{"error": "there is already something called 2027 here"}`; a name that will not do 400; a folder that is not there 404.' ],
    },
    {
        id => 'drive-rename', title => 'Rename a file or folder', method => 'POST', path => '/drive/rename', who => 'signed-in', scope => 'write',
        summary => 'A new name in the same folder.',
        description => 'The item keeps its id, and the links and grants on it follow (a share names its row). ' . $BY_ID,
        params => [ { name => 'path', in => 'body', about => 'The file or folder (this or id).', example => 'Photos/a.jpg' }, { name => 'id', in => 'body', about => 'The item\'s id instead of its path.', example => '57' }, { name => 'name', in => 'body', required => 1, about => 'Its new name.', example => 'b.jpg' } ],
        response => '{"ok": true, "path": "Photos/b.jpg", "id": 57, "notice": "Renamed to b.jpg."}',
        notes => [ '409 when something of that name is there already (a name differing only by case counts as taken), 404 when the item is not, 400 for a name that will not do.' ],
    },
    {
        id => 'drive-move', title => 'Move files or folders', method => 'POST', path => '/drive/move', who => 'signed-in', scope => 'write',
        summary => 'One or more items into another folder, each whole or not at all.',
        description => 'Each item is moved on its own; one that cannot go -- a name taken there, a folder into itself, gone meanwhile -- is in `failed` with why, the rest go. `ok` is true when at least one moved. The items are named by `paths`, by `ids`, or both; the folder by `to` (a path) or `to_id` (its id, which wins when both are given). A move keeps the item\'s id, its links and its grants: it is a new parent (and, with `on_conflict=rename`, a new name). A name already in that folder fails the item ("there is already something called a.jpg there") unless `on_conflict` is `rename`: then it takes the next free name, "a (2).jpg", "a (3).jpg" ..., and its row in `items` says `renamed: true`. `items` are the moved rows as drive-list spells them (`id`, `parent_id`, `name`, `path`, `kind`, `size`, `is_dir`, `modified`, `created`) with `renamed`.',
        params => [ { name => 'paths', in => 'body', about => 'The items to move, by path.', example => ['Photos/a.jpg', 'Photos/Scans'] }, { name => 'ids', in => 'body', about => 'The items to move, by id.', example => [57, 42] }, { name => 'to', in => 'body', required => 1, about => 'The folder to move them into; "/" or "" is the top (this or to_id).', example => 'Albums' },
                    { name => 'to_id', in => 'body', about => 'That folder\'s id instead of its path.', example => '12' }, { name => 'on_conflict', in => 'body', about => 'fail (the default: the item stays where it is) or rename (it takes "name (2).ext").', example => 'rename' } ],
        response => '{"ok": true, "done": ["Photos/a.jpg", "Photos/Scans"], "ids": [57, 42], "count": 2, "failed": [], "notice": "2 items moved to Albums.", "to": "Albums", "to_id": 12, "items": [{"id": 57, "parent_id": 12, "name": "a (2).jpg", "path": "Albums/a (2).jpg", "rel": "Albums/a (2).jpg", "kind": "image", "size": 123456, "is_dir": false, "modified": "2026-12-20T18:03:10Z", "created": "2026-12-20T18:03:10Z", "renamed": true}, {"id": 42, "parent_id": 12, "name": "Scans", "path": "Albums/Scans", "rel": "Albums/Scans", "kind": "folder", "size": null, "is_dir": true, "modified": "2026-12-21T09:00:00Z", "created": "2026-12-21T09:00:00Z", "renamed": false}]}',
        notes => [ 'Neither paths nor ids answers 400. `ids` in the answer are the rows that moved. An item already in that folder is in `failed` ("it is there already"). A folder `to_id` does not name (another account\'s, a file, in the trash) answers 404. One item alone that cannot move answers with the status of why: 409 a name taken (without on_conflict=rename), 404 not there. With `all=1` (every entry of a folder) `items` is empty, as `done` is.' ],
    },
    {
        id => 'drive-copy', title => 'Copy files or folders', method => 'POST', path => '/drive/copy', who => 'signed-in', scope => 'write',
        summary => 'A copy of one or more items in a folder (the same one too): new ids, new bytes, a folder with everything in it.',
        description => 'Each item is copied on its own -- a folder whole, with every file and folder under it, or not at all -- into the folder `to` (a path) or `to_id` (its id, which wins when both are given). The copy is new: its own id, a new blob for every file (the bytes read and written again by the drive, encrypted under the copy\'s own key where the drive encrypts), no links, no grants, no locks of the original\'s; a file keeps its modified time, a folder the copy makes is modified now. A name already in that folder -- the item\'s own folder always -- gives the copy the next free name, "a (2).jpg", "a (3).jpg" ...: nothing is overwritten, and the copy\'s row in `items` says `renamed: true`. `items` are the copies\' rows as drive-list spells them (`id`, `parent_id`, `name`, `path`, `kind`, `size`, `is_dir`, `modified`, `created`) with `renamed` and `source_id` (the item copied); `ids` are the copies\' ids, `source_ids` the items copied, `done` their paths, `files` and `bytes` what was copied. Everything asked for is weighed first: when it would take the account over its quota (507) or is bigger than one copy may be (413: features.drive.max_copy_mb, 2048 MB, and max_copy_items, 10,000 files and folders), nothing is copied and the answer says so. The copy is done while the request waits. ' . $RELAYED,
        params => [ { name => 'paths', in => 'body', about => 'The items to copy, by path.', example => ['Photos/a.jpg', 'Photos/Scans'] }, { name => 'ids', in => 'body', about => 'The items to copy, by id.', example => [57, 42] }, { name => 'to', in => 'body', about => 'The folder to copy them into; "/" or "" is the top (this or to_id: one of the two is required).', example => 'Albums' },
                    { name => 'to_id', in => 'body', about => 'That folder\'s id instead of its path.', example => '12' } ],
        response => '{"ok": true, "done": ["Photos/a.jpg", "Photos/Scans"], "ids": [88, 89], "source_ids": [57, 42], "count": 2, "failed": [], "notice": "2 items copied to Albums.", "to": "Albums", "to_id": 12, "files": 4, "bytes": 2469120, "items": [{"id": 88, "parent_id": 12, "name": "a (2).jpg", "path": "Albums/a (2).jpg", "rel": "Albums/a (2).jpg", "kind": "image", "size": 123456, "is_dir": false, "modified": "2026-12-20T18:03:10Z", "created": "2026-12-29T10:00:00Z", "renamed": true, "source_id": 57}, {"id": 89, "parent_id": 12, "name": "Scans", "path": "Albums/Scans", "rel": "Albums/Scans", "kind": "folder", "size": null, "is_dir": true, "modified": "2026-12-29T10:00:00Z", "created": "2026-12-29T10:00:00Z", "renamed": false, "source_id": 42}]}',
        notes => [ 'Neither paths nor ids answers 400, nor `to` and `to_id`. Over the quota: 507 `{"error": "the copy (2.3 MB) would take you over your quota of 1 GB: 1.2 MB left"}`; too big for one copy: 413 -- copy the folders inside it one at a time. A folder into itself or under itself is in `failed` ("a folder cannot be copied into itself"; 409 for one item alone), as is the top folder. A folder `to_id` does not name answers 404.' ],
    },
    {
        id => 'drive-delete', title => 'Move to the trash', method => 'DELETE', path => '/drive/item', who => 'signed-in', scope => 'write',
        summary => 'A file or folder goes to the trash (still on disk, still counted); drive-destroy or drive-empty-trash deletes for good.',
        description => $BY_ID . ' Either may repeat for several.',
        params => [ { name => 'path', in => 'query', about => 'The file or folder; may repeat for several.', example => 'Photos/a.jpg' }, { name => 'id', in => 'query', about => 'The item\'s id instead of its path; may repeat.', example => '57' } ],
        response => '{"ok": true, "done": ["Photos/a.jpg"], "ids": [57], "count": 1, "failed": [], "notice": "a.jpg moved to the trash.", "trashed": 1}',
        notes => [ 'One item that is not there answers 404; with several, each is reported in `done` or `failed`. `ids` in the answer are the rows that went to the trash.' ],
    },
    {
        id => 'drive-trash', title => 'List the trash', method => 'GET', path => '/drive/trash', who => 'signed-in', scope => 'read',
        summary => 'What is in the trash: each item\'s name there, its original name, where it came from, when, its kind and size.',
        description => 'Each item carries `deleted_at` (ISO 8601, UTC; `at` is the same as a unix time), `from` (the folder it came from, as a path; "" for the top or a folder since gone), `is_dir` and `kind`. It carries its `id` (what drive-restore and drive-destroy take: two items of one name may sit in the trash together), `deleted_from` (that folder\'s id, null when gone), `modified` and `created`.',
        response => '{"items": [{"id": 57, "name": "a.jpg", "original_name": "a.jpg", "from": "Photos", "deleted_from": 12, "at": 1766486412, "deleted_at": "2026-12-23T10:00:12Z", "kind": "file", "is_dir": false, "size": 123456, "modified": "2026-12-20T18:03:10Z", "created": "2026-12-20T18:03:10Z"}], "total": 1}',
        notes => [ 'The trash is emptied of items older than features.drive.trash_days (30) by the drive\'s own timer.' ],
    },
    {
        id => 'drive-restore', title => 'Restore from the trash', method => 'POST', path => '/drive/trash/restore', who => 'signed-in', scope => 'write',
        summary => 'An item goes back where it came from (or to the top folder when that is gone).',
        description => 'The item by `id` (from drive-trash) or by `name`; a name the trash holds twice answers 409 and asks for the id.',
        params => [ { name => 'name', in => 'body', about => 'The item\'s name in the trash, from drive-trash (this or id).', example => 'a.jpg' }, { name => 'id', in => 'body', about => 'The item\'s id, from drive-trash.', example => '57' } ],
        response => '{"ok": true, "id": 57, "name": "a.jpg", "restored_to": "Photos", "path": "Photos/a.jpg"}',
        notes => [ 'An item that is not in the trash answers 404 `{"error": "no such item in the trash"}`.' ],
    },
    {
        id => 'drive-destroy', title => 'Delete from the trash for good', method => 'DELETE', path => '/drive/trash/#name', who => 'signed-in', scope => 'write',
        summary => 'One item of the trash is deleted for good; its files and bytes are given back.',
        description => 'The item by its name in the trash, or -- with `id` (two items of one name may sit in the trash) -- by its id, the name then standing for nothing (`-` will do).',
        params => [ { name => 'name', in => 'path', required => 1, about => 'The item\'s name in the trash (any word when id is given).', example => 'a.jpg' }, { name => 'id', in => 'query', about => 'The item\'s id, from drive-trash; it wins over the name.', example => '57' } ],
        response => '{"ok": true, "id": 57, "name": "a.jpg", "files": 1, "bytes": 123456}',
    },
    {
        id => 'drive-empty-trash', title => 'Empty the trash', method => 'POST', path => '/drive/trash/empty', who => 'signed-in', scope => 'write',
        summary => 'Everything in the trash is deleted for good.',
        response => '{"ok": true, "items": 3, "files": 12, "bytes": 4567890}',
    },
    {
        id => 'drive-shares', title => 'List what I share', method => 'GET', path => '/drive/shares', who => 'signed-in', scope => 'read',
        summary => 'Every public link you made and every person you shared with.',
        description => '`path` is the item\'s path as it stands now (a share names its row and follows a rename or a move; `id` is that row).',
        response => '{"links": [{"token": "...", "url": "https://drive.example.com/s/...", "path": "Photos", "id": 12, "kind": "folder", "expires": "expires 2026-12-27 10:00", "expires_at": "2026-12-27T10:00:00Z", "expired": false, "downloads": 0, "since": "2026-12-20 10:00", "created_at": "2026-12-20T10:00:00Z"}], "people": [{"grant_id": 3, "path": "Photos", "id": 12, "kind": "folder", "address": "ann@example.com", "since": "2026-12-20 10:00", "created_at": "2026-12-20T10:00:00Z"}]}',
        notes => [ 'A link\'s `expires_at` is ISO 8601 UTC, or null for one that never expires; `expires` says the same in words. drive-share, drive-grant, drive-unshare and drive-revoke-grant answer the item\'s own `links` and `people` as the same rows.' ],
    },
    {
        id => 'drive-share', title => 'Share by link', method => 'POST', path => '/drive/shares', who => 'signed-in', scope => 'write',
        summary => 'A public link to a file or folder: anyone holding it reads, nobody signs in.',
        description => 'The link is `https://drive.<base_domain>/s/<token>`; what is under a shared folder is addressed by its id (`/s/<token>/<id>`), so a rename or a move changes no address. The answer carries the new link (`token`, `url`) and, in `links`, every live link of the item as drive-shares lists them -- `token`, `url`, `expires_at` (ISO 8601 UTC, null for never), `expires` in words, `downloads`, `path`, `id`, `kind`, `since` -- so a client sees what the item already had without a second call; `people` the same for the accounts it is shared with. ' . $BY_ID,
        params => [ { name => 'path', in => 'body', about => 'The file or folder (this or id).', example => 'Photos' }, { name => 'id', in => 'body', about => 'The item\'s id instead of its path.', example => '12' }, { name => 'expires_days', in => 'body', about => '1, 7 (the default), 30, or 0 for a link that never expires.', example => 7 } ],
        response => '{"ok": true, "id": 12, "token": "...", "url": "https://drive.example.com/s/...", "summary": "1 link", "notice": "Link made for Photos, good for 7 days.", "people": [], "links": [{"token": "...", "url": "https://drive.example.com/s/...", "path": "Photos", "id": 12, "kind": "folder", "expires": "expires 2026-12-27 10:00", "expires_at": "2026-12-27T10:00:00Z", "expired": false, "downloads": 0, "since": "2026-12-20 10:00", "created_at": "2026-12-20T10:00:00Z"}]}',
        notes => [ 'An expiry other than 0, 1, 7 or 30 answers 400.' ],
    },
    {
        id => 'drive-unshare', title => 'Take a link back', method => 'DELETE', path => '/drive/shares/#token', who => 'signed-in', scope => 'write',
        summary => 'The link stops working.',
        params => [ { name => 'token', in => 'path', required => 1, about => 'The link\'s token, from drive-shares.', example => '...' } ],
        response => '{"ok": true, "summary": "", "notice": "The link is gone; it will not work any more.", "people": [], "links": []}',
        notes => [ '`ok` false with its notice when the link was not yours or was gone already.' ],
    },
    {
        id => 'drive-grant', title => 'Share with a person', method => 'POST', path => '/drive/grants', who => 'signed-in', scope => 'write',
        summary => 'A file or folder shared read-only with another account of the realm, by one of its addresses.',
        description => 'The address names an account (its own, or an alias of its): the item shows under their Shared with me, served from your folder. An unknown address, a paused alias or an account that is not active all get the same `ok` false and `notice` "No account with that address.", so nothing about anyone is given away. ' . $BY_ID,
        params => [ { name => 'path', in => 'body', about => 'The file or folder (this or id).', example => 'Photos' }, { name => 'id', in => 'body', about => 'The item\'s id instead of its path.', example => '12' }, { name => 'email', in => 'body', required => 1, about => 'An address of the account to share with.', example => 'ann@example.com' } ],
        response => '{"ok": true, "id": 12, "summary": "ann@example.com", "notice": "Photos is now shared with ann@example.com.", "people": [{"grant_id": 3, "path": "Photos", "id": 12, "kind": "folder", "address": "ann@example.com", "since": "2026-12-20 10:00", "created_at": "2026-12-20T10:00:00Z"}], "links": []}',
    },
    {
        id => 'drive-revoke-grant', title => 'Stop sharing with a person', method => 'DELETE', path => '/drive/grants/:grant_id', who => 'signed-in', scope => 'write',
        summary => 'The person no longer sees the item.',
        params => [ { name => 'grant_id', in => 'path', required => 1, about => 'The grant\'s id, from drive-shares.', example => '3' } ],
        response => '{"ok": true, "summary": "", "notice": "ann@example.com no longer sees Photos.", "people": [], "links": []}',
    },
    {
        id => 'drive-shared', title => 'List what is shared with me', method => 'GET', path => '/drive/shared', who => 'signed-in', scope => 'read',
        summary => 'What others shared with you: each item, its owner, since when, and whether it is still there.',
        description => '`id` is the owner\'s row for the item (a converted owner; null otherwise), `is_dir` whether it is a folder; `gone` says the owner moved it out of reach or trashed it.',
        response => '{"items": [{"grant_id": 5, "id": 88, "name": "Plans", "path": "Work/Plans", "kind": "folder", "is_dir": true, "owner": "bob@example.com", "since": "2026-12-19 09:00", "gone": false, "url": "/shared/5"}], "total": 1}',
        notes => [ 'The items are read at drive.<base_domain>/shared/<grant_id> (and an item under it by its id, `/shared/<grant_id>/<id>`; a path under it as well), with the same token.' ],
    },
    {
        id => 'drive-zip', title => 'Download several items as one zip', method => 'POST', path => '/drive/zip', who => 'signed-in', scope => 'write',
        mcp => 0,                 # bytes in or out: not an MCP tool (docs/api.md "Apps and AI clients")
        summary => 'The items as one zip, streamed as it is made; a single file comes as itself.',
        description => 'Folders go in whole. The zip is named after `dir` (the folder the items are looked at from; empty for the top) and the day, in `Content-Disposition`. A selection over features.drive.max_zip_mb is refused with a word (400), so is one with an item that is not there any more; ten minutes are allowed for the download. The items are named by `paths`, by `ids`, or both.',
        params => [ { name => 'paths', in => 'body', about => 'The files and folders to put in the zip, by path.', example => ['Photos/a.jpg', 'Photos/Scans'] }, { name => 'ids', in => 'body', about => 'The files and folders, by id.', example => [57, 42] }, { name => 'dir', in => 'body', about => 'The folder they are looked at from (names inside the zip are relative to it); empty for the top.', example => 'Photos' } ],
        response => '"the zip (application/zip), streamed; Content-Disposition names it <folder>-<date>.zip"',
        curl => "curl -s -X POST -OJ '\$b/api/v1/drive/zip' \\\n  -H \"Authorization: Bearer \$TOKEN\" \\\n  -H 'Content-Type: application/json' \\\n  -d '{\"paths\": [\"Photos/a.jpg\", \"Photos/Scans\"], \"dir\": \"Photos\"}'",
        perl => "use Mojo::UserAgent;\nmy \$ua  = Mojo::UserAgent->new;\nmy \$res = \$ua->post('\$b/api/v1/drive/zip' => {Authorization => \"Bearer \$ENV{TOKEN}\"} => json => {paths => ['Photos/a.jpg', 'Photos/Scans'], dir => 'Photos'})->result;\ndie \$res->json->{error} // \$res->message unless \$res->is_success;\n\$res->save_to('Photos.zip');",
    },
);

my @NOTES = (
    {
        id => 'notes-list', title => 'List my notes', method => 'GET', path => '/notes', who => 'signed-in', scope => 'read',
        summary => 'Your notes, newest change first, with a preview each; by words, notebook, folder, pinned, or the trash.',
        description => 'The notes app\'s own list (notes.<base_domain>/api/notes), relayed as it is: every note with its title, format, notebook and folder, pinned, revision, its stamps (`created_at`, `updated_at`: ISO 8601 UTC, as every other family says a time), a preview and its size -- the body comes with notes-get. `q` searches title and body; `notebook` one notebook (`folder` one folder of it and what is under it); `pinned=1` the pinned ones; `trash=1` what is in the trash.',
        params => [ { name => 'q', in => 'query', about => 'Words to search for.', example => 'taxes' }, { name => 'notebook', in => 'query', about => 'One notebook.', example => 'Work' },
                    { name => 'folder', in => 'query', about => 'One folder of it.', example => 'Taxes/2025' }, { name => 'pinned', in => 'query', about => '1: the pinned notes.', example => '1' }, { name => 'trash', in => 'query', about => '1: the trash.', example => '1' } ],
        response => '{"notes": [{"note_id": 12, "title": "Plans", "format": "markdown", "notebook": "Work", "folder": "", "pinned": false, "revision": 3, "created_at": "2026-12-20T10:00:00Z", "updated_at": "2026-12-21T09:30:00Z", "preview": "The first lines of the note", "size": 1234}]}',
        notes => [ 'Every notes ability answers 503 `{"error": "no node runs notes in this realm"}` when the realm has no notes node, and 502 when none of them can be reached.' ],
    },
    {
        id => 'notes-create', title => 'Make a note', method => 'POST', path => '/notes', who => 'signed-in', scope => 'write', status => 201,
        summary => 'A new note: title, body, format, notebook and folder.',
        description => 'The format is markdown (the default), text, html or wiki; the title up to 200 characters, the notebook name up to 100, the body up to features.notes.max_note_kb (1024 KB). A folder needs a notebook.',
        params => [ { name => 'title', in => 'body', about => 'The title (the first line of the body stands in when empty).', example => 'Plans' }, { name => 'body', in => 'body', about => 'The text, in the note\'s format.', example => 'Call the bank.' },
                    { name => 'format', in => 'body', about => 'markdown, text, html or wiki.', example => 'markdown' }, { name => 'notebook', in => 'body', about => 'The notebook, if any.', example => 'Work' },
                    { name => 'folder', in => 'body', about => 'A folder of the notebook (Taxes/2025).', example => '' }, { name => 'pinned', in => 'body', about => 'true to pin it.', example => 'false' } ],
        response => '{"note_id": 13, "title": "Plans", "format": "markdown", "notebook": "Work", "folder": "", "pinned": false, "revision": 1, "created_at": "2026-12-21T10:00:00Z", "updated_at": "2026-12-21T10:00:00Z", "body": "Call the bank."}',
        notes => [ 'What will not do answers 400 with the app\'s sentence, `{"error": "The title is too long (200 characters at most)."}` say.' ],
    },
    {
        id => 'notes-export', title => 'Export every note', method => 'GET', path => '/notes/export', who => 'signed-in', scope => 'read',
        mcp => 0,                 # bytes in or out: not an MCP tool (docs/api.md "Apps and AI clients")
        summary => 'Every note, the trash included, as one JSON array to keep or take elsewhere.',
        description => 'The answer is a download (`Content-Disposition: attachment; filename="notes-<date>.json"`): a JSON array of every note with its body.',
        response => '[{"note_id": 12, "title": "Plans", "format": "markdown", "notebook": "Work", "folder": "", "pinned": false, "revision": 3, "created_at": "2026-12-20T10:00:00Z", "updated_at": "2026-12-21T09:30:00Z", "body": "..."}]',
    },
    {
        id => 'notes-get', title => 'Show a note', method => 'GET', path => '/notes/:id', who => 'signed-in', scope => 'read',
        summary => 'One note with its body and its revision (what notes-update needs).',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The note\'s id.', example => '12' } ],
        response => '{"note_id": 12, "title": "Plans", "format": "markdown", "notebook": "Work", "folder": "", "pinned": false, "revision": 3, "created_at": "2026-12-20T10:00:00Z", "updated_at": "2026-12-21T09:30:00Z", "body": "Call the bank.\nThen the plumber."}',
        notes => [ 'A note that is not yours, or does not exist, answers 404 `{"error": "no such note"}`.' ],
    },
    {
        id => 'notes-update', title => 'Change a note', method => 'PUT', path => '/notes/:id', who => 'signed-in', scope => 'write',
        summary => 'Save a note: title and body with the revision you read; notebook, folder, format and pinned when given.',
        description => 'The revision is the one notes-get (or the list) showed: a save on an older revision is refused with 409 and the current note in `current`, nothing merged, nothing lost. A key left out keeps the note\'s value; the earlier text becomes a version (notes-versions).',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The note\'s id.', example => '12' }, { name => 'title', in => 'body', about => 'The title.', example => 'Plans' },
                    { name => 'body', in => 'body', about => 'The text.', example => 'Call the bank. Done.' }, { name => 'revision', in => 'body', required => 1, about => 'The revision you read.', example => 3 },
                    { name => 'format', in => 'body', about => 'markdown, text, html or wiki.', example => 'markdown' }, { name => 'notebook', in => 'body', about => 'The notebook.', example => 'Work' },
                    { name => 'folder', in => 'body', about => 'A folder of it.', example => '' }, { name => 'pinned', in => 'body', about => 'true or false.', example => 'true' } ],
        response => '{"note_id": 12, "title": "Plans", "format": "markdown", "notebook": "Work", "folder": "", "pinned": true, "revision": 4, "created_at": "2026-12-20T10:00:00Z", "updated_at": "2026-12-21T11:00:00Z", "body": "Call the bank. Done."}',
        notes => [ 'A stale revision: 409 `{"error": "stale revision", "current": {...}}`; a note in the trash: 409 `{"error": "the note is in the trash"}`; no revision: 400.' ],
    },
    {
        id => 'notes-delete', title => 'Move a note to the trash', method => 'DELETE', path => '/notes/:id', who => 'signed-in', scope => 'write',
        summary => 'The note goes to the trash; notes-restore brings it back within features.notes.trash_days (30).',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The note\'s id.', example => '12' } ],
        response => '{"ok": true, "trashed": 12}',
    },
    {
        id => 'notes-restore', title => 'Restore a note', method => 'POST', path => '/notes/:id/restore', who => 'signed-in', scope => 'write',
        summary => 'A note comes back from the trash.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The note\'s id.', example => '12' } ],
        response => '{"note_id": 12, "title": "Plans", "format": "markdown", "notebook": "Work", "folder": "", "pinned": false, "revision": 4, "created_at": "2026-12-20T10:00:00Z", "updated_at": "2026-12-21T11:00:00Z", "body": "Call the bank. Done."}',
        notes => [ 'A note that is not in the trash answers 409 `{"error": "the note is not in the trash"}`.' ],
    },
    {
        id => 'notes-versions', title => 'List a note\'s versions', method => 'GET', path => '/notes/:id/versions', who => 'signed-in', scope => 'read',
        summary => 'The earlier texts of a note, newest first: the last features.notes.versions_kept (20) saves.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The note\'s id.', example => '12' } ],
        response => '{"versions": [{"version_id": 40, "revision": 3, "title": "Plans", "format": "markdown", "size": 1200, "saved_at": "2026-12-21T09:30:00Z"}]}',
        notes => [ 'A version is read and restored on the notes page (notes.<base_domain>/n/<id>/versions), with the same token.' ],
    },
    {
        id => 'notebooks', title => 'List my notebooks', method => 'GET', path => '/notebooks', who => 'signed-in', scope => 'read',
        summary => 'Every notebook with how many notes it holds and its folders.',
        response => '{"notebooks": [{"name": "Work", "notes": 3, "folders": ["Taxes", "Taxes/2025"]}]}',
    },
);

# ---- the calendar and the contacts: relayed to the apps' JSON families (Hearth::API::Calendar, ::Contacts; docs/api.md "Calendar", "Contacts") ---
my $EVENT = '{"calendar": "family", "calendar_name": "Family", "color": "#2F6DB5", "file": "7f3a9c.ics", "uid": "7f3a9c", "etag": "\"a1b2\"", "title": "Dentist", "location": "Main St 3", "description": "Bring the card.", "start": "2026-01-20T16:00:00+01:00", "end": "2026-01-20T17:00:00+01:00", "all_day": false, "recurring": false, "repeat": "none", "rrule": null, "changed_occurrences": 0, "excluded_occurrences": 0, "recurrence_id": null, "changed": false, "sequence": 0, "created": "2026-01-02T09:00:00Z", "last_modified": "2026-01-02T09:00:00Z", "occurrence_key": null, "alarms": [{"minutes_before": 30, "action": "display"}], "organizer": {"email": "you@example.com", "name": "You"}, "attendees": [{"email": "ann@example.org", "name": "Ann", "role": "required", "rsvp_status": "accepted"}], "is_organizer": true}';
my $GUESTS = 'Guests are `attendees`: each `{email, name, role: required|optional, rsvp_status: needs-action|accepted|declined|tentative}`, any valid address, on this realm or outside it, 100 at most; `organizer` is the account that invites (`is_organizer` true when it is you, or when the event has no guests). Reminders are `alarms`: each `{minutes_before, action: display|email}` -- minutes before the start (0 at the start, a negative number after it), shown by the phone or computer (display) or mailed to you (email: what a client that keeps email reminders does with it; the server keeps them in the event, it does not mail them itself); an alarm a client wrote at a fixed time or before the end comes as `{minutes_before: null, trigger, related}` and goes back as it came.';
my $INVITES = 'Saving an event with guests mails each one the invitation (an iTIP REQUEST, RFC 5546, as a phone or Gmail sends it: words for a person, the calendar object for their program) from your own address through the realm\'s mail server, counted against your mail-out limit like any mail; a guest added later gets it then, and a change the guests would notice (the time, the title, the place, the notes, the repeat, the guest list) mails the others an update; a reminder or an answer recorded is yours alone and mails nobody. A guest taken off the list, and every guest of a deleted event, gets a cancellation. `notify` false sends nothing. A guest who is an account of this realm also finds the invitation under calendar-invitations. `invitations` in the answer says who was mailed (`sent`, `updated`, `cancelled`) and `error` when the mail server refused; the event is saved either way.';
my $TIMES = 'Times are ISO 8601 with the offset of the realm\'s calendar zone (`2026-01-20T16:00:00+01:00`); a whole-day event has dates, the end exclusive as iCalendar has it (one day on the 15th: start `2026-01-15`, end `2026-01-16`).';
my @CALENDAR = (
    {
        id => 'calendars', title => 'List my calendars', method => 'GET', path => '/calendar/calendars', who => 'signed-in', scope => 'read',
        summary => 'The account\'s calendars: slug, name, colour.',
        description => 'The calendar app\'s own answer (calendar.<base_domain>/app/api/calendars), relayed as it is: every calendar of the account that takes events, as a phone sees them over CalDAV, each with the slug the other calendar abilities name it by, its name and its colour. `timezone` is the zone every time below is given in.',
        response => '{"items": [{"slug": "family", "name": "Family", "color": "#2F6DB5"}], "total": 1, "timezone": "Europe/Berlin"}',
        notes => [ 'Every calendar ability answers 503 `{"error": "no node runs calendar in this realm"}` when the realm has no calendar node, 502 when none can be reached, and 503 `{"error": "The calendar server did not answer: ..."}` when Radicale is down on the node asked.' ],
    },
    {
        id => 'calendar-create', title => 'Make a calendar', method => 'POST', path => '/calendar/calendars', who => 'signed-in', scope => 'write', status => 201,
        summary => 'A new calendar, named; a phone synced to the account sees it too.',
        params => [ { name => 'name', in => 'body', required => 1, about => 'Its name, 1 to 100 characters; the slug is made from it.', example => 'Family' },
                    { name => 'color', in => 'body', about => 'Its colour, #RRGGBB; one of the page\'s when left out.', example => '#2F6DB5' } ],
        response => '{"slug": "family", "name": "Family", "color": "#2F6DB5"}',
        notes => [ 'A calendar of that name there already answers 409.' ],
    },
    {
        id => 'calendar-change', title => 'Rename or recolour a calendar', method => 'PATCH', path => '/calendar/calendars/#calendar', who => 'signed-in', scope => 'write',
        summary => 'A calendar\'s name, its colour, or both -- what a phone\'s "Edit calendar" sets; phones synced to the account see it too.',
        description => 'The slug stays what it was (it is the calendar\'s place on the server): only the name shown and the colour change.',
        params => [ { name => 'calendar', in => 'path', required => 1, about => 'The calendar\'s slug.', example => 'family' },
                    { name => 'name', in => 'body', about => 'The new name, 1 to 100 characters.', example => 'Home' },
                    { name => 'color', in => 'body', about => 'The new colour, #RRGGBB.', example => '#2E8B57' } ],
        response => '{"slug": "family", "name": "Home", "color": "#2E8B57"}',
        notes => [ 'Neither name nor color answers 400; no such calendar 404.' ],
    },
    {
        id => 'calendar-remove', title => 'Delete a calendar', method => 'DELETE', path => '/calendar/calendars/#calendar', who => 'signed-in', scope => 'write',
        summary => 'A calendar and every event in it, for good -- after `confirm=true`.',
        description => 'The calendar server keeps no trash (a phone\'s "Delete calendar" is final too), so the call must say `confirm=true`. Your only calendar is never deleted (409: make another first -- phones and the page need one to put new events in). The guests of your own invitations in it are mailed a cancellation, as for a deleted event.',
        params => [ { name => 'calendar', in => 'path', required => 1, about => 'The calendar\'s slug.', example => 'old-work' },
                    { name => 'confirm', in => 'query', required => 1, about => 'true: every event in the calendar goes too.', example => 'true' } ],
        response => '{"ok": true, "deleted": "old-work", "name": "Old work", "events": 41, "cancelled": ["ann@example.org"]}',
        notes => [ 'Without confirm=true 400; the last calendar 409; no such calendar 404.' ],
    },
    {
        id => 'calendar-events', title => 'List events', method => 'GET', path => '/calendar/events', who => 'signed-in', scope => 'read',
        summary => 'Every occurrence in a range of days, one row each; a series shows on each of its days.',
        description => 'The occurrences of every calendar (or of one) that touch the days from `from` to `to`, both included -- today and the thirty days on when left out, 400 days at most -- in the order the day view has them. A series is expanded (the common rules; one the app does not expand shows its first day): every occurrence but the first carries `recurrence_id`, the key calendar-event, calendar-update and calendar-delete take to name that one occurrence, and every occurrence of a series -- the first one too -- carries it as `occurrence_key` (null for an event that does not repeat), so a change to the first occurrence alone needs no key of your own making; `changed` marks an occurrence a client changed on its own. Each row has the event\'s `alarms`, `organizer`, `attendees` and `is_organizer` as calendar-event has them. ' . $TIMES . ' ' . $GUESTS,
        params => [ { name => 'from', in => 'query', about => 'The first day (YYYY-MM-DD); today when left out.', example => '2026-01-01' },
                    { name => 'to', in => 'query', about => 'The last day, included; thirty days after from when left out.', example => '2026-01-31' },
                    { name => 'calendar', in => 'query', about => 'One calendar, by its slug; every one when left out.', example => 'family' } ],
        response => '{"items": [{"calendar": "family", "calendar_name": "Family", "color": "#2F6DB5", "file": "7f3a9c.ics", "uid": "7f3a9c", "etag": "\"a1b2\"", "title": "Dentist", "location": "Main St 3", "description": "", "start": "2026-01-20T16:00:00+01:00", "end": "2026-01-20T17:00:00+01:00", "all_day": false, "recurring": false, "recurrence_id": null, "occurrence_key": null, "changed": false, "alarms": [], "organizer": null, "attendees": [], "is_organizer": true}, {"calendar": "work", "calendar_name": "Work", "color": "#2E8B57", "file": "standup.ics", "uid": "standup", "etag": "\"c3d4\"", "title": "Standup", "location": "", "description": "", "start": "2026-01-21T09:00:00+01:00", "end": "2026-01-21T09:15:00+01:00", "all_day": false, "recurring": true, "recurrence_id": "20260121T090000", "occurrence_key": "20260121T090000", "changed": false, "alarms": [{"minutes_before": 5, "action": "display"}], "organizer": null, "attendees": [], "is_organizer": true}], "total": 2, "from": "2026-01-01", "to": "2026-01-31", "timezone": "Europe/Berlin", "errors": []}',
        notes => [ 'A calendar that would not answer costs the list that calendar and a line in `errors`.', 'An event is named by its calendar\'s slug and its file (the two path parameters of the other abilities), never by the uid alone: that is how CalDAV stores it.' ],
    },
    {
        id => 'calendar-add', title => 'Add an event', method => 'POST', path => '/calendar/events', who => 'signed-in', scope => 'write', status => 201,
        summary => 'A new event in one of your calendars, written over CalDAV as a phone would.',
        description => 'The start is a date-time (an offset or Z is honoured; none means the realm\'s calendar zone) or a date for a whole-day event; the end is an hour (a day) after the start when left out. The title is required (200 characters at most), the location up to 200, the description up to 20000. `repeat` makes a series: daily, weekly, monthly or yearly. ' . $TIMES . ' ' . $GUESTS . ' ' . $INVITES,
        params => [ { name => 'calendar', in => 'body', about => 'The calendar\'s slug; the first calendar when left out.', example => 'family' },
                    { name => 'title', in => 'body', required => 1, about => 'The title.', example => 'Dentist' },
                    { name => 'start', in => 'body', required => 1, about => 'When it starts: a date-time, or a date for a whole day.', example => '2026-01-20T16:00:00+01:00' },
                    { name => 'end', in => 'body', about => 'When it ends (exclusive for a whole day); an hour or a day after the start when left out.', example => '2026-01-20T17:00:00+01:00' },
                    { name => 'all_day', in => 'body', about => 'true for a whole-day event (a date as start says the same).', example => 'false' },
                    { name => 'location', in => 'body', about => 'Where.', example => 'Main St 3' },
                    { name => 'description', in => 'body', about => 'The notes of the event.', example => 'Bring the card.' },
                    { name => 'repeat', in => 'body', about => 'none (the default), daily, weekly, monthly or yearly.', example => 'none' },
                    { name => 'attendees', in => 'body', about => 'The guests: a list of addresses ("ann@example.org", "Ann <ann@example.org>"), or of objects {email, name, role}.', example => ['ann@example.org'] },
                    { name => 'alarms', in => 'body', about => 'The reminders: a list of minutes before the start (15), strings ("15 email", "1d", "2h"), or objects {minutes_before, action}.', example => [30] },
                    { name => 'notify', in => 'body', about => 'false: mail the guests nothing (they are on the event all the same); true when left out.', example => 'true' } ],
        response => '{"calendar": "family", "file": "7f3a9c.ics", "uid": "7f3a9c", "title": "Dentist", "...": "every field of calendar-event", "invitations": {"sent": ["ann@example.org"], "updated": [], "cancelled": [], "error": null}}',
        notes => [ 'What will not do answers 400 with the app\'s sentence (`{"error": "The end is not after the start."}`); a calendar that is not yours 404; an account with no calendar yet 404 (calendar-create makes one).' ],
    },
    {
        id => 'calendar-event', title => 'Show an event', method => 'GET', path => '/calendar/events/#calendar/#file', who => 'signed-in', scope => 'read',
        summary => 'One event with every field, or one occurrence of a series.',
        description => 'With `recurrence_id` (from calendar-events) the answer is that one occurrence: its own fields when a client changed it on its own (`changed` true), else the series\' fields on that day. `repeat` is none, daily, weekly, monthly, yearly or custom (a rule the app does not write itself; `rrule` has it); `changed_occurrences` and `excluded_occurrences` count what was changed or deleted one by one. The etag is what calendar-update and calendar-delete may send to refuse a change over someone else\'s. `occurrence_key` is the occurrence\'s key (the series\' first one for a series read without recurrence_id; null when it does not repeat). ' . $TIMES . ' ' . $GUESTS,
        params => [ { name => 'calendar', in => 'path', required => 1, about => 'The calendar\'s slug.', example => 'family' }, { name => 'file', in => 'path', required => 1, about => 'The event\'s file, from calendar-events.', example => '7f3a9c.ics' },
                    { name => 'recurrence_id', in => 'query', about => 'One occurrence of a series, by its key from calendar-events.', example => '20260121T090000' } ],
        response => $EVENT,
        notes => [ 'No such event, calendar or occurrence answers 404.' ],
    },
    {
        id => 'calendar-update', title => 'Change an event', method => 'PATCH', path => '/calendar/events/#calendar/#file', who => 'signed-in', scope => 'write',
        summary => 'Change what is given of an event, or of one occurrence of a series; the rest stays.',
        description => 'A key given is set, one left out is kept -- a new start alone moves the end with it, the length kept. With `recurrence_id` the one occurrence changes (a RECURRENCE-ID override in the same file, as RFC 5545 has it; a phone sees the same change), without it the series: a new start or repeat on a series makes it whole again, as the page warns. Send the `etag` you read to refuse the change when the event changed meanwhile (409, the stored event in `current`); without it the change goes over what is there. `to_calendar` moves the event (the whole series) to another of your calendars, with the other changes. `attendees` is the whole new guest list (an answer a guest gave is kept by address), `alarms` the whole new set of reminders; left out, both stay. The guests are the series\': with `recurrence_id` an occurrence takes alarms but not attendees. When the event\'s organizer is someone else you are a guest: the guest list is theirs (403), your own answer is calendar-set-attendee-status. ' . $TIMES . ' ' . $GUESTS . ' ' . $INVITES,
        params => [ { name => 'calendar', in => 'path', required => 1, about => 'The calendar\'s slug.', example => 'family' }, { name => 'file', in => 'path', required => 1, about => 'The event\'s file.', example => '7f3a9c.ics' },
                    { name => 'recurrence_id', in => 'query', about => 'One occurrence of a series, by its key.', example => '20260121T090000' },
                    { name => 'title', in => 'body', about => 'The title.', example => 'Dentist (moved)' }, { name => 'start', in => 'body', about => 'When it starts.', example => '2026-01-21T16:00:00+01:00' },
                    { name => 'end', in => 'body', about => 'When it ends.', example => '2026-01-21T17:00:00+01:00' }, { name => 'all_day', in => 'body', about => 'true or false.', example => 'false' },
                    { name => 'location', in => 'body', about => 'Where.', example => 'Main St 3' }, { name => 'description', in => 'body', about => 'The notes.', example => 'Bring the card.' },
                    { name => 'repeat', in => 'body', about => 'none, daily, weekly, monthly, yearly, or custom to keep a rule of a client\'s own.', example => 'none' },
                    { name => 'etag', in => 'body', about => 'The etag you read; a stale one answers 409.', example => '"a1b2"' },
                    { name => 'to_calendar', in => 'body', about => 'Another calendar\'s slug: the event moves there.', example => 'work' },
                    { name => 'attendees', in => 'body', about => 'The guests, the whole list: a list of addresses, or of objects {email, name, role}; [] takes every guest off.', example => ['ann@example.org', 'Bob <bob@example.net>'] },
                    { name => 'alarms', in => 'body', about => 'The reminders, the whole set: a list of minutes before the start, strings ("15 email"), or objects {minutes_before, action}; [] removes them.', example => [10] },
                    { name => 'notify', in => 'body', about => 'false: mail the guests nothing about this change.', example => 'true' } ],
        response => '{"calendar": "family", "file": "7f3a9c.ics", "title": "Dentist (moved)", "...": "every field of calendar-event", "invitations": {"sent": [], "updated": ["ann@example.org"], "cancelled": [], "error": null}}',
        notes => [ 'A move to a calendar with an event of the same file answers 409 and moves nothing; one occurrence cannot move (400).' ],
    },
    {
        id => 'calendar-delete', title => 'Delete an event', method => 'DELETE', path => '/calendar/events/#calendar/#file', who => 'signed-in', scope => 'write',
        summary => 'Delete an event (a whole series), or take one occurrence out of a series.',
        description => 'Without `recurrence_id` the file goes (a series with every occurrence); with it the master gets an EXDATE for that day and the series goes on, as the page\'s "Delete this event" on an occurrence does. `etag` in the query refuses the deletion when the event changed meanwhile (409). The guests of an event you organize are mailed a cancellation (an occurrence taken out: an update of the series), unless `notify=false`; `invitations` says who.',
        params => [ { name => 'calendar', in => 'path', required => 1, about => 'The calendar\'s slug.', example => 'family' }, { name => 'file', in => 'path', required => 1, about => 'The event\'s file.', example => '7f3a9c.ics' },
                    { name => 'recurrence_id', in => 'query', about => 'One occurrence of a series, by its key.', example => '20260121T090000' }, { name => 'etag', in => 'query', about => 'The etag you read.', example => '"a1b2"' },
                    { name => 'notify', in => 'query', about => 'false: the guests are not told.', example => 'true' } ],
        response => '{"ok": true, "deleted": "event", "invitations": {"sent": [], "updated": [], "cancelled": ["ann@example.org"], "error": null}}',
        notes => [ '`deleted` is event, series or occurrence. An event gone already answers 200 with `gone` true.' ],
    },
    {
        id => 'calendar-invite-resend', title => 'Send an invitation again', method => 'POST', path => '/calendar/events/#calendar/#file/invite', who => 'signed-in', scope => 'write',
        summary => 'The invitation of an event you organize, mailed again -- to every guest, or to the ones named.',
        description => 'For a guest who lost the mail, or an event whose guests came from a phone or an import (then you become its organizer first, and the invitation goes from your address). ' . $INVITES,
        params => [ { name => 'calendar', in => 'path', required => 1, about => 'The calendar\'s slug.', example => 'family' }, { name => 'file', in => 'path', required => 1, about => 'The event\'s file.', example => '7f3a9c.ics' },
                    { name => 'to', in => 'body', about => 'Only these guests: a list of their addresses; every guest when left out.', example => ['ann@example.org'] } ],
        response => '{"ok": true, "invitations": {"sent": ["ann@example.org"], "updated": [], "cancelled": [], "error": null}}',
        notes => [ 'An event without guests answers 400; one organized by someone else 403; an address that is no guest of it 400; the mail server refusing 502 with its words in `invitations.error`.' ],
    },
    {
        id => 'calendar-set-attendee-status', title => 'Set a guest\'s answer', method => 'POST', path => '/calendar/events/#calendar/#file/attendee-status', who => 'signed-in', scope => 'write',
        summary => 'A guest\'s yes, no or maybe on an event -- as its organizer for any guest (no mail), or as a guest for yourself (the organizer is told).',
        description => 'As the organizer: the answer a guest gave you some other way (a call, a word in the hall), recorded on the event; nobody is mailed. As a guest -- the event in your calendar has another organizer, and `email` is the address you were invited at (yours, or one of your masked addresses; your own address when left out): your answer on your copy, and the organizer told: at once on their event when they are an account of this realm, else by mail (an iTIP REPLY from that address, as Gmail\'s Yes/No/Maybe sends). The answers that come back by mail to an organizer of this realm are set by themselves within a minute or two (docs/calendar.md "Guests and invitations").',
        params => [ { name => 'calendar', in => 'path', required => 1, about => 'The calendar\'s slug.', example => 'family' }, { name => 'file', in => 'path', required => 1, about => 'The event\'s file.', example => '7f3a9c.ics' },
                    { name => 'email', in => 'body', about => 'The guest\'s address; your own when left out.', example => 'ann@example.org' },
                    { name => 'status', in => 'body', required => 1, about => 'accepted, declined, tentative or needs-action.', example => 'accepted' } ],
        response => $EVENT,
        notes => [ 'An address that is no guest of the event 404; another guest\'s answer on an event you do not organize 403. As a guest the answer carries `organizer_told`: updated, mailed, not updated or not mailed.' ],
    },
    {
        id => 'calendar-invitations', title => 'List my invitations', method => 'GET', path => '/calendar/invitations', who => 'signed-in', scope => 'read',
        summary => 'Invitations to you from people of this realm: waiting for an answer, or answered.',
        description => 'When an account of this realm invites you (at your address or a masked one), the invitation comes by mail and waits here too, with the event as it was sent. `state` is new (no answer yet), accepted, tentative, declined or cancelled (by the organizer); `calendar`/`file` say where the event went in your calendars once you said yes or maybe. Invitations from outside the realm come by mail only (your mail program answers them). Past events and cancelled ones are left out unless `all=true`. ' . $TIMES,
        params => [ { name => 'all', in => 'query', about => 'true: the past and cancelled ones too.', example => 'false' } ],
        response => '{"items": [{"invitation_id": 7, "state": "new", "rsvp_status": "needs-action", "uid": "7f3a9c", "address": "you@example.com", "organizer": {"email": "ann@example.com", "name": "Ann"}, "title": "Dinner", "location": "Main St 3", "description": "", "start": "2026-01-24T19:00:00+01:00", "end": "2026-01-24T21:00:00+01:00", "all_day": false, "recurring": false, "attendees": [{"email": "you@example.com", "name": null, "role": "required", "rsvp_status": "needs-action"}], "calendar": null, "file": null, "received_at": "2026-01-10T09:00:00Z", "answered_at": null}], "total": 1, "waiting": 1}',
    },
    {
        id => 'calendar-invitation-answer', title => 'Answer an invitation', method => 'POST', path => '/calendar/invitations/:invitation_id/answer', who => 'signed-in', scope => 'write',
        summary => 'Yes, maybe or no to an invitation from this realm: yes and maybe put the event in your calendar; the organizer\'s event shows your answer at once.',
        description => 'accepted (yes) or tentative (maybe) writes the event into the calendar named (the one it is in already, else your first -- an account with no calendar yet gets its first one, "Calendar", made for the answer and named in `calendar_made`) with your answer on it and the organizer\'s reminders (your own once the event is in your calendar); declined (no) takes it out again. The organizer\'s copy gets your answer straight away (`organizer_told`); a later change by the organizer updates the copy in your calendar, and a cancellation takes it out.',
        params => [ { name => 'invitation_id', in => 'path', required => 1, about => 'The invitation\'s id, from calendar-invitations.', example => '7' },
                    { name => 'answer', in => 'body', required => 1, about => 'accepted, tentative or declined (yes, maybe, no).', example => 'accepted' },
                    { name => 'calendar', in => 'body', about => 'The calendar to put it in, by slug.', example => 'family' } ],
        response => '{"invitation_id": 7, "state": "accepted", "rsvp_status": "accepted", "title": "Dinner", "calendar": "family", "file": "5d41402abc4b2a76b9719d911017c592.ics", "...": "the rest as calendar-invitations", "organizer_told": true}',
        notes => [ 'No such invitation 404; a cancelled one 409; a calendar named that is not yours 404.' ],
    },
    {
        id => 'calendar-settings', title => 'Show my calendar settings', method => 'GET', path => '/calendar/settings', who => 'signed-in', scope => 'read',
        summary => 'The zone and the week start the realm\'s calendar uses, and the account\'s mail-links switches.',
        description => 'The time zone and the first day of the week are the realm\'s (features.calendar.timezone, week_start: the calendar keeps none per account; the times every calendar ability gives are in this zone). `mail_links` is the account\'s own: whether incoming mail gets an "Add this to your calendar" line, and whether the AI proposes events from it by itself (null when the realm does not run mail links); `ai` says whether the calendar\'s AI is on here.',
        response => '{"timezone": "Europe/Berlin", "week_start": "monday", "mail_links": {"enabled": true, "auto_propose": false}, "ai": true}',
    },
    {
        id => 'set-calendar-settings', title => 'Set my calendar settings', method => 'PUT', path => '/calendar/settings', who => 'signed-in', scope => 'write',
        summary => 'Turn the "Add this to your calendar" line in your incoming mail on or off.',
        description => 'The same switch as the calendar\'s settings page. Turning it off turns automatic proposals off too; turning those on means agreeing to a notice, which is done on the page (an `auto_propose` of true here answers 400).',
        params => [ { name => 'mail_links', in => 'body', required => 1, about => 'true or false.', example => 'true' } ],
        response => '{"timezone": "Europe/Berlin", "week_start": "monday", "mail_links": {"enabled": true, "auto_propose": false}, "ai": true}',
    },
    {
        id => 'calendar-suggestions', title => 'List the suggestions', method => 'GET', path => '/calendar/suggestions', who => 'signed-in', scope => 'read',
        summary => 'The events the AI found in your incoming mail, waiting for you to save or dismiss them.',
        description => 'For an account that turned "Propose automatically" on (set on the calendar\'s settings page): each proposal with the mail it came from, what the AI read -- title, when, where, why -- and `dated`, false when no date was found (then save-suggestion needs a `start`). On a realm whose calendar AI is off this answers 404. '
                     . 'The mail it came from: `message_id` (its Message-ID header, angle brackets included, as mail-read answers it; null when none was recorded), and `mailbox` and `uid` -- the message found by that Message-ID in INBOX, else the Archive folder, ready for mail-read -- or null when it is in neither any more (or the mailbox could not be opened: the list never fails for it). '
                     . 'To see one message\'s suggestions only: `message_id` (with or without the angle brackets), or `uid` and `mailbox` as mail-read names the message; given together, all must match; `total` counts what is answered.',
        params => [ { name => 'message_id', in => 'query', about => 'Only the suggestions from the mail with this Message-ID (angle brackets optional).', example => '<a1b2c3@example.com>' },
                    { name => 'uid', in => 'query', about => 'With mailbox: only the suggestions from that message.', example => 4120 },
                    { name => 'mailbox', in => 'query', about => 'With uid: the folder the message is in.', example => 'INBOX' } ],
        notes => [ 'uid without mailbox (or the other way round) answers 400; a uid that is not a number 400.' ],
        response => '{"items": [{"token": "...", "title": "Dinner at Ann\'s", "when": "2026-01-24 19:00", "where": "Main St 3", "kind": "meal", "why": "the mail names a day and a time", "confidence": "high", "sender": "ann@example.com", "subject": "Dinner on Saturday?", "dated": true, "message_id": "<a1b2c3@example.com>", "mailbox": "INBOX", "uid": 4120}], "total": 1}',
    },
    {
        id => 'save-suggestion', title => 'Save a suggestion', method => 'POST', path => '/calendar/suggestions/:token/save', who => 'signed-in', scope => 'write', status => 201,
        summary => 'The suggested event goes into your first calendar (or the one `calendar` names): as proposed, or with the fields you changed.',
        description => 'With no body the proposal is saved as it is. `calendar` (a calendar\'s slug from calendar-list, in the body or the query) saves it into that calendar instead of the first. Any of `title`, `start`, `end`, `location`, `all_day` and `description` in the body take the place of the proposal\'s own before it is saved (an app\'s "Edit calendar entry"), read as calendar-add reads them: a start given alone moves the end with it, the length kept. Either way the suggestion leaves the pending list.',
        params => [ { name => 'token', in => 'path', required => 1, about => 'The suggestion\'s token from calendar-suggestions.', example => '...' },
                    { name => 'calendar', in => 'body', about => 'The calendar to save into, by its slug (calendar-list); the first when not given.', example => 'work' },
                    { name => 'title', in => 'body', about => 'The title instead of the proposal\'s.', example => 'Dinner at Ann\'s' },
                    { name => 'start', in => 'body', about => 'When it starts: a date-time, or a date for a whole day; required for a proposal without a date.', example => '2026-01-24T19:30:00+01:00' },
                    { name => 'end', in => 'body', about => 'When it ends (exclusive for a whole day).', example => '2026-01-24T22:00:00+01:00' },
                    { name => 'location', in => 'body', about => 'Where.', example => 'Main St 3' },
                    { name => 'all_day', in => 'body', about => 'true for a whole-day event.', example => 'false' },
                    { name => 'description', in => 'body', about => 'The notes of the event.', example => 'Bring wine.' } ],
        response => $EVENT,
        notes => [ 'A suggestion already saved answers 409; one that is not valid any more (expired, or not yours) 404; a calendar that is not one of yours 404 (`{"error": "No such calendar: work is not one of your calendars (calendar-list names them)."}`); a proposal without a date and no `start` 400.',
                   'What will not do answers 400 with a sentence: a field the save does not take (`{"error": "A suggestion is saved with title, start, end, location, all_day and description; color is not among them."}`), a start that is not a date, an end not after the start.' ],
    },
    {
        id => 'dismiss-suggestion', title => 'Dismiss a suggestion', method => 'POST', path => '/calendar/suggestions/:token/dismiss', who => 'signed-in', scope => 'write',
        summary => 'Drop a suggestion; mail from that sender is asked about less often the more you dismiss.',
        params => [ { name => 'token', in => 'path', required => 1, about => 'The suggestion\'s token.', example => '...' } ],
        response => '{"ok": true, "token": "..."}',
    },
    # ---- BEGIN calendar import (docs/calendar.md "Importing a calendar"; the records relay to the app's /app/api/imports family) ----
    {
        id => 'calendar-import', title => 'Import a calendar file', method => 'POST', path => '/calendar/imports', who => 'signed-in', scope => 'write',
        mcp => 0,                 # bytes in: not an MCP tool (docs/api.md "Apps and AI clients")
        summary => 'An .ics (or .ical) file, or a .zip of them (a Google Calendar export), into your calendars -- at once when small, in the background when big.',
        description => 'Send the file as a multipart part named `file`, with the fields `calendar` (a slug from calendars: everything goes into that one; left out, every calendar in the file becomes a new calendar named as the file names it, " (2)" when you have one of that name already) and `replace` (true: an event that is here already, by UID, is replaced by the file\'s; off: it is skipped and counted). Or send the file itself as the body with `?name=<its name>&calendar=&replace=`. A series\' master and its changed occurrences are one event; alarms, attendees, attachments and every X- property come along. A file of a few hundred components or fewer is written now and the answer is 200 with the counts; a bigger one is queued -- 202 with the row, `state` queued -- and a calendar node imports it within the minute: calendar-import-status follows it. Importing the same file twice adds nothing. The size cap is features.calendar.import_max_mb (50 MB); a zip may not unpack to more than twice it.',
        params => [ { name => 'file', in => 'body', type => 'file', required => 1, about => 'The .ics, .ical or .zip, as a multipart part.', example => '@export.zip' },
                    { name => 'calendar', in => 'body', about => 'The slug of one of your calendars to import into; left out, new calendars from the file.', example => 'family' },
                    { name => 'replace', in => 'body', about => 'true: an event already here (by UID) is replaced by the file\'s; the default skips it.', example => 'false' } ],
        body_type => 'multipart/form-data', body => "file=\@export.zip\ncalendar=family",
        curl => "curl -s -X POST '\$b/api/v1/calendar/imports' \\\n  -H \"Authorization: Bearer \$TOKEN\" \\\n  -F file=\@export.zip",
        perl => "use Mojo::UserAgent;\nmy \$ua  = Mojo::UserAgent->new;\nmy \$res = \$ua->post('\$b/api/v1/calendar/imports' => {Authorization => \"Bearer \$ENV{TOKEN}\"} => form => {file => {file => 'export.zip'}})->result;\ndie \$res->json->{error} // \$res->message unless \$res->is_success;\nprint \$res->body;",
        response => '{"import_id": 12, "state": "done", "file": "export.zip", "size": 38077, "target": null, "replace": false, "asked_at": "2026-12-25T10:00:00Z", "started_at": "2026-12-25T10:00:00Z", "ended_at": "2026-12-25T10:00:02Z", "progress": null, "added": 120, "replaced": 0, "skipped": 0, "failed": 0, "events": 123, "todos": 0, "journals": 0, "resources": 120, "calendars": [{"slug": "sample-family-calendar", "name": "Sample Family Calendar", "made": true, "added": 120, "replaced": 0, "skipped": 0, "failed": 0, "events": 123}], "errors": [], "skipped_members": [], "error": null, "summary": "120 added, 0 replaced, 0 skipped, 0 failed (123 events in 1 calendar)"}',
        notes => [ 'A file that is not a calendar, or too big, answers 400 with a sentence (`{"error": "Nothing to import: the file is not a calendar (no BEGIN:VCALENDAR)."}`); a `calendar` that is not yours 404; more than three imports waiting or running already 429.',
                   'The API takes bodies up to 64 MB in one request, whatever import_max_mb says above that.' ],
    },
    {
        id => 'calendar-imports', title => 'List my imports', method => 'GET', path => '/calendar/imports', who => 'signed-in', scope => 'read',
        summary => 'Your calendar imports, newest first: queued, running, done with the counts, or failed with why.',
        description => 'Each row as calendar-import answers it; `progress` is `{done, total}` while one runs. Only your own: the imports of other accounts do not exist to you. Finished rows are kept for 30 days.',
        params => [ { name => 'limit', in => 'query', about => 'How many, 20 by default, 200 at most.', example => '20' } ],
        response => '{"items": [{"import_id": 12, "state": "running", "file": "export.zip", "size": 442320, "target": null, "replace": false, "asked_at": "2026-12-25T10:00:00Z", "started_at": "2026-12-25T10:00:30Z", "ended_at": null, "progress": {"done": 300, "total": 648}, "added": null, "replaced": null, "skipped": null, "failed": null, "events": null, "todos": null, "journals": null, "resources": null, "calendars": null, "errors": null, "skipped_members": null, "error": null, "summary": null}], "total": 1}',
    },
    {
        id => 'calendar-import-status', title => 'Show an import', method => 'GET', path => '/calendar/imports/:import_id', who => 'signed-in', scope => 'read',
        summary => 'One import of yours: its state, its progress while it runs, its counts once done.',
        description => '`state` is queued (a calendar node takes it within the minute), running (`progress` says how far), done (`added`, `replaced`, `skipped`, `failed`, `events`, the `calendars` made or filled, the first `errors`) or failed (`error` says why). hearth-cli `cal import --wait` polls this.',
        params => [ { name => 'import_id', in => 'path', required => 1, about => 'The import\'s id, from calendar-import or calendar-imports.', example => '12' } ],
        response => '{"import_id": 12, "state": "done", "file": "export.zip", "size": 442320, "target": null, "replace": false, "asked_at": "2026-12-25T10:00:00Z", "started_at": "2026-12-25T10:00:30Z", "ended_at": "2026-12-25T10:00:52Z", "progress": null, "added": 648, "replaced": 0, "skipped": 0, "failed": 0, "events": 655, "todos": 0, "journals": 0, "resources": 648, "calendars": [{"slug": "sample-family-calendar", "name": "Sample Family Calendar", "made": true, "added": 648, "replaced": 0, "skipped": 0, "failed": 0, "events": 655}], "errors": [], "skipped_members": [], "error": null, "summary": "648 added, 0 replaced, 0 skipped, 0 failed (655 events in 1 calendar)"}',
        notes => [ 'An import that is not yours, or none by that id, answers 404.' ],
    },
    # ---- END calendar import ----
);

my $CARD = '{"uid": "8d2e1f", "name": "Ann Other", "email": "ann@example.com", "tel": "+1 555 0100", "emails": [{"value": "ann@example.com", "type": "home", "pref": true}], "tels": [{"value": "+1 555 0100", "type": "cell", "pref": true}], "org": "Example Ltd", "title": "Engineer", "nickname": "", "starred": false, "labels": ["Friends"], "birthday": "1990-04-12", "has_photo": false, "book": "contacts", "updated": "2026-12-20T10:00:00Z", "etag": "\"e12\"", "n": {"family": "Other", "given": "Ann", "additional": "", "prefix": "", "suffix": ""}, "org_units": [], "urls": [], "addresses": [{"type": "home", "pobox": "", "ext": "", "street": "Main St 3", "city": "Springfield", "region": "", "code": "12345", "country": "", "text": "Main St 3\nSpringfield 12345"}], "note": "", "photo": null, "trashed": null, "version": "3.0"}';
my @CONTACT_FIELDS = (
    { name => 'given', in => 'body', about => 'The first name.', example => 'Ann' }, { name => 'family', in => 'body', about => 'The last name.', example => 'Other' },
    { name => 'prefix', in => 'body', about => 'A prefix (Dr).', example => '' }, { name => 'additional', in => 'body', about => 'A middle name.', example => '' }, { name => 'suffix', in => 'body', about => 'A suffix.', example => '' },
    { name => 'name', in => 'body', about => 'The name as one piece, when the parts are not given.', example => 'Ann Other' },
    { name => 'nickname', in => 'body', about => 'A nickname.', example => '' }, { name => 'org', in => 'body', about => 'The company.', example => 'Example Ltd' }, { name => 'title', in => 'body', about => 'The job title.', example => 'Engineer' },
    { name => 'birthday', in => 'body', about => 'YYYY-MM-DD, or --MM-DD without the year.', example => '1990-04-12' }, { name => 'note', in => 'body', about => 'Notes.', example => '' },
    { name => 'emails', in => 'body', about => 'A list of addresses, or of {value, type: home|work|other, pref}.', example => ['ann@example.com'] },
    { name => 'tels', in => 'body', about => 'A list of numbers, or of {value, type: cell|home|work|main|fax|pager|other, pref}.', example => ['+1 555 0100'] },
    { name => 'urls', in => 'body', about => 'A list of websites, or of {value, type}.', example => [] },
    { name => 'addresses', in => 'body', about => 'A list of {street, city, region, code, country, type: home|work|other}.', example => [{ street => 'Main St 3', city => 'Springfield', code => '12345', type => 'home' }] },
    { name => 'labels', in => 'body', about => 'A list of labels (the vCard\'s categories; a phone shows them as groups).', example => ['Friends'] },
    { name => 'starred', in => 'body', about => 'true: a favorite.', example => 'false' },
    # BEGIN pim-contacts-identities: the photo in the body (docs/contacts.md "The photo")
    { name => 'photo', in => 'body', about => 'The photo: the image as base64 or a data: URI (JPEG, PNG, GIF or WebP, 2 MB at most); null takes it off. contacts-set-photo sends the file itself.', example => 'data:image/png;base64,iVBORw0KGgo...' },
    # END pim-contacts-identities
);
my @CONTACTS = (
    {
        id => 'address-books', title => 'List my address books', method => 'GET', path => '/contacts/books', who => 'signed-in', scope => 'read',
        summary => 'The account\'s address books with how many contacts each holds, and the trash.',
        description => 'The contacts app\'s own answer (contacts.<base_domain>/api/books), relayed as it is: every address book of the account as a phone sees them over CardDAV. The trash is an address book of its own, made when the first contact is deleted (null before).',
        response => '{"items": [{"slug": "contacts", "name": "Contacts", "contacts": 120}], "total": 1, "trash": {"slug": "trash", "name": "Trash", "contacts": 2}}',
        notes => [ 'Every contacts ability answers 503 `{"error": "no node runs contacts in this realm"}` when the realm has no contacts node, 502 when none can be reached, and 503 `{"error": "The contacts server did not answer: ..."}` when Radicale is down on the node asked.' ],
    },
    {
        id => 'contacts-list', title => 'List my contacts', method => 'GET', path => '/contacts', who => 'signed-in', scope => 'read',
        summary => 'The contacts, alphabetical by name, a hundred at a time; by words, by label, or the favorites.',
        description => 'Every contact of every live address book as the page lists them (the trash apart): `q` searches name, nickname, company, title, emails, phones, labels and notes as the page\'s box does (a run of three digits or more matches a phone number); `label` one label; `starred=1` the favorites. Each row is a summary -- uid (the handle every other contacts ability takes), name, the first email and phone on their own, every email and phone with its type, company, title, nickname, starred, labels, birthday, has_photo, the address book, when last changed and the etag; contacts-get has the rest. `offset` and `limit` page; `next` is the offset of the next page, null at the end.',
        params => [ { name => 'q', in => 'query', about => 'Words to search for.', example => 'ann' }, { name => 'label', in => 'query', about => 'One label.', example => 'Friends' },
                    { name => 'starred', in => 'query', about => '1: the favorites alone.', example => '1' },
                    { name => 'limit', in => 'query', about => 'How many, 100 by default, 500 at most.', example => '100' }, { name => 'offset', in => 'query', about => 'Skip this many (the previous answer\'s `next`).', example => '0' } ],
        response => '{"items": [{"uid": "8d2e1f", "name": "Ann Other", "email": "ann@example.com", "tel": "+1 555 0100", "emails": [{"value": "ann@example.com", "type": "home", "pref": true}], "tels": [{"value": "+1 555 0100", "type": "cell", "pref": true}], "org": "Example Ltd", "title": "Engineer", "nickname": "", "starred": true, "labels": ["Friends"], "birthday": "1990-04-12", "has_photo": false, "book": "contacts", "updated": "2026-12-20T10:00:00Z", "etag": "\"e12\""}], "total": 1, "offset": 0, "limit": 100, "next": null}',
    },
    {
        id => 'contacts-create', title => 'Add a contact', method => 'POST', path => '/contacts', who => 'signed-in', scope => 'write', status => 201,
        summary => 'A new card in your first address book (made as "Contacts" when you have none), written over CardDAV as a phone would.',
        description => 'A name (its parts, or `name` as one piece), a company, an email address or a phone number is needed; fields are 200 characters at most, a label 100, the notes 20000. The emails, phones and websites are lists of plain values or of `{value, type, pref}`; the first is preferred when none says so. A phone synced to the account sees the card at its next sync.',
        params => \@CONTACT_FIELDS,
        response => $CARD,
        notes => [ 'What will not do answers 400 with the app\'s sentence (`{"error": "An email address does not look like one."}`).' ],
    },
    {
        id => 'contacts-trash', title => 'List the trash', method => 'GET', path => '/contacts/trash', who => 'signed-in', scope => 'read',
        summary => 'The contacts in the trash, newest deletion first, with when each was deleted.',
        description => 'A contact in the trash goes for good after features.contacts.trash_days (30); contacts-restore brings it back before then. Phones that sync every address book see the trash as a list called "Trash".',
        response => '{"items": [{"uid": "8d2e1f", "name": "Ann Other", "email": "ann@example.com", "tel": "", "emails": [{"value": "ann@example.com", "type": "home", "pref": true}], "tels": [], "org": "", "title": "", "nickname": "", "starred": false, "labels": [], "birthday": "", "has_photo": false, "book": "trash", "updated": "2026-12-22T10:00:00Z", "etag": "\"e40\"", "trashed": "2026-12-22T10:00:00Z"}], "total": 1, "days": 30}',
    },
    # BEGIN pim-contacts-identities: the trash for good (registered before contacts-get: /contacts/trash/... is never a uid)
    {
        id => 'contacts-empty-trash', title => 'Empty the contacts\' trash', method => 'POST', path => '/contacts/trash/empty', who => 'signed-in', scope => 'write',
        summary => 'Every card in the trash is deleted for good, at once; asks for confirm=true.',
        description => 'What the trash page\'s "Empty the trash" does: each card of the Trash address book is deleted from the server (a phone sees them go at its next sync). Nothing comes back afterwards. Without `confirm` (true) nothing happens: 400 with the sentence.',
        params => [ { name => 'confirm', in => 'body', required => 1, about => 'true: yes, delete every card in the trash for good.', example => 'true' } ],
        response => '{"ok": true, "deleted": 3, "failed": 0}',
        notes => [ '`failed` counts the cards the server would not delete (changed meanwhile); `ok` is false when there were any -- ask again.' ],
    },
    {
        id => 'contacts-destroy', title => 'Delete a contact for good', method => 'DELETE', path => '/contacts/trash/#uid', who => 'signed-in', scope => 'write',
        summary => 'One card of the trash is deleted for good; asks for confirm=true.',
        description => 'A card goes to the trash first (contacts-delete); this deletes it from there, from the server and every synced phone, for good. Without `confirm=true` nothing happens (400).',
        params => [ { name => 'uid', in => 'path', required => 1, about => 'The contact\'s uid, from contacts-trash.', example => '8d2e1f' },
                    { name => 'confirm', in => 'query', required => 1, about => 'true: yes, delete it for good.', example => 'true' } ],
        response => '{"ok": true, "uid": "8d2e1f", "deleted": true}',
        notes => [ 'A card that is not in the trash answers 404 (delete it with contacts-delete first); one changed meanwhile 409.' ],
    },
    # END pim-contacts-identities
    {
        id => 'contacts-labels', title => 'List my labels', method => 'GET', path => '/contacts/labels', who => 'signed-in', scope => 'read',
        summary => 'Every label in use with how many contacts carry it.',
        description => 'A label lives on the contacts that carry it (the vCard\'s categories, which a phone shows as groups): there is no list of labels of its own, so a label with no contact is not here. Starred is the Favorites group and not a label.',
        response => '{"items": [{"name": "Friends", "count": 12}, {"name": "Work", "count": 30}], "total": 2}',
    },
    # ---- BEGIN contacts export (docs/contacts.md "Exporting"; relayed to the app's /api/export, registered before contacts-get) ----
    {
        id => 'contacts-export', title => 'Export my contacts as a file', method => 'GET', path => '/contacts/export', who => 'signed-in', scope => 'read',
        mcp => 0,                 # bytes out, possibly megabytes: not an MCP tool (docs/api.md "Apps and AI clients"); contacts-list pages the same cards as JSON
        summary => 'Every contact (or the ones a search, a label or an address book picks) as one file: vCard (the default), CSV or a Markdown table.',
        description => 'Not JSON: the answer is the file, as the contacts page\'s Export buttons download it, with a `Content-Disposition` naming it `contacts-<date>.<format>` (`contacts-<book, label or search>-<date>.<format>` when one was asked for; ASCII in `filename`, the real name in `filename*`) and `X-Hearth-Contacts` the number of contacts in it. '
                     . '`format=vcf` (text/vcard): every card as the address book stores it, photos and every property a phone wrote included -- what any address book imports. '
                     . '`format=csv` (text/csv): Google Contacts\' own column names (First Name, Last Name, E-mail 1 - Label, E-mail 1 - Value, Phone 1 - ..., Address 1 - ..., Website 1 - ..., Organization Name, Labels, Name), as many numbered columns as the contact with the most needs, one row per contact, UTF-8 (`bom=1` puts a byte-order mark in front, which Excel needs to show accents), every cell that starts with = + - or @ given a \' in front so a spreadsheet never runs it as a formula; contacts.google.com, Outlook.com and contacts-import read it back, the last with the same cards (a `UID` column ends the row, so importing your own export again adds nothing). '
                     . '`format=md` (text/markdown): a table -- Name | Email | Phone | Organisation | Birthday | Notes -- under a line with the count and the date, sorted by name, ready to paste into a note; no photos. '
                     . 'The trash is never in it. The file is streamed a few hundred contacts at a time, so ten thousand contacts start arriving at once.',
        params => [ { name => 'format', in => 'query', required => 0, about => 'vcf (the default), csv or md.', example => 'csv' },
                    { name => 'book', in => 'query', required => 0, about => 'One address book\'s slug (from address-books); every live book when left out.', example => 'contacts' },
                    { name => 'label', in => 'query', required => 0, about => 'Only the contacts with this label.', example => 'Friends' },
                    { name => 'q', in => 'query', required => 0, about => 'Only the contacts the list\'s search finds for these words (name, nickname, company, title, emails, phones, labels, notes; three digits or more inside a phone number).', example => 'acme' },
                    { name => 'starred', in => 'query', required => 0, about => '1: only the favorites.', example => '1' },
                    { name => 'bom', in => 'query', required => 0, about => 'csv only: 1 puts a UTF-8 byte-order mark first (for Excel).', example => '1' } ],
        response => '"BEGIN:VCARD ... END:VCARD for every contact (text/vcard); or the CSV with its header row (text/csv); or the Markdown table (text/markdown)"',
        notes => [ 'A format that is not vcf, csv or md answers 400 `{"error": "format is vcf, csv or md"}`; a book that is not yours or not there 404 `{"error": "No such address book."}`; a label or a search that finds nobody answers the file with no contact in it (the CSV\'s header row, the table\'s head).' ],
        curl => "curl -s -OJ '\$b/api/v1/contacts/export?format=csv' \\\n  -H \"Authorization: Bearer \$TOKEN\"       # -OJ: saved as contacts-2026-12-31.csv",
        perl => "use Mojo::UserAgent;\nmy \$ua  = Mojo::UserAgent->new;\nmy \$res = \$ua->get('\$b/api/v1/contacts/export?format=csv' => {Authorization => \"Bearer \$ENV{TOKEN}\"})->result;\ndie \$res->json->{error} // \$res->message unless \$res->is_success;\n\$res->save_to('contacts.csv');",
    },
    # ---- END contacts export ----
    # ---- BEGIN contacts import (docs/contacts.md "Importing"; the records relay to the app's /api/import and /api/imports family) ----
    {
        id => 'contacts-import', title => 'Import contacts', method => 'POST', path => '/contacts/import', who => 'signed-in', scope => 'write',
        mcp => 0,                 # bytes in or out: not an MCP tool (docs/api.md "Apps and AI clients")
        summary => 'Cards from a .vcf (vCard 3.0 or 4.0) or a Google Contacts CSV export, into an address book -- at once when small, in the background when big.',
        description => 'Send the file as a multipart part named `file` with an optional `book` field (hearth-cli: `contacts import contacts.vcf --wait`), or the file itself as the body (`Content-Type: text/vcard` or `text/csv`, `?name=<its name>&book=`), or its text as `text` in a JSON body. The file is looked at first -- how many cards, with an email, with a phone -- and the answer comes at once. A file of 200 cards or fewer that can be written in about ten seconds is imported now: **200** with the counts (`cards`, `added`, `existed`, `failed`, `book`) as this ability has always answered, plus `import_id`, `state` "done", `cards_found` and `status_path`. A bigger file is queued: **202** with the import\'s row (as contacts-import-status answers it: `import_id`, `state` "queued", `cards_found`, `status_path`, ...) and the node whose Radicale is live imports it within the minute, thousands of cards in seconds; follow it with contacts-import-status. An app must take both answers. A card that is there already (the same UID, in a live book or the trash) is left alone, so importing the same file twice adds nothing; a card without a UID gets one made from what it says, the same every time. 50 MB at most.',
        params => [ { name => 'file', in => 'body', type => 'file', about => 'The .vcf or .csv, as a multipart part (or send the file itself as the body).', example => '@contacts.vcf' },
                    { name => 'text', in => 'body', about => 'The contents of the .vcf or .csv, in a JSON body instead of a file.', example => "BEGIN:VCARD\nVERSION:3.0\nFN:Ann Other\nEMAIL:ann\@example.com\nEND:VCARD" },
                    { name => 'book', in => 'body', about => 'The address book\'s slug; the first one when left out.', example => 'contacts' },
                    { name => 'name', in => 'body', about => 'The file\'s name, when the text could be either kind (a .csv is read as Google\'s export).', example => 'contacts.vcf' } ],
        body_type => 'multipart/form-data', body => "file=\@contacts.vcf",
        curl => "curl -s -X POST '\$b/api/v1/contacts/import' \\\n  -H \"Authorization: Bearer \$TOKEN\" \\\n  -F file=\@contacts.vcf",
        perl => "use Mojo::UserAgent;\nmy \$ua  = Mojo::UserAgent->new;\nmy \$res = \$ua->post('\$b/api/v1/contacts/import' => {Authorization => \"Bearer \$ENV{TOKEN}\"} => form => {file => {file => 'contacts.vcf'}})->result;\ndie \$res->json->{error} // \$res->message unless \$res->is_success;\nprint \$res->body;    # 200: imported; 202: queued, follow status_path",
        response => '{"ok": true, "cards": 3, "added": 2, "existed": 1, "failed": 0, "book": {"slug": "contacts", "name": "Contacts"}, "import_id": 41, "state": "done", "cards_found": 3, "status_path": "/api/v1/contacts/imports/41"}',
        notes => [ 'A big file answers 202: `{"ok": true, "cards": 3012, "import_id": 42, "state": "queued", "file": "contacts.vcf", "size": 1683122, "kind": "vcard", "cards_found": 3012, "with_email": 2410, "with_phone": 2259, "book": null, "progress": {"done": 0, "total": 3012}, "added": 0, "skipped": 0, "updated": 0, "failed": 0, "errors": [], "error": null, "asked_at": "2026-12-31T10:00:00Z", "started_at": null, "ended_at": null, "status_path": "/api/v1/contacts/imports/42", "failed_cards_path": null, "summary": "0 of 3012 cards so far"}`.',
                   'Text with no card in it (and not a Google CSV) answers 400 with a sentence; an address book that is not yours 404; more than three imports waiting or running already 429.' ],
    },
    {
        id => 'contacts-imports', title => 'List my contact imports', method => 'GET', path => '/contacts/imports', who => 'signed-in', scope => 'read',
        summary => 'Your contact imports, newest first: queued, running (how far), done with the counts, failed with why, or cancelled.',
        description => 'Each row as contacts-import-status answers it. Only your own: the imports of other accounts do not exist to you. Finished rows are kept for 30 days.',
        params => [ { name => 'limit', in => 'query', about => 'How many, 20 by default, 200 at most.', example => '20' } ],
        response => '{"items": [{"import_id": 42, "state": "running", "file": "contacts.vcf", "size": 1683122, "kind": "vcard", "cards_found": 3012, "with_email": 2410, "with_phone": 2259, "book": {"slug": "contacts", "name": "Contacts"}, "progress": {"done": 1200, "total": 3012}, "added": 1190, "skipped": 10, "updated": 0, "failed": 0, "errors": [], "error": null, "asked_at": "2026-12-31T10:00:00Z", "started_at": "2026-12-31T10:00:20Z", "ended_at": null, "status_path": "/api/v1/contacts/imports/42", "failed_cards_path": null, "summary": "1200 of 3012 cards so far"}], "total": 1}',
    },
    {
        id => 'contacts-import-status', title => 'Show a contact import', method => 'GET', path => '/contacts/imports/:import_id', who => 'signed-in', scope => 'read',
        summary => 'One import of yours: what the file held, its state, how far it is, its counts and the first failures.',
        description => '`state` is queued (the import starts within the minute), running (`progress` {done, total} says how far, the counts grow), done, failed (`error` says why; the counts say what was written before) or cancelled (the cards written so far stay). `added` new cards, `skipped` there already by UID, `updated` always 0 (an import never overwrites a card), `failed` cards the server would not take -- the first 20 in `errors` as {card, name, why}, all of them (2 MB at most) at `failed_cards_path` as a .vcf. hearth-cli `contacts import --wait` polls this.',
        params => [ { name => 'import_id', in => 'path', required => 1, about => 'The import\'s id, from contacts-import or contacts-imports.', example => '42' } ],
        response => '{"import_id": 42, "state": "done", "file": "contacts.vcf", "size": 1683122, "kind": "vcard", "cards_found": 3012, "with_email": 2410, "with_phone": 2259, "book": {"slug": "contacts", "name": "Contacts"}, "progress": {"done": 3012, "total": 3012}, "added": 3000, "skipped": 10, "updated": 0, "failed": 2, "errors": [{"card": 77, "name": "Jose Muller", "why": "cannot write hearth-3f2a.vcf: No space left on device"}], "error": null, "asked_at": "2026-12-31T10:00:00Z", "started_at": "2026-12-31T10:00:20Z", "ended_at": "2026-12-31T10:00:26Z", "status_path": "/api/v1/contacts/imports/42", "failed_cards_path": "/api/v1/contacts/imports/42/failed", "summary": "3000 added, 10 already there, 2 failed"}',
        notes => [ 'An import that is not yours, or none by that id, answers 404.' ],
    },
    {
        id => 'contacts-import-cancel', title => 'Cancel a contact import', method => 'POST', path => '/contacts/imports/:import_id/cancel', who => 'signed-in', scope => 'write',
        summary => 'Stop an import that waits or runs; the cards written so far stay.',
        description => 'The import\'s row comes back with `state` cancelled; a running import stops within a few dozen cards. One that ended already answers 409 with its `state`.',
        params => [ { name => 'import_id', in => 'path', required => 1, about => 'The import\'s id.', example => '42' } ],
        response => '{"import_id": 42, "state": "cancelled", "file": "contacts.vcf", "size": 1683122, "kind": "vcard", "cards_found": 3012, "with_email": 2410, "with_phone": 2259, "book": {"slug": "contacts", "name": "Contacts"}, "progress": {"done": 1200, "total": 3012}, "added": 1190, "skipped": 10, "updated": 0, "failed": 0, "errors": [], "error": null, "asked_at": "2026-12-31T10:00:00Z", "started_at": "2026-12-31T10:00:20Z", "ended_at": "2026-12-31T10:00:24Z", "status_path": "/api/v1/contacts/imports/42", "failed_cards_path": null, "summary": "1190 added, 10 already there, 0 failed"}',
        notes => [ 'Not yours or no such import: 404; ended already: 409 `{"error": "The import is done already: nothing to cancel.", "state": "done"}`.' ],
    },
    {
        id => 'contacts-import-failed', title => 'Download the cards an import could not write', method => 'GET', path => '/contacts/imports/:import_id/failed', who => 'signed-in', scope => 'read',
        mcp => 0,                 # bytes out: not an MCP tool
        summary => 'The cards that failed in an import, as a .vcf to fix and import again.',
        description => 'Not JSON: the answer is a .vcf (text/vcard, a download named import-<id>-failed.vcf) of the cards as the file had them (a CSV row as the card Hearth made of it), 2 MB at most; `failed_cards_path` in the import\'s row says when there are any. Kept with the row for 30 days.',
        params => [ { name => 'import_id', in => 'path', required => 1, about => 'The import\'s id.', example => '42' } ],
        response => '"BEGIN:VCARD ... END:VCARD, every failed card, as text/vcard"',
        curl => "curl -s -OJ '\$b/api/v1/contacts/imports/42/failed' \\\n  -H \"Authorization: Bearer \$TOKEN\"       # -OJ: saved as import-42-failed.vcf",
        perl => "use Mojo::UserAgent;\nmy \$ua  = Mojo::UserAgent->new;\nmy \$res = \$ua->get('\$b/api/v1/contacts/imports/42/failed' => {Authorization => \"Bearer \$ENV{TOKEN}\"})->result;\ndie \$res->json->{error} // \$res->message unless \$res->is_success;\n\$res->save_to('import-42-failed.vcf');",
        notes => [ 'No failed cards kept (none failed, or not yours): 404.' ],
    },
    # ---- END contacts import ----
    # ---- contacts-merge: Merge & fix through the API (docs/contacts.md "Merge & fix"); registered before contacts-get, so
    # /contacts/duplicates, /contacts/merge, /contacts/not-duplicates and /contacts/ai-consent are never read as a uid ----
    {
        id => 'contacts-duplicates', title => 'Find contacts that may be one person', method => 'GET', path => '/contacts/duplicates', who => 'signed-in', scope => 'read',
        summary => 'The pairs of cards that look like one person, in tiers: sure (the rules the page has always had), likely (rules of thumb), ai (the model\'s view, behind your agreement).',
        description => 'What the Merge & fix page shows, as JSON. Every pair names the card to keep (`keep`: the older one, as the page chooses) and the one to fold into it (`drop`), both in brief under `a` and `b`, its `tier`, a `confidence` from 0 to 1 and `why`: short sentences a person understands ("the same phone number without the area code", "Bill is a short form of William, with the same last name"). `sure` is a shared email address, phone number (the last ten digits) or name; `likely` the rules of Hearth::Contacts::Duplicates -- accents and punctuation set aside, the name\'s words in another order, an initial against a first name, a short form of a first name, a local number, the same email name at another domain, the same last name and birthday, the same first name at the same company. A pair marked Not duplicates (contacts-not-duplicates) is left out of every tier. `tier=ai` sends the name, nickname, emails, phones, company and birthday of every card to the realm\'s AI (nothing else of them) and answers the pairs it found that the rules did not, plus `ai_verdict` (same, different or unsure, with why) on the rules\' pairs; it needs the account\'s agreement to the contacts\' AI notice (contacts-ai-consent).',
        params => [ { name => 'tier', in => 'query', about => 'sure, likely, ai or all; several with commas (tier=sure,likely). sure and likely when left out.', example => 'sure,likely' } ],
        response => '{"items": [{"keep": "8d2e1f", "keep_name": "Ann Other", "drop": "9a7b3c", "drop_name": "A. Other", "a": {"uid": "8d2e1f", "name": "Ann Other", "email": "ann@example.com", "tel": "+1 555 0100", "org": "Example Ltd", "updated": "2026-12-20T10:00:00Z"}, "b": {"uid": "9a7b3c", "name": "A. Other", "email": "ann@example.com", "tel": "", "org": "", "updated": "2026-12-22T10:00:00Z"}, "tier": "sure", "confidence": 1, "why": ["the same email address, ann@example.com"]}], "total": 1, "tiers": {"sure": 1, "likely": 0, "ai": 0}, "ai": {"asked": false}}',
        notes => [ 'With `tier=ai`: 409 `{"error": "consent needed: ...", "consent_required": true, "notice": "...", "sha": "..."}` before the account agreed (contacts-ai-agree takes the sha), 503 `{"error": "no AI here: ..."}` on a realm without an AI service, 502 when the AI did not answer (the budget spent, an unusable answer). The AI\'s pairs are never merged by contacts-merge-all.',
                   'The AI call may take a while on a big address book: cards go in batches of 120, 600 at most (`ai.truncated` says when the book was cut).' ],
    },
    {
        id => 'contacts-merge', title => 'Merge two contacts', method => 'POST', path => '/contacts/merge', who => 'signed-in', scope => 'write',
        summary => 'The kept card gains the other\'s emails, phones, addresses, websites, labels and notes; the other goes to the trash.',
        description => 'What the page\'s Merge button does: the card named `keep` absorbs the one named `drop` -- a missing name, company, title, birthday or photo is filled in, nothing of the kept card is overwritten -- written over CardDAV with If-Match, and `drop` moves to the Trash address book (contacts-restore brings it back within features.contacts.trash_days). Any two of your cards may be merged, not only a pair the tiers propose.',
        params => [ { name => 'keep', in => 'body', required => 1, about => 'The uid of the card to keep.', example => '8d2e1f' }, { name => 'drop', in => 'body', required => 1, about => 'The uid of the card to fold into it; it goes to the trash.', example => '9a7b3c' } ],
        response => '{"ok": true, "kept": ' . $CARD . ', "dropped": "9a7b3c", "trashed": true, "days": 30}',
        notes => [ 'A uid that is not one of your live cards answers 400; the kept card changed meanwhile (on a phone, say) 409 -- read it again.' ],
    },
    {
        id => 'contacts-merge-all', title => 'Merge every pair of a tier', method => 'POST', path => '/contacts/merge/all', who => 'signed-in', scope => 'write',
        summary => 'Best effort: every pair of the sure tier (or the likely tier, when named) merged in order, the older card kept each time; a few now, many in the background.',
        description => 'The page\'s "Merge all sure pairs". The pairs are taken in the order contacts-duplicates lists them: a card that is in two pairs is merged into whichever card survives, a pair whose cards became one card already is skipped, so is one a card of which is gone or was changed meanwhile -- the answer counts and explains every one. Each merge writes the kept card first, puts the other\'s copy into the trash next and deletes the other last, so a stop at any point loses no contact. A few pairs that can be written in about five seconds (25 at most) are merged now: **200** `{ok, tier, merged, skipped, reasons, pairs}` as this ability has always answered. More are merged in the background, as a big import is: **202** with the run (`merge_id` -- also as `job_id` --, `state` "queued", `pairs_found`, `progress`, `status_path`); the node whose Radicale is live starts it within the minute, and contacts-merge-status follows it until `state` is done, when its `pairs` carry every pair\'s result. An app must take both answers. One background run per account at a time. Nothing of the `ai` tier is merged here; `likely` must be asked for by name.',
        params => [ { name => 'tier', in => 'body', about => 'sure (the default) or likely.', example => 'sure' } ],
        response => '{"ok": true, "tier": "sure", "merged": 2, "skipped": 1, "reasons": ["Pat Three into Pat One: one card already (merged earlier in this run)"], "pairs": [{"keep": "8d2e1f", "drop": "9a7b3c", "result": "merged", "why": "the same email address, ann@example.com"}, {"keep": "trio1", "drop": "trio2", "result": "merged", "why": "the same email address, shared@example.com"}, {"keep": "trio1", "drop": "trio3", "result": "skipped", "why": "one card already"}]}',
        notes => [ 'A tier other than sure or likely answers 400. Many pairs: 202 `{"ok": true, "merge_id": 12, "job_id": 12, "state": "queued", "tier": "sure", "pairs_found": 250, "progress": {"done": 0, "total": 250}, "merged": 0, "skipped": 0, "reasons": [], "error": null, "asked_at": "2026-12-31T10:00:00Z", "started_at": null, "ended_at": null, "status_path": "/api/v1/contacts/merges/12", "summary": "0 of 250 pairs so far (0 merged, 0 skipped)"}`; a run of yours already waiting or running: 409 with its `merge_id` and `status_path`.' ],
    },
    {
        id => 'contacts-merges', title => 'List my Merge all runs', method => 'GET', path => '/contacts/merges', who => 'signed-in', scope => 'read',
        summary => 'Your background Merge all runs, newest first: queued, running (how far), done with the counts, failed with why, or cancelled.',
        description => 'Each row as contacts-merge-status answers it, without `pairs`. Only your own. Finished rows are kept for 30 days.',
        params => [ { name => 'limit', in => 'query', about => 'How many, 20 by default, 200 at most.', example => '20' } ],
        response => '{"items": [{"merge_id": 12, "job_id": 12, "state": "running", "tier": "sure", "pairs_found": 250, "progress": {"done": 90, "total": 250}, "merged": 88, "skipped": 2, "reasons": ["Ann Other into A. Other: a card is gone"], "error": null, "asked_at": "2026-12-31T10:00:00Z", "started_at": "2026-12-31T10:00:20Z", "ended_at": null, "status_path": "/api/v1/contacts/merges/12", "summary": "90 of 250 pairs so far (88 merged, 2 skipped)"}], "total": 1}',
    },
    {
        id => 'contacts-merge-status', title => 'Show a Merge all run', method => 'GET', path => '/contacts/merges/:merge_id', who => 'signed-in', scope => 'read',
        summary => 'One background Merge all of yours: its state, how far it is, its counts, and every pair\'s result.',
        description => '`state` is queued (it starts within the minute), running (`progress` {done, total} in pairs), done, failed (`error` says why; the pairs merged before it stopped stay merged) or cancelled. `merged`, `skipped`, `reasons` (the first 50 skipped pairs as sentences) and `pairs` (every pair dealt with: {keep, drop, result, why}) are what contacts-merge-all answers for a run done at once. hearth-cli `contacts merge-all --wait` polls this.',
        params => [ { name => 'merge_id', in => 'path', required => 1, about => 'The run\'s id, from contacts-merge-all (202) or contacts-merges.', example => '12' } ],
        response => '{"merge_id": 12, "job_id": 12, "state": "done", "tier": "sure", "pairs_found": 3, "progress": {"done": 3, "total": 3}, "merged": 2, "skipped": 1, "reasons": ["Pat Three into Pat One: one card already (merged earlier in this run)"], "pairs": [{"keep": "8d2e1f", "drop": "9a7b3c", "result": "merged", "why": "the same email address, ann@example.com"}, {"keep": "trio1", "drop": "trio2", "result": "merged", "why": "the same email address, shared@example.com"}, {"keep": "trio1", "drop": "trio3", "result": "skipped", "why": "one card already"}], "error": null, "asked_at": "2026-12-31T10:00:00Z", "started_at": "2026-12-31T10:00:20Z", "ended_at": "2026-12-31T10:00:21Z", "status_path": "/api/v1/contacts/merges/12", "summary": "2 merged, 1 skipped"}',
        notes => [ 'A run that is not yours, or none by that id, answers 404.' ],
    },
    {
        id => 'contacts-merge-cancel', title => 'Stop a Merge all run', method => 'POST', path => '/contacts/merges/:merge_id/cancel', who => 'signed-in', scope => 'write',
        summary => 'Stop a background Merge all that waits or runs; the pairs merged so far stay merged.',
        description => 'The run comes back with `state` cancelled; a running one stops after the pair it is on (a merge is never left half done: the kept card is written before the other leaves). One that ended already answers 409 with its `state`.',
        params => [ { name => 'merge_id', in => 'path', required => 1, about => 'The run\'s id.', example => '12' } ],
        response => '{"merge_id": 12, "job_id": 12, "state": "cancelled", "tier": "sure", "pairs_found": 250, "progress": {"done": 90, "total": 250}, "merged": 88, "skipped": 2, "reasons": [], "pairs": [], "error": null, "asked_at": "2026-12-31T10:00:00Z", "started_at": "2026-12-31T10:00:20Z", "ended_at": "2026-12-31T10:01:02Z", "status_path": "/api/v1/contacts/merges/12", "summary": "88 merged, 2 skipped (cancelled after 90 of 250 pairs)"}',
        notes => [ 'Not yours or no such run: 404; ended already: 409 `{"error": "The merge is done already: nothing to cancel.", "state": "done"}`.' ],
    },
    {
        id => 'contacts-not-duplicates', title => 'Mark two contacts as not duplicates', method => 'POST', path => '/contacts/not-duplicates', who => 'signed-in', scope => 'write',
        summary => 'The pair is two people: both cards remember it and the pair is not proposed again, in any tier.',
        description => 'Each card gets a line X-HEARTH-NOT-DUP with the other\'s uid (written with If-Match), as the page\'s Not duplicates does; the memory lives on the cards, travels with a sync and survives an edit from a phone that strips X- lines from one of them. The AI is not asked about such a pair either.',
        params => [ { name => 'a', in => 'body', required => 1, about => 'One card\'s uid.', example => '8d2e1f' }, { name => 'b', in => 'body', required => 1, about => 'The other\'s.', example => '9a7b3c' } ],
        response => '{"ok": true, "a": "8d2e1f", "b": "9a7b3c"}',
    },
    {
        id => 'contacts-merge-suggestion', title => 'Ask the AI for the merged card', method => 'POST', path => '/contacts/merge/suggest', who => 'signed-in', scope => 'write',
        summary => 'For one pair, the AI says which name, emails, phones, company and birthday it would keep, and why; shown, never applied.',
        description => 'Sends the name, nickname, emails, phones, company and birthday of the two cards (nothing else of them) to the realm\'s AI and answers its suggested merged card: a name, a nickname, the emails and phones to keep (only values that are on one of the two cards; one the model made up is dropped), the company, the birthday and a sentence on what it kept and left out. Nothing is written: contacts-merge does the merge, as the page\'s Merge button does. Needs the account\'s agreement to the contacts\' AI notice (contacts-ai-consent).',
        params => [ { name => 'a', in => 'body', required => 1, about => 'One card\'s uid.', example => '8d2e1f' }, { name => 'b', in => 'body', required => 1, about => 'The other\'s.', example => '9a7b3c' } ],
        response => '{"ok": true, "a": "8d2e1f", "b": "9a7b3c", "suggestion": {"name": "Ann Other", "nickname": null, "emails": ["ann@example.com", "a.other@example.com"], "tels": ["+1 555 0100"], "org": "Example Ltd", "birthday": "1990-04-12", "why": "The full name and the birthday come from card A; card B adds the work address. The numbers are one number written twice."}}',
        notes => [ '409 with `consent_required` before the account agreed (the notice and its sha ride along), 503 on a realm without an AI service, 502 when the AI did not answer; a pair marked Not duplicates answers 409.' ],
    },
    {
        id => 'contacts-ai-consent', title => 'Show the contacts\' AI notice and whether I agreed', method => 'GET', path => '/contacts/ai-consent', who => 'signed-in', scope => 'read',
        summary => 'The notice that says what the contacts\' AI sends and to whom, its sha, and whether this account agreed to today\'s words.',
        description => '`available` says whether this realm has an AI for the contacts at all; `agreed` whether the account agreed to the notice as it reads today (a changed notice asks again); `mode` is off, unconfigured, unavailable (the database did not answer), consent (not agreed yet) or on. The notice is the one the Merge & fix page shows; its `sha` is what contacts-ai-agree takes, so nobody agrees to words they did not read.',
        response => '{"available": true, "agreed": false, "mode": "consent", "notice": "The contacts\' AI sends parts of your address book to Anthropic, a third party. ...", "sha": "..."}',
        notes => [ 'For an administrator, when `mode` is unconfigured, `why` and `fix` (lists of sentences) say what the node that answered lacks -- the realm\'s AI service (fleet.ai) or its token -- and what to do; `sudo hearth contacts ai` on the node says the same.' ],
    },
    {
        id => 'contacts-ai-agree', title => 'Agree to the contacts\' AI notice', method => 'POST', path => '/contacts/ai-consent', who => 'signed-in', scope => 'write',
        summary => 'Record the agreement to the notice, by the sha of the words read; the AI tier and the merged-card suggestion open up.',
        description => 'The same Agree as the Merge & fix page\'s: the record keeps the sha256 of the notice the person saw, so a stale copy cannot agree to words it never showed (400 then: read it again with contacts-ai-consent). hearth-cli prints the notice and asks before sending the sha.',
        params => [ { name => 'sha', in => 'body', required => 1, about => 'The notice\'s sha256, from contacts-ai-consent.', example => '...' } ],
        response => '{"ok": true, "agreed": true, "mode": "on", "notice": "...", "sha": "..."}',
        notes => [ '503 `{"error": "no AI here: ..."}` on a realm without an AI service: there is nothing to agree to.' ],
    },
    {
        id => 'contacts-ai-withdraw', title => 'Withdraw from the contacts\' AI', method => 'DELETE', path => '/contacts/ai-consent', who => 'signed-in', scope => 'write',
        summary => 'The agreement goes: nothing more is sent to the AI for this account (what was sent is not recalled).',
        response => '{"ok": true, "agreed": false, "mode": "consent", "notice": "...", "sha": "..."}',
    },
    # ---- end contacts-merge ----
    {
        id => 'contacts-get', title => 'Show a contact', method => 'GET', path => '/contacts/#uid', who => 'signed-in', scope => 'read',
        summary => 'One card with every field the page knows -- or the card itself as a .vcf with `Accept: text/vcard`.',
        description => 'The name in parts (`n`), nickname, company and its units, title, birthday, notes, every email, phone, website and address with its type, labels, starred, the photo\'s type and size (or its link; the bytes are not given here), which address book, when last changed, the etag (what contacts-update may send) and, for a card in the trash, when it was deleted. Everything else a phone wrote on the card stays as it is and travels in the .vcf.',
        params => [ { name => 'uid', in => 'path', required => 1, about => 'The contact\'s uid from contacts-list.', example => '8d2e1f' } ],
        response => $CARD,
        notes => [ 'No such contact answers 404. A contact in the trash is answered, with `trashed` set.' ],
    },
    {
        id => 'contacts-update', title => 'Change a contact', method => 'PATCH', path => '/contacts/#uid', who => 'signed-in', scope => 'write',
        summary => 'Change what is given of a card; the rest stays, a phone\'s own fields too.',
        description => 'A key given is set, one left out is kept: a list given replaces that list whole (`emails: []` takes every address off). Send the `etag` you read to refuse the change when the card changed meanwhile -- on a phone, say -- (409, the stored card in `current`); without it the change goes over what is there. `photo` replaces the photo (base64 or a data: URI), `photo: null` takes it off, no `photo` keeps it.',
        params => [ { name => 'uid', in => 'path', required => 1, about => 'The contact\'s uid.', example => '8d2e1f' }, @CONTACT_FIELDS, { name => 'etag', in => 'body', about => 'The etag you read; a stale one answers 409.', example => '"e12"' } ],
        response => $CARD,
    },
    {
        id => 'contacts-delete', title => 'Move a contact to the trash', method => 'DELETE', path => '/contacts/#uid', who => 'signed-in', scope => 'write',
        summary => 'The card moves to the Trash address book; contacts-restore brings it back within features.contacts.trash_days (30).',
        params => [ { name => 'uid', in => 'path', required => 1, about => 'The contact\'s uid.', example => '8d2e1f' } ],
        response => '{"ok": true, "uid": "8d2e1f", "trashed": true, "days": 30}',
    },
    {
        id => 'contacts-restore', title => 'Restore a contact', method => 'POST', path => '/contacts/#uid/restore', who => 'signed-in', scope => 'write',
        summary => 'A card comes back from the trash into your first address book.',
        params => [ { name => 'uid', in => 'path', required => 1, about => 'The contact\'s uid, from contacts-trash.', example => '8d2e1f' } ],
        response => $CARD,
        notes => [ 'A contact that is not in the trash answers 404.' ],
    },
    {
        id => 'contacts-label', title => 'Label a contact', method => 'POST', path => '/contacts/#uid/labels', who => 'signed-in', scope => 'write',
        summary => 'Add one or more labels to a card; the ones it has stay.',
        params => [ { name => 'uid', in => 'path', required => 1, about => 'The contact\'s uid.', example => '8d2e1f' }, { name => 'labels', in => 'body', required => 1, about => 'A list of labels to add (1 to 100 characters each).', example => ['Friends'] } ],
        response => '{"uid": "8d2e1f", "labels": ["Friends", "Work"], "etag": "\"e13\""}',
        notes => [ 'Starred is the Favorites group, not a label: contacts-star does that.' ],
    },
    {
        id => 'contacts-unlabel', title => 'Take a label off a contact', method => 'DELETE', path => '/contacts/#uid/labels/#label', who => 'signed-in', scope => 'write',
        summary => 'The card loses one label; the label stays on every other card that carries it.',
        params => [ { name => 'uid', in => 'path', required => 1, about => 'The contact\'s uid.', example => '8d2e1f' }, { name => 'label', in => 'path', required => 1, about => 'The label.', example => 'Work' } ],
        response => '{"uid": "8d2e1f", "labels": ["Friends"], "etag": "\"e14\""}',
        notes => [ 'A label the card does not carry answers 404.' ],
    },
    {
        id => 'contacts-star', title => 'Make a contact a favorite', method => 'POST', path => '/contacts/#uid/star', who => 'signed-in', scope => 'write',
        summary => 'The card joins the Favorites (the label Starred, which a phone shows as a group).',
        params => [ { name => 'uid', in => 'path', required => 1, about => 'The contact\'s uid.', example => '8d2e1f' } ],
        response => '{"uid": "8d2e1f", "starred": true, "etag": "\"e15\""}',
    },
    {
        id => 'contacts-unstar', title => 'Take a contact out of the favorites', method => 'DELETE', path => '/contacts/#uid/star', who => 'signed-in', scope => 'write',
        summary => 'The card leaves the Favorites.',
        params => [ { name => 'uid', in => 'path', required => 1, about => 'The contact\'s uid.', example => '8d2e1f' } ],
        response => '{"uid": "8d2e1f", "starred": false, "etag": "\"e16\""}',
    },
    {
        id => 'contacts-vcard', title => 'Download a contact as a .vcf', method => 'GET', path => '/contacts/#uid/vcard', who => 'signed-in', scope => 'read',
        mcp => 0,                 # bytes in or out: not an MCP tool (docs/api.md "Apps and AI clients")
        summary => 'The card itself, as the address book stores it: text/vcard, a download.',
        description => 'Not JSON: the answer is the vCard (3.0 or 4.0, as the card is), with a `Content-Disposition` naming it after the contact, every property a phone wrote included. contacts-get with `Accept: text/vcard` answers the same.',
        params => [ { name => 'uid', in => 'path', required => 1, about => 'The contact\'s uid.', example => '8d2e1f' } ],
        response => '"BEGIN:VCARD ... END:VCARD, as text/vcard"',
        curl => "curl -s -OJ '\$b/api/v1/contacts/8d2e1f/vcard' \\\n  -H \"Authorization: Bearer \$TOKEN\"       # -OJ: saved under the name the app gives (ann-other.vcf)",
        perl => "use Mojo::UserAgent;\nmy \$ua  = Mojo::UserAgent->new;\nmy \$res = \$ua->get('\$b/api/v1/contacts/8d2e1f/vcard' => {Authorization => \"Bearer \$ENV{TOKEN}\"})->result;\ndie \$res->json->{error} // \$res->message unless \$res->is_success;\n\$res->save_to('ann-other.vcf');",
    },
    # BEGIN pim-contacts-identities: the photo (docs/contacts.md "The photo")
    {
        id => 'contacts-photo', title => 'Get a contact\'s photo', method => 'GET', path => '/contacts/#uid/photo', who => 'signed-in', scope => 'read',
        mcp => 0,                 # bytes in or out: not an MCP tool (docs/api.md "Apps and AI clients")
        summary => 'The photo stored on the card: the image\'s bytes, with its own Content-Type.',
        description => 'Not JSON: the answer is the image (image/jpeg, image/png, image/gif or image/webp, as stored), ready for an <img> or a file. contacts-list says `has_photo`, contacts-get the photo\'s type and size. A card whose photo is a link (some phones write one) answers 404 with that link as `uri`: the app may fetch it itself.',
        params => [ { name => 'uid', in => 'path', required => 1, about => 'The contact\'s uid.', example => '8d2e1f' } ],
        response => '{"note": "the answer is the image itself (bytes), not JSON"}',
        notes => [ 'No photo answers 404 `{"error": "This contact has no photo."}`; a card in the trash is answered too.' ],
        curl => "curl -s -o ann.jpg '\$b/api/v1/contacts/8d2e1f/photo' \\\n  -H \"Authorization: Bearer \$TOKEN\"",
        perl => "use Mojo::UserAgent;\nmy \$ua  = Mojo::UserAgent->new;\nmy \$res = \$ua->get('\$b/api/v1/contacts/8d2e1f/photo' => {Authorization => \"Bearer \$ENV{TOKEN}\"})->result;\ndie \$res->json->{error} // \$res->message unless \$res->is_success;\n\$res->save_to('ann.jpg');   # Content-Type says image/jpeg, png, gif or webp",
    },
    {
        id => 'contacts-set-photo', title => 'Set a contact\'s photo', method => 'PUT', path => '/contacts/#uid/photo', who => 'signed-in', scope => 'write',
        mcp => 0,                 # bytes in or out: not an MCP tool
        summary => 'A new photo on the card: the image as the body, as a multipart part `file`, or as base64 in JSON.',
        description => 'The image -- JPEG, PNG, GIF or WebP, told by its first bytes, 2 MB at most -- goes onto the card as a phone stores it (vCard PHOTO), over what was there. Three ways to send it: the bytes as the body with their Content-Type (image/jpeg ...); multipart/form-data with the part `file` (hearth-cli: `contacts set-photo <uid> ann.jpg`); or JSON `{"data": "<base64 or a data: URI>"}`. contacts-create and contacts-update take the same as `photo`.',
        params => [ { name => 'uid', in => 'path', required => 1, about => 'The contact\'s uid.', example => '8d2e1f' },
                    { name => 'file', in => 'body', type => 'file', about => 'The image (a multipart part), or send it as the body itself.', example => '\@ann.jpg' },
                    { name => 'data', in => 'body', about => 'Or: the image as base64 or a data: URI, in a JSON body.', example => 'data:image/png;base64,iVBORw0KGgo...' } ],
        body_type => 'multipart/form-data', body => "file=\@ann.jpg",
        response => '{"uid": "8d2e1f", "photo": {"mime": "image/jpeg", "bytes": 48213}, "etag": "\"e17\""}',
        notes => [ 'Not an image of those four kinds, or over 2 MB: 400 with the sentence.' ],
        curl => "curl -s -X PUT '\$b/api/v1/contacts/8d2e1f/photo' \\\n  -H \"Authorization: Bearer \$TOKEN\" -H 'Content-Type: image/jpeg' --data-binary \@ann.jpg",
        perl => "use Mojo::UserAgent;\nuse Mojo::File qw(path);\nmy \$ua  = Mojo::UserAgent->new;\nmy \$res = \$ua->put('\$b/api/v1/contacts/8d2e1f/photo' => {Authorization => \"Bearer \$ENV{TOKEN}\", 'Content-Type' => 'image/jpeg'} => path('ann.jpg')->slurp)->result;\ndie \$res->json->{error} // \$res->message unless \$res->is_success;\nprint \$res->json->{photo}{bytes}, \" bytes on the card\\n\";",
    },
    {
        id => 'contacts-remove-photo', title => 'Take a contact\'s photo off', method => 'DELETE', path => '/contacts/#uid/photo', who => 'signed-in', scope => 'write',
        summary => 'The card loses its photo (the initials show instead).',
        params => [ { name => 'uid', in => 'path', required => 1, about => 'The contact\'s uid.', example => '8d2e1f' } ],
        response => '{"uid": "8d2e1f", "photo": null, "etag": "\"e18\""}',
    },
    # END pim-contacts-identities
);

my @SEARCH = (
    {
        id => 'search', title => 'Search everything', method => 'GET', path => '/search', who => 'signed-in', scope => 'read',
        summary => 'One search over your notes, files, calendar, contacts and mail -- whatever the realm runs -- asked live.',
        description => 'The search app\'s own answer (search.<base_domain>/api/search), relayed: the sources it has here, the date range as read, and per source the total, whether there is more, the hits (title, snippet, a link into the app, when) and an error line when a source could not be asked. `in` picks sources (repeat it: in=notes&in=files); `from` and `to` are dates (contacts have no date). Nothing is indexed or copied: every app is asked when you search. '
                     . 'Every hit carries the handle its own abilities take, so an app opens it without reading the link: a note `id` (notes-get), a file or folder `id` (drive-item), a mail `uid` and `mailbox` (mail-read), a contact `id` = `uid` (contacts-get) and `book_id`, an event `calendar_id` and `file` (calendar-event) with its `uid` (`id` is the uid too). '
                     . '`ai=1` is Ask: the question goes to the realm\'s AI with what the search finds, and `answer` -- `state` (answered, off_topic, capped, busy, error), `answer` in words, `cited` (the hits it relied on), `queries`, `sources` -- comes beside the results. Ask needs the account\'s agreement to the search\'s AI notice (ai-consents, use `search`).',
        params => [ { name => 'q', in => 'query', required => 1, about => 'The words.', example => 'butter' }, { name => 'in', in => 'query', about => 'notes, files, calendar, contacts or mail; may repeat.', example => 'notes' },
                    { name => 'from', in => 'query', about => 'From this date (YYYY-MM-DD).', example => '2026-01-01' }, { name => 'to', in => 'query', about => 'Until this date.', example => '2026-12-31' },
                    { name => 'ai', in => 'query', about => '1: Ask -- the AI answers the question from what the search finds (needs the agreement: ai-consents, use search).', example => '1' } ],
        response => '{"q": "butter", "sources": ["notes", "files"], "range": {"from": "2026-01-01", "to": "2026-12-31"}, "results": {"notes": {"total": 1, "more": false, "hits": [{"kind": "note", "title": "Butter", "snippet": "the <b>butter</b> recipe", "snippet_html": true, "url": "https://notes.example.com/n/12", "when": "2026-12-01 09:00"}], "error": null}, "files": {"total": 0, "more": false, "hits": [], "error": null}}}',
        notes => [ 'Without `q`: 400 `{"error": "q is required"}`. 503 `{"error": "no node runs search in this realm"}` when the realm has no search node, 502 when none can be reached.',
                   'With `ai=1`: 409 `{"error": "Ask needs your agreement to the search\'s AI notice first: ...", "consent_required": true, "use": "search", "notice": "...", "sha": "..."}` before the agreement (ai-consent-agree takes the sha), 503 when Ask is off or the realm has no AI service.',
                   'A contact hit: `{"kind": "contact", "id": "8d2e1f", "uid": "8d2e1f", "book_id": "contacts", "book": "Contacts", ...}`; an event hit: `{"kind": "event", "id": "7f3a9c", "uid": "7f3a9c", "calendar_id": "family", "calendar": "Family", "file": "7f3a9c.ics", ...}`.' ],
    },
);

# ---- billing (docs/billing.md): the account's plan, its invoices, a Checkout link -- never a charge ----------------------------
my @BILLING = (
    {
        id => 'billing', title => 'Show my plan and billing', method => 'GET', path => '/billing', who => 'signed-in', scope => 'read',
        summary => 'What this account has bought and what it may buy: its subscriptions, the entitlements they give, and the prices on sale.',
        description => 'The realm\'s billing as this account sees it (docs/billing.md): `subscriptions` as Stripe last said (mirrored from its webhooks and the nightly reconcile, never from a redirect), each with its lines (`product`, `lookup_key`, `quantity` = the number of 100 GB blocks); '
                     . '`entitlements` -- what the purchases give: `kind` (storage_mail, storage_drive, offsite_backup, ...), `quantity`, `state` (active, grace while a payment is late, paused, ended); '
                     . '`prices` -- what is on sale, the yearly price first, `words` as a person reads it ("$20/year"). `applied` is false in this release: the purchases are recorded and nothing changes a limit yet. '
                     . '`mode` is test on a realm that takes no real money. A realm without billing answers `enabled: false` with the same fields, empty.',
        response => '{"enabled": true, "mode": "test", "customer": true, "subscriptions": [{"id": "sub_...", "status": "active", "cancel_at_period_end": false, "current_period_start": "2026-12-29T10:00:00Z", "current_period_end": "2027-12-29T10:00:00Z", "canceled_at": null, "ended_at": null, "items": [{"product": "storage-mail", "name": "Extra mail storage, 100 GB", "lookup_key": "storage-mail-100gb-year-v1", "quantity": 1, "interval": "year", "cents": 2000, "currency": "usd"}]}], "entitlements": [{"kind": "storage_mail", "quantity": 1, "subject": null, "source": "stripe", "state": "active", "starts_at": "2026-12-29T10:00:00Z", "ends_at": null}], "applied": false, "prices": [{"product": "storage-mail", "name": "Extra mail storage, 100 GB", "kind": "storage_mail", "unit": "block_100gb", "lookup_key": "storage-mail-100gb-year-v1", "interval": "year", "cents": 2000, "currency": "usd", "words": "$20/year", "ready": true}]}',
        notes => [ 'Money is in integer cents with its `currency`. A price with `ready: false` is in the catalog but not in Stripe yet (the operator\'s `hearth billing catalog sync`): billing-checkout refuses it.' ],
    },
    {
        id => 'invoices', title => 'List my invoices', method => 'GET', path => '/billing/invoices', who => 'signed-in', scope => 'read',
        summary => 'This account\'s invoices, newest first: number, status, totals, the period, Stripe\'s page and PDF.',
        description => 'Stripe\'s invoices mirrored (drafts left out): `status` is open, paid, void or uncollectible; `total`, `tax`, `amount_paid`, `amount_due` in cents; `hosted_url` is Stripe\'s page for the invoice (where an open one is paid) and `pdf_url` its PDF; `lines` what it is for.',
        params => [ { name => 'limit', in => 'query', about => 'How many, 50 by default.', example => '20' } ],
        response => '{"items": [{"number": "ABCD-0001", "status": "paid", "paid": true, "currency": "usd", "subtotal": 2000, "tax": 0, "total": 2000, "amount_paid": 2000, "amount_due": 2000, "period_start": "2026-12-29T10:00:00Z", "period_end": "2027-12-29T10:00:00Z", "created_at": "2026-12-29T10:00:00Z", "hosted_url": "https://invoice.stripe.com/i/...", "pdf_url": "https://pay.stripe.com/invoice/.../pdf", "lines": [{"kind": "block", "description": "1 x Extra mail storage, 100 GB", "lookup_key": "storage-mail-100gb-year-v1", "quantity": 1, "amount": 2000, "period_start": "2026-12-29T10:00:00Z", "period_end": "2027-12-29T10:00:00Z"}]}], "total": 1}',
        notes => [ 'A realm without billing answers an empty list.' ],
    },
    {
        id => 'billing-checkout', title => 'Get a link to buy', method => 'POST', path => '/billing/checkout', who => 'signed-in', scope => 'write', status => 201,
        summary => 'A link to Stripe\'s own checkout page for a product: the person opens it in a browser, sees the price and confirms there. Nothing is charged by this call.',
        description => 'The money guard (docs/billing.md): no ability, app, script or AI client can spend money -- this answers a link (`url`, Stripe Checkout, valid about a day), and the purchase happens only when the person confirms on that page with a card or Cash App Pay. '
                     . 'The yearly price unless `monthly` is true; `blocks` is how many 100 GB blocks (1 by default). Stripe sends the person back to the account page; what was bought is recorded when Stripe\'s webhook says it is paid, never on the way back. '
                     . 'The first purchase makes the account\'s Stripe customer (its address).',
        params => [ { name => 'product', in => 'body', required => 1, about => 'The product\'s key: storage-mail, storage-drive, offsite-backup (billing lists what is on sale).', example => 'storage-mail' },
                    { name => 'blocks', in => 'body', about => 'How many 100 GB blocks, 1 by default.', example => 1 },
                    { name => 'monthly', in => 'body', about => 'true: the monthly price (the yearly one by default).', example => 'false' } ],
        response => '{"url": "https://checkout.stripe.com/c/pay/cs_test_...", "session_id": "cs_test_...", "expires_at": "2026-12-30T10:00:00Z", "product": "storage-mail", "lookup_key": "storage-mail-100gb-year-v1", "interval": "year", "quantity": 1, "cents_each": 2000, "total_cents": 2000, "currency": "usd", "mode": "test", "words": "$20/year"}',
        notes => [ 'An unknown product, a product with no price of that interval on sale, or blocks out of 1..50: 400 with the sentence. A price not in Stripe yet: 409. A realm without billing, or a billing node without its Stripe key: 503.',
                   'In test mode the page takes Stripe\'s test cards only (4242 4242 4242 4242): no real money moves.' ],
    },
);

# ---- chat (docs/chat.md): the end-to-end encrypted chat's relay. Every body is ciphertext or a public key package made
# by hearth-chat-core on the person's device; the server cannot read any of it. Not MCP tools (mcp => 0): a server-side
# caller holds no keys, so there is nothing for it to read or write. hearth-cli's chat commands come with the core's
# Python binding (stage M1); until then these are for the core's clients (the apps, the test client).
my $CHAT_DEVICE = 'The call acts as one of the account\'s chat devices: send `X-Hearth-Device: <device_id>` (from chat-device-add). Without it 400; a device of another account, or one that was removed, 403; a device id the realm has no row for at all (the alpha\'s devices were dumped, or the database was restored) 409 {"code": "chat_reset_required", "reset_epoch": N}: wipe the local chat store and set chat up again.';
my $CHAT_PREVIEW = 'Chat answers only on a realm whose chat nodes run with `features.chat.preview: true` (stage M0 of the chat plan); elsewhere every chat ability answers 503 `{"error": "chat is not open on this realm yet"}`. 503 `{"error": "no node runs chat in this realm"}` when the realm has no chat node.';
my @CHAT = (
    {
        id => 'chat-devices', title => 'List my chat devices', method => 'GET', path => '/chat/devices', who => 'signed-in', scope => 'read', mcp => 0,
        summary => 'The account\'s chat devices: label, kind, when made and last seen, removed ones with when; the calling device marked current.',
        description => 'Every phone, browser and terminal that chats as the account is a device of its own, a member of each of the account\'s conversations. `key_packages` counts the free key packages the device keeps in the directory (refill under 20).',
        response => '{"devices": [{"device_id": "q3Vb8kLm2Xn0Rt5Wy7Za1c", "label": "Pixel", "kind": "android", "created_at": "2026-12-29T10:00:00Z", "last_seen_at": "2026-12-29T11:00:00Z", "revoked_at": null, "key_packages": 99, "current": true}], "reset_epoch": 1}',
        notes => [ 'reset_epoch: the realm\'s chat reset epoch (chat 004). Read it before registering a device and send it as setup_epoch; a device that set up under a lower one wipes its local chat store and shows "Chat has been reset. Set it up again." (docs/chat.md "The reset at upgrade").', $CHAT_PREVIEW ],
    },
    {
        id => 'chat-device-add', title => 'Register a chat device', method => 'POST', path => '/chat/devices', who => 'signed-in', scope => 'write', status => 201, mcp => 0,
        summary => 'Make this app, browser or terminal one of the account\'s chat devices; answers its device id.',
        description => 'The realm makes the id (22 characters of base64url); the device puts it in its MLS credential and sends it as `X-Hearth-Device` from then on. No key travels: the device\'s keys are made and kept on the device.',
        params => [ { name => 'label', in => 'body', about => 'The person\'s own name for the device, up to 100 characters.', example => 'Pixel' },
                    { name => 'kind', in => 'body', about => 'web, android, ios or cli.', example => 'android' },
                    { name => 'setup_epoch', in => 'body', required => 1, about => 'The realm\'s reset_epoch as chat-devices answers it now. Missing or not the current one: 409 {"code": "chat_reset_required", "reset_epoch": N}.', example => '1' } ],
        response => '{"device_id": "q3Vb8kLm2Xn0Rt5Wy7Za1c", "label": "Pixel", "kind": "android", "created_at": "2026-12-29T10:00:00Z", "last_seen_at": null, "revoked_at": null, "reset_epoch": 1}',
        notes => [ 'An account has 20 devices at most (409 past that: remove one first).', 'An old client that sends no setup_epoch is refused 409 with code chat_reset_required: it must be updated and set chat up again (the alpha\'s chat setups were dumped).', $CHAT_PREVIEW ],
    },
    {
        id => 'chat-device-remove', title => 'Remove a chat device', method => 'DELETE', path => '/chat/devices/:id', who => 'signed-in', scope => 'write', mcp => 0,
        summary => 'Revoke one of the account\'s devices: the server stops delivering to it at once.',
        description => 'Its posts are refused from now on and its key packages leave the directory; the other members\' apps commit its removal from each conversation at their next sync.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The device\'s id.', example => 'q3Vb8kLm2Xn0Rt5Wy7Za1c' } ],
        response => '{"device_id": "q3Vb8kLm2Xn0Rt5Wy7Za1c", "label": "Pixel", "kind": "android", "created_at": "2026-12-29T10:00:00Z", "last_seen_at": "2026-12-29T11:00:00Z", "revoked_at": "2026-12-29T12:00:00Z"}',
        notes => [ 'A device that is not the account\'s answers 404; one removed already 409.', $CHAT_PREVIEW ],
    },
    {
        id => 'chat-keypackages-upload', title => 'Upload key packages', method => 'POST', path => '/chat/keypackages', who => 'signed-in', scope => 'write', status => 201, mcp => 0,
        summary => 'Put this device\'s key packages in the directory: up to 100 a call, plus one last resort.',
        description => 'A key package is a public card (about 280 bytes, base64 here) that lets someone add this device to a conversation; each is handed out once. The last resort is handed out again whenever the others are used up; a new one replaces the old. ' . $CHAT_DEVICE,
        params => [ { name => 'key_packages', in => 'body', about => 'A list of key packages, base64.', example => '["AAEAAQ...", "AAEAAg..."]' },
                    { name => 'last_resort', in => 'body', about => 'The last-resort key package, base64.', example => 'AAEAAw...' } ],
        response => '{"stored": 3, "count": 2, "last_resort": true}',
        notes => [ 'A device keeps 200 free key packages at most (409 past that).', $CHAT_PREVIEW ],
    },
    {
        id => 'chat-keypackages-count', title => 'Count my key packages', method => 'GET', path => '/chat/keypackages', who => 'signed-in', scope => 'read', mcp => 0,
        summary => 'How many of this device\'s key packages are left in the directory, and whether it has a last resort.',
        description => 'Refill under 20 with chat-keypackages-upload. ' . $CHAT_DEVICE,
        response => '{"count": 87, "last_resort": true}',
        notes => [ $CHAT_PREVIEW ],
    },
    {
        id => 'chat-keypackages-claim', title => 'Claim key packages', method => 'POST', path => '/chat/keypackages/claim', who => 'signed-in', scope => 'write', mcp => 0,
        summary => 'One key package for every device of each address: what starting a conversation or adding someone takes.',
        description => 'Each device\'s key package is handed out once (its last resort when none is left). The calling device is left out of its own account\'s. An address the realm has no active account for, or whose account has no chat device (or blocked you), comes back in `missing` and nothing more is said; one whose who_may_start is `known` while you are not known to it comes back in `refused`, and none of its key packages is handed out. The app checks every key package against the address and device named beside it before using it. ' . $CHAT_DEVICE,
        params => [ { name => 'addresses', in => 'body', required => 1, about => 'A list of 1 to 50 addresses.', example => '["ann@example.com"]' } ],
        response => '{"key_packages": [{"address": "ann@example.com", "device_id": "Kd9fH2sLq0Pz6Vb3Nm8Xa1", "key_package": "AAEAAQ...", "last_resort": false}], "missing": [], "refused": []}',
        notes => [ 'The server records which device claimed whose key packages (who started a chat with whom): docs/chat.md says what the server sees.',
                   'How often you may claim one person\'s: 6 an hour and 20 a day per address (a call counts once per address whatever its devices), and a person\'s last-resort key package once an hour; past either 429 with Retry-After naming the address, and nothing of that call is handed out.', $CHAT_PREVIEW ],
    },
    {
        id => 'chat-conversations', title => 'List my conversations', method => 'GET', path => '/chat/conversations', who => 'signed-in', scope => 'read', mcp => 0,
        summary => 'The conversations this device is in: id, epoch, the member devices with their addresses, the last post.',
        description => 'Names, pictures and every message are encrypted: the server knows only who is in a conversation and when it was last active. ' . $CHAT_DEVICE,
        response => '{"conversations": [{"group_id": "m0Gq3Zp8VbL2xYt7Kc9WdA", "epoch": 3, "last_seq": "c1.4182", "created_at": "2026-12-29T10:00:00Z", "last_activity_at": "2026-12-29T11:00:00Z", "members": [{"device_id": "q3Vb8kLm2Xn0Rt5Wy7Za1c", "address": "you@example.com", "kind": "android", "revoked": false}, {"device_id": "Kd9fH2sLq0Pz6Vb3Nm8Xa1", "address": "ann@example.com", "kind": "web", "revoked": false}]}]}',
        notes => [ $CHAT_PREVIEW ],
    },
    {
        id => 'chat-conversation', title => 'Show a conversation', method => 'GET', path => '/chat/conversations/:id', who => 'signed-in', scope => 'read', mcp => 0,
        summary => 'One conversation this device is in: its epoch and member devices.',
        description => $CHAT_DEVICE,
        params => [ { name => 'id', in => 'path', required => 1, about => 'The conversation\'s id (base64url).', example => 'm0Gq3Zp8VbL2xYt7Kc9WdA' } ],
        response => '{"group_id": "m0Gq3Zp8VbL2xYt7Kc9WdA", "epoch": 3, "last_seq": "c1.4182", "created_at": "2026-12-29T10:00:00Z", "last_activity_at": "2026-12-29T11:00:00Z", "members": [{"device_id": "Kd9fH2sLq0Pz6Vb3Nm8Xa1", "address": "ann@example.com", "kind": "web", "revoked": false}]}',
        notes => [ 'A conversation the device is not in (or was removed from) answers 404, as one that does not exist.', $CHAT_PREVIEW ],
    },
    {
        id => 'chat-conversation-create', title => 'Start a conversation', method => 'POST', path => '/chat/conversations', who => 'signed-in', scope => 'write', status => 201, mcp => 0,
        summary => 'A new conversation (one to one, or a group): the devices added, each with its Welcome.',
        description => 'The app makes the group itself (its id: random bytes, base64url here), adds the devices whose key packages it claimed, and posts the epoch it is at and one Welcome per added device. The calling device is a member from the start. ' . $CHAT_DEVICE,
        params => [ { name => 'group_id', in => 'body', required => 1, about => 'The new conversation\'s id, 8 to 64 bytes, base64url.', example => 'm0Gq3Zp8VbL2xYt7Kc9WdA' },
                    { name => 'epoch', in => 'body', required => 1, about => 'The group\'s epoch after the app added the devices.', example => 1 },
                    { name => 'devices', in => 'body', required => 1, about => 'A list of the device ids added.', example => '["Kd9fH2sLq0Pz6Vb3Nm8Xa1"]' },
                    { name => 'welcomes', in => 'body', required => 1, about => 'A list of {device_id, body}: each added device\'s Welcome, base64.', example => '[{"device_id": "Kd9fH2sLq0Pz6Vb3Nm8Xa1", "body": "AAEAAw..."}]' } ],
        response => '{"group_id": "m0Gq3Zp8VbL2xYt7Kc9WdA", "epoch": 1, "seq": "c1.4180"}',
        notes => [ 'An id already taken answers 409; a device removed from its account 409; a device without its Welcome 400.', $CHAT_PREVIEW ],
    },
    {
        id => 'chat-commit', title => 'Change a conversation', method => 'POST', path => '/chat/conversations/:id/commits', who => 'signed-in', scope => 'write', status => 201, mcp => 0,
        summary => 'Post a commit (add or remove devices, refresh keys) made at the conversation\'s epoch now.',
        description => 'The server orders the changes: the first commit made at an epoch wins and moves the conversation to the next; a commit made at an epoch the conversation has left answers 409 with the epoch now, and the app fetches what it missed (chat-changes), applies it and makes its change again. The devices added and removed are said in clear (`added_devices`, `removed_devices`); every member\'s app checks them against the commit itself and refuses a commit they do not match. A removed device still receives this commit (so it learns it was removed) and nothing after it. ' . $CHAT_DEVICE,
        params => [ { name => 'id', in => 'path', required => 1, about => 'The conversation\'s id.', example => 'm0Gq3Zp8VbL2xYt7Kc9WdA' },
                    { name => 'epoch', in => 'body', required => 1, about => 'The epoch the commit was made at.', example => 3 },
                    { name => 'body', in => 'body', required => 1, about => 'The commit, base64.', example => 'AAEAAg...' },
                    { name => 'added_devices', in => 'body', about => 'A list of the device ids it adds.', example => '[]' },
                    { name => 'removed_devices', in => 'body', about => 'A list of the device ids it removes.', example => '["Kd9fH2sLq0Pz6Vb3Nm8Xa1"]' },
                    { name => 'welcomes', in => 'body', about => 'A list of {device_id, body}: a Welcome for each device added.', example => '[]' } ],
        response => '{"seq": "c1.4183", "epoch": 4}',
        notes => [ 'A stale epoch answers 409 `{"error": "the conversation moved on", "epoch": 4}`.', 'A device never removes itself by commit (it leaves with a proposal: a later stage); 400.', $CHAT_PREVIEW ],
    },
    {
        id => 'chat-send', title => 'Send to a conversation', method => 'POST', path => '/chat/conversations/:id/messages', who => 'signed-in', scope => 'write', status => 201, mcp => 0,
        summary => 'Post an encrypted message: text, a reply, a reaction, a receipt are all this.',
        description => 'The body is the MLS application message the app made (the text inside it padded to a size bucket first). `client_id` is the app\'s own random key for the post: the same one again answers the first post\'s number with `duplicate: true` (a retry after a lost answer stores nothing twice). A message made up to five epochs back is still accepted. ' . $CHAT_DEVICE,
        params => [ { name => 'id', in => 'path', required => 1, about => 'The conversation\'s id.', example => 'm0Gq3Zp8VbL2xYt7Kc9WdA' },
                    { name => 'epoch', in => 'body', required => 1, about => 'The epoch the message was made at.', example => 4 },
                    { name => 'body', in => 'body', required => 1, about => 'The message, base64.', example => 'AAEAAg...' },
                    { name => 'client_id', in => 'body', required => 1, about => 'A random id of the app\'s for this post, 8 to 64 characters of base64url.', example => 'p0Vx2Lq8Rk3Wm9Za' },
                    { name => 'expires_at', in => 'body', about => 'When the server deletes it (ISO 8601), for disappearing messages.', example => '2027-01-05T10:00:00Z' } ],
        response => '{"seq": "c1.4184"}',
        notes => [ 'A device that is not a member answers 404; an epoch too far back or not reached yet 409 with the epoch now.',
                   'A message is 256 KiB at most (`features.chat.max_message_kb`; commits and Welcomes 1 MiB): 413 past it. An account whose posts nobody has fetched yet come to 64 MiB (`max_undelivered_mb`) posts nothing more until they are fetched or pruned: 429 with Retry-After.', $CHAT_PREVIEW ],
    },
    {
        id => 'chat-changes', title => 'Check for new messages', method => 'GET', path => '/chat/changes', who => 'signed-in', scope => 'read', mcp => 0,
        summary => 'Everything after the cursor in every conversation of this device: messages, commits, Welcomes, in order.',
        description => 'The chat twin of mail-changes: one call, one page (`limit`, 100 by default and at most; a page also holds 4 MiB of ciphertext at most, the first item always), `more` when there is another, and a new `cursor` to send next time. Items are `welcome` (join the conversation), `commit` (with `added_devices`, `removed_devices` as the poster declared them) and `app` (a message); `body` is base64 ciphertext for the app to decrypt. The device\'s own posts never come back. After processing, chat-ack lets the server delete. ' . $CHAT_DEVICE,
        params => [ { name => 'since', in => 'query', about => 'The cursor from the last page (nothing: from the start).', example => 'c1.4180' },
                    { name => 'limit', in => 'query', about => 'Items per page, 1 to 100 (more is read as 100).', example => '100' } ],
        response => '{"items": [{"seq": "c1.4183", "kind": "commit", "group_id": "m0Gq3Zp8VbL2xYt7Kc9WdA", "body": "AAEAAg...", "sender_device": "Kd9fH2sLq0Pz6Vb3Nm8Xa1", "epoch": 3, "added_devices": [], "removed_devices": [], "created_at": "2026-12-29T11:00:00Z"}, {"seq": "c1.4184", "kind": "app", "group_id": "m0Gq3Zp8VbL2xYt7Kc9WdA", "body": "AAEAAg...", "sender_device": "Kd9fH2sLq0Pz6Vb3Nm8Xa1", "epoch": 4, "created_at": "2026-12-29T11:00:05Z"}], "cursor": "c1.4184", "more": false}',
        notes => [ 'A cursor is opaque: send back what the realm gave. One it did not give answers 400.', $CHAT_PREVIEW ],
    },
    {
        id => 'chat-wait', title => 'Wait for new messages', method => 'GET', path => '/chat/wait', who => 'signed-in', scope => 'read', mcp => 0,
        summary => 'chat-changes held open: answers as soon as there is something after the cursor, or after `timeout` seconds with nothing.',
        description => 'The long poll the apps and terminals use while open (the web client\'s live connection comes with it). Answers exactly as chat-changes; an empty page keeps the cursor. ' . $CHAT_DEVICE,
        params => [ { name => 'since', in => 'query', about => 'The cursor from the last page.', example => 'c1.4184' },
                    { name => 'timeout', in => 'query', about => 'Seconds to wait, 1 to 25.', example => '25' },
                    { name => 'limit', in => 'query', about => 'Items per page, 1 to 500.', example => '100' } ],
        response => '{"items": [], "cursor": "c1.4184", "more": false}',
        notes => [ $CHAT_PREVIEW ],
    },
    {
        id => 'chat-ack', title => 'Acknowledge messages', method => 'POST', path => '/chat/ack', who => 'signed-in', scope => 'write', mcp => 0,
        summary => 'Say this device has everything up to the cursor: what every device has, the server may delete.',
        description => 'The cursor never goes back; the device\'s Welcomes up to it are deleted at once, the posts once every member device has them (or after the realm\'s retention). ' . $CHAT_DEVICE,
        params => [ { name => 'cursor', in => 'body', required => 1, about => 'The cursor of the last page processed.', example => 'c1.4184' } ],
        response => '{"acked": "c1.4184"}',
        notes => [ $CHAT_PREVIEW ],
    },
    # ---- stage M1: who may chat with whom, the lookup, message requests, reports, the web client's files, the administrator's side
    # (the relay contract of hearth-chat-core M1: docs/relay-contract-m1.md there)
    {
        id => 'chat-identity-set', title => 'Publish my chat identity', method => 'PUT', path => '/chat/identity', who => 'signed-in', scope => 'write', mcp => 0,
        summary => 'Publish the account\'s chat identity key (public) and the list of its devices that key signed.',
        description => 'The first device of an account makes the identity key and publishes it; every device the account approves goes on the signed list. The server checks only the shapes -- the key is 32 bytes, the list 1 to 65536 bytes -- and never reads the list: every member\'s app checks a device against it, so the server alone cannot slip a device into an account. A new list under the same key is free. REPLACING the key (a person who lost every device sets chat up again; the others\' apps then say the safety number changed) asks more, because a stolen token could do it too: an account with a second factor sends a fresh `code` (403 `{"error", "reason": "missing|wrong|reused|expired", "needs": "code"}` without one: ask the person, send the same body again with `code`); an account without one may replace its key once an hour (429 past it) and its owner is mailed a security notice and its other devices get a `security` notification. Audited without the bytes. ' . $CHAT_DEVICE,
        params => [ { name => 'identity_key', in => 'body', required => 1, about => 'The Ed25519 public key, 32 bytes, base64.', example => '3q2+7w...' },
                    { name => 'device_list', in => 'body', required => 1, about => 'The signed device list (CBOR, format-v1 section 8), base64.', example => 'omR2...' },
                    { name => 'code', in => 'body', about => 'Only when the key REPLACES an earlier one and the account has a second factor: six digits from the authenticator app, a code mailed for this session, or a recovery code.', example => '123456' } ],
        response => '{"updated_at": "2026-12-30T10:00:00Z"}',
        notes => [ 'A replaced key is audited `chat.identity.set` with `key_changed: true` and how it was confirmed; the owner\'s notice mail carries the Lock link.', $CHAT_PREVIEW ],
    },
    {
        id => 'chat-identity', title => 'Show a chat identity', method => 'GET', path => '/chat/identity/#address', who => 'signed-in', scope => 'read', mcp => 0,
        summary => 'An address\'s chat identity key and signed device list: what an app checks a person\'s devices against.',
        params => [ { name => 'address', in => 'path', required => 1, about => 'The exact address.', example => 'ann@example.com' } ],
        response => '{"address": "ann@example.com", "identity_key": "3q2+7w...", "device_list": "omR2...", "updated_at": "2026-12-30T10:00:00Z"}',
        notes => [ '404 `{"error": "no chat identity for that address"}` for an account without one, an address the realm does not have, and an account that blocked you: the same answer.', $CHAT_PREVIEW ],
    },
    {
        id => 'chat-proposal', title => 'Propose a change (leave)', method => 'POST', path => '/chat/conversations/:id/proposals', who => 'signed-in', scope => 'write', status => 201, mcp => 0,
        summary => 'Post an MLS proposal -- in M1 a leave: this device\'s account asks to be removed; a member commits it.',
        description => 'Only a current member device, at the conversation\'s current epoch (a proposal belongs to its epoch): 409 with the epoch now otherwise, and the app syncs and proposes again. Delivered by chat-changes as `kind: proposal` with the sender and the epoch, never back to its poster. The removal itself is the commit another member then posts. ' . $CHAT_DEVICE,
        params => [ { name => 'id', in => 'path', required => 1, about => 'The conversation\'s id.', example => 'm0Gq3Zp8VbL2xYt7Kc9WdA' },
                    { name => 'epoch', in => 'body', required => 1, about => 'The conversation\'s epoch now.', example => 7 },
                    { name => 'body', in => 'body', required => 1, about => 'The proposal, base64.', example => 'AAEAAg...' } ],
        response => '{"seq": "c1.4190"}',
        notes => [ 'A device that is no member answers 403; a stale epoch 409 `{"error": "the conversation moved on", "epoch": 8}`.', $CHAT_PREVIEW ],
    },
    {
        id => 'chat-settings', title => 'Show my chat settings', method => 'GET', path => '/chat/settings', who => 'signed-in', scope => 'read', mcp => 0,
        summary => 'Who may start a chat with you, whether strangers land in Requests, whom you blocked, your contacts list for chat.',
        description => '`who_may_start` is `anyone` (the default: any account of the realm that knows your exact address) or `known` (only people you have, or had, a conversation with, or put on your `contacts` list; the plan\'s words `anyone_in_realm` and `contacts_or_chatted` are taken for the same two). `message_requests` true (the default): a first conversation from someone you have not chatted with waits in your Requests until you accept it (or reply). `blocked`: the addresses you blocked -- they find you nowhere and their messages are not delivered to you. The account\'s, not a device\'s: no X-Hearth-Device needed.',
        response => '{"who_may_start": "anyone", "message_requests": true, "blocked": ["spam@example.com"], "contacts": ["ann@example.com"], "updated_at": "2026-12-30T10:00:00Z"}',
        notes => [ $CHAT_PREVIEW ],
    },
    {
        id => 'chat-settings-set', title => 'Change my chat settings', method => 'PUT', path => '/chat/settings', who => 'signed-in', scope => 'write', mcp => 0,
        summary => 'Set who may start a chat with you, message requests on or off; block or unblock addresses; add to or take from your chat contacts.',
        description => 'Only the fields sent change. `block`, `unblock` (100 a call) and `contacts_add`, `contacts_remove` (1000 a call, 5000 kept) are lists of addresses; an address the realm does not have is passed over without a word, so the answer never says which addresses are accounts. Blocking someone is never told to them. The apps fill the contacts list from your contacts with your say-so; the server keeps only the accounts. Answers the settings as chat-settings does.',
        params => [ { name => 'who_may_start', in => 'body', about => 'anyone or known.', example => 'known' },
                    { name => 'message_requests', in => 'body', about => 'true or false: whether a stranger\'s first conversation waits in Requests.', example => 'true' },
                    { name => 'block', in => 'body', about => 'Addresses to block.', example => '["spam@example.com"]' },
                    { name => 'unblock', in => 'body', about => 'Addresses to unblock.', example => '[]' },
                    { name => 'contacts_add', in => 'body', about => 'Addresses to add to the chat contacts list.', example => '["ann@example.com"]' },
                    { name => 'contacts_remove', in => 'body', about => 'Addresses to take off it.', example => '[]' } ],
        response => '{"who_may_start": "known", "message_requests": true, "blocked": ["spam@example.com"], "contacts": ["ann@example.com"], "updated_at": "2026-12-30T10:05:00Z"}',
        notes => [ 'A field that is not a setting answers 400.', $CHAT_PREVIEW ],
    },
    {
        id => 'chat-lookup', title => 'Look up an address for chat', method => 'GET', path => '/chat/lookup', who => 'signed-in', scope => 'read', mcp => 0,
        summary => 'An exact address: is it on chat, may you start a chat with it.',
        description => '`exists`: an active account of the realm THAT HAS A CHAT IDENTITY (an address that is an account but never set chat up answers exactly as one the realm does not have: the lookup says nothing about the realm\'s roster); `accepts`: you may start a conversation with it (its who_may_start: `known` and you are not known to it gives false); `has_identity`: the same as `exists` (kept for the apps); `available`: all of that and a chat device with a key package left. An account that blocked you, or one that is suspended, archived or locked, answers exactly as an address the realm does not have (everything false). Exact addresses only: no search, no suggestions. Counted against your lookups an hour (chat-identity counts against the same).',
        params => [ { name => 'address', in => 'query', required => 1, about => 'The exact address.', example => 'ann@example.com' } ],
        response => '{"address": "ann@example.com", "exists": true, "accepts": true, "has_identity": true, "available": true}',
        notes => [ 'Past the realm\'s lookups an hour (200 by default) 429 with Retry-After; chat-keypackages-claim counts against the same limit.', $CHAT_PREVIEW ],
    },
    {
        id => 'chat-requests', title => 'List my message requests', method => 'GET', path => '/chat/requests', who => 'signed-in', scope => 'read', mcp => 0,
        summary => 'Conversations someone you have not chatted with started with you, waiting for your accept, decline or block.',
        description => 'Your devices already have them (chat-changes marks their Welcome `request: true` and chat-conversations says `state: request`), so the app can show what was sent before you decide. Replying accepts. The account\'s, not a device\'s.',
        response => '{"requests": [{"group_id": "m0Gq3Zp8VbL2xYt7Kc9WdA", "added_by": "bob@example.com", "people": 2, "created_at": "2026-12-30T10:00:00Z", "last_activity_at": "2026-12-30T10:01:00Z"}]}',
        notes => [ $CHAT_PREVIEW ],
    },
    {
        id => 'chat-request-accept', title => 'Accept a message request', method => 'POST', path => '/chat/requests/:id/accept', who => 'signed-in', scope => 'write', mcp => 0,
        summary => 'Take the conversation: it moves out of Requests, and its starter becomes someone you have chatted with.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The conversation\'s id.', example => 'm0Gq3Zp8VbL2xYt7Kc9WdA' } ],
        response => '{"group_id": "m0Gq3Zp8VbL2xYt7Kc9WdA", "state": "member"}',
        notes => [ 'Accepting twice gives the same answer; a conversation that is no request of yours 404.', $CHAT_PREVIEW ],
    },
    {
        id => 'chat-request-decline', title => 'Decline a message request', method => 'POST', path => '/chat/requests/:id/decline', who => 'signed-in', scope => 'write', mcp => 0,
        summary => 'Say no: nothing more of the conversation reaches your devices. The starter is not told.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The conversation\'s id.', example => 'm0Gq3Zp8VbL2xYt7Kc9WdA' } ],
        response => '{"group_id": "m0Gq3Zp8VbL2xYt7Kc9WdA", "state": "declined"}',
        notes => [ $CHAT_PREVIEW ],
    },
    {
        id => 'chat-request-block', title => 'Block a message request', method => 'POST', path => '/chat/requests/:id/block', who => 'signed-in', scope => 'write', mcp => 0,
        summary => 'Decline, and block the one who started it: they find you nowhere from now on and are told nothing.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The conversation\'s id.', example => 'm0Gq3Zp8VbL2xYt7Kc9WdA' } ],
        response => '{"group_id": "m0Gq3Zp8VbL2xYt7Kc9WdA", "state": "blocked"}',
        notes => [ 'chat-settings-set with `unblock` takes a block back.', $CHAT_PREVIEW ],
    },
    {
        id => 'chat-report', title => 'Report a message', method => 'POST', path => '/chat/reports', who => 'signed-in', scope => 'write', status => 201, mcp => 0,
        summary => 'Send the realm\'s administrators a message you received, as proof: the one way readable chat text ever reaches the server.',
        description => 'The server cannot read a chat, so a report carries what you choose to send: the app packs the decrypted message, its MLS signature and the sender\'s credential as `proof` (base64). The server checks that both devices are in the conversation; checking the signatures (that this device really wrote it) comes with a later stage, until then `verified` is false. Administrators read it with admin-chat-reports; the one reported is not told. ' . $CHAT_DEVICE,
        params => [ { name => 'group_id', in => 'body', required => 1, about => 'The conversation\'s id.', example => 'm0Gq3Zp8VbL2xYt7Kc9WdA' },
                    { name => 'reported_device', in => 'body', required => 1, about => 'The device that sent the message.', example => 'Kd9fH2sLq0Pz6Vb3Nm8Xa1' },
                    { name => 'reason', in => 'body', about => 'spam, abuse, harassment, illegal or other.', example => 'spam' },
                    { name => 'comment', in => 'body', about => 'Your own words, up to 1000 characters.', example => 'keeps sending links' },
                    { name => 'proof', in => 'body', required => 1, about => 'What the app packs: the message, its signature, the sender\'s credential; base64, 64 KB at most.', example => 'AAEAAg...' } ],
        response => '{"report_id": 12, "state": "open", "verified": false, "created_at": "2026-12-30T10:00:00Z"}',
        notes => [ 'Past the realm\'s reports a day (20 by default) 429.', $CHAT_PREVIEW ],
    },
    {
        id => 'chat-web-version', title => 'The chat web client\'s files', method => 'GET', path => '/chat/app/version', who => 'signed-in', scope => 'read', mcp => 0,
        summary => 'What the realm serves as the chat web client: every file with its sha256, the manifest\'s own hash, the core version.',
        description => 'The realm serves the web client\'s code on every load, so an operator who changed it could read what that browser shows. This lists exactly what is served (each file is checked against the manifest before it goes out), to compare with the signed SHA256SUMS of the hearth-chat-core release named in `version`. `present: false` while the realm has no web client.',
        response => '{"present": true, "version": "0.2.0", "manifest_sha256": "9f2c...", "files": [{"path": "app.js", "sha256": "3b1d...", "bytes": 48213}, {"path": "hearth_chat_bg.wasm", "sha256": "e07a...", "bytes": 1650221}], "hearthd": "0.138.0", "source": "https://github.com/permittivity2/hearth-chat-core"}',
        notes => [ 'Answers whether or not features.chat.preview is on.' ],
    },
    {
        id => 'admin-chat-status', title => 'Chat in numbers', method => 'GET', path => '/admin/chat', who => 'admin', mcp => 0,
        summary => 'The realm\'s chat in counts only: devices, conversations, stored posts and bytes, the oldest undelivered, open reports.',
        description => 'Never who talks to whom, never a body: the server has no readable content to show and this shows none of the routing either.',
        response => '{"devices": 41, "active_devices": 38, "conversations": 17, "posts": 120, "undelivered": 120, "oldest_undelivered_seconds": 86400, "stored_bytes": 524288, "table_bytes": 1048576, "welcomes": 2, "key_packages": 3100, "requests": 1, "open_reports": 0}',
        notes => [ '503 when the realm\'s database has no chat schema yet (no node runs chat).' ],
    },
    {
        id => 'admin-chat-reports', title => 'List chat abuse reports', method => 'GET', path => '/admin/chat/reports', who => 'admin', mcp => 0,
        summary => 'The reports members sent: who reported whom, in which conversation, why, the reporter\'s words and proof.',
        description => '`proof` is what the reporter chose to send (base64; the app packs the decrypted message, its signature and the sender\'s credential) -- the only readable chat text the server ever holds, and only because a member forwarded it. `verified` stays false until the signature check of a later stage. A report changes nobody\'s standing by itself.',
        params => [ { name => 'state', in => 'query', about => 'open (the default), resolved, dismissed or all.', example => 'open' },
                    { name => 'limit', in => 'query', about => 'How many, newest first: 1 to 200 (50).', example => '50' } ],
        response => '{"reports": [{"report_id": 12, "reporter": "ann@example.com", "reported": "bob@example.com", "reported_device": "Kd9fH2sLq0Pz6Vb3Nm8Xa1", "group_id": "m0Gq3Zp8VbL2xYt7Kc9WdA", "reason": "spam", "comment": "keeps sending links", "proof": "AAEAAg...", "verified": false, "state": "open", "created_at": "2026-12-30T10:00:00Z", "resolved_at": null, "resolved_by": null}]}',
        notes => [ 'Reading the reports is audited (chat.reports.read).' ],
    },
    {
        id => 'admin-chat-report', title => 'Resolve a chat abuse report', method => 'PATCH', path => '/admin/chat/reports/:id', who => 'admin', mcp => 0,
        summary => 'Mark a report resolved or dismissed (or open again).',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The report\'s number.', example => '12' },
                    { name => 'state', in => 'body', required => 1, about => 'resolved, dismissed or open.', example => 'resolved' } ],
        response => '{"report_id": 12, "state": "resolved", "resolved_at": "2026-12-30T11:00:00Z", "resolved_by": "admin@example.com"}',
        notes => [ 'Audited (chat.report.resolved, chat.report.dismissed, chat.report.open).' ],
    },
);

# ---- devices and notifications (docs/notifications.md; Hearth::API::Devices, schema identity 029): the account's devices --
# every phone app, terminal and browser that named itself at the sign-in -- and the notifications waiting for each. A device's
# uuid is a label the device made, never a credential. The notification abilities are for the device itself (no MCP tool:
# an AI client is not a device and has nothing to be woken for).
my $DEV_ROW = '{"uuid": "3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d", "name": "Pixel 9", "kind": "android", "created_at": "2026-12-30T10:00:00Z", "last_seen_at": "2026-12-30T11:00:00Z", "last_seen_addr": "192.0.2.10", "revoked_at": null, "push": false, "current": true}';
my $WHICH_DEVICE = 'The device it acts for: `device` (its uuid) -- one of your devices, not removed, else 404 -- or, left out, the device the calling token belongs to (the sign-in named it, or device-register tied the token to it); neither answers 400.';
my $NOTE_ITEM = '{"uuid": "8b1d2c3e-4f50-4a61-9b72-83c4d5e6f708", "kind": "security", "seq": 42, "created_at": "2026-12-30T11:00:00Z", "expires_at": "2027-01-27T11:00:00Z", "summary": "A new sign-in from 192.0.2.10", "needs_ack": true, "delivered_at": "2026-12-30T11:00:05Z", "acked_at": null}';
my @DEVICES = (
    {
        id => 'devices', title => 'List my devices', method => 'GET', path => '/devices', who => 'signed-in', scope => 'read',
        summary => 'The phones, terminals and browsers that signed in to the account and named themselves: name, kind, when made and last seen, from where.',
        description => 'A device is made the first time a client signs in with `device` {uuid, name, kind} (sign-in, sign-in-second-factor, the OAuth token exchange, hearth-cli login), or calls device-register. `current` marks the device the calling token belongs to. `push` says whether a push address is on file (none yet: push comes later). Removed devices are left out unless all=1; they are kept 90 days, then forgotten.',
        params => [ { name => 'all', in => 'query', about => '1: the removed devices too, with revoked_at.', example => '1' } ],
        response => '{"items": [' . $DEV_ROW . '], "total": 1}',
    },
    {
        id => 'device-register', title => 'Register this device', method => 'POST', path => '/devices', who => 'signed-in', scope => 'write', status => 201,
        summary => 'Name the device the call comes from: made (201) or found and touched (200), and the calling token tied to it.',
        description => 'What a client that already holds a token (a personal token, a sign-in from before devices) does once to become a device. The uuid is made by the device and kept by it; the same uuid on another account or realm is another device. A device the person renamed keeps its name and its kind: the ones sent here are only suggestions for a new device. A REMOVED device does not come back this way: only a sign-in with the password (and the second factor) brings it back; here it answers 409. A token that already belongs to another device cannot register a second one (409). The calling token belongs to the device from now on (a sign-in token through its session, every token of it): removing the device revokes it.',
        params => [ { name => 'uuid', in => 'body', required => 1, about => 'The device\'s own uuid (8-4-4-4-12 hexadecimal digits).', example => '3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d' },
                    { name => 'name', in => 'body', about => 'A name to suggest: a host name, "Pixel 9"; up to 100 characters.', example => 'Pixel 9' },
                    { name => 'kind', in => 'body', about => 'cli, android, ios, web or other.', example => 'android' } ],
        response => '{"uuid": "3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d", "name": "Pixel 9", "kind": "android", "created_at": "2026-12-30T10:00:00Z", "last_seen_at": "2026-12-30T10:00:00Z", "last_seen_addr": "192.0.2.10", "revoked_at": null, "push": false, "current": true, "linked": true, "new": true}',
        notes => [ 'An account has 100 live devices at most: past that 409 (remove one first).',
                   'An app\'s token (OAuth) may not register a device here: an app names its device at the token exchange (device_uuid, device_name, device_kind) and is tied to it there.' ],
    },
    {
        id => 'device', title => 'Show a device', method => 'GET', path => '/devices/:uuid', who => 'signed-in', scope => 'read',
        summary => 'One of the account\'s devices by its uuid, removed ones too.',
        params => [ { name => 'uuid', in => 'path', required => 1, about => 'The device\'s uuid.', example => '3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d' } ],
        response => $DEV_ROW,
        notes => [ 'A uuid that is not one of your devices answers 404, whoever\'s it is.' ],
    },
    {
        id => 'device-rename', title => 'Rename a device', method => 'PATCH', path => '/devices/:uuid', who => 'signed-in', scope => 'write',
        summary => 'Your own name for one of the account\'s devices.',
        params => [ { name => 'uuid', in => 'path', required => 1, about => 'The device\'s uuid.', example => '3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d' },
                    { name => 'name', in => 'body', required => 1, about => 'The new name, up to 100 characters.', example => 'Work phone' } ],
        response => '{"uuid": "3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d", "name": "Work phone", "kind": "android", "created_at": "2026-12-30T10:00:00Z", "last_seen_at": "2026-12-30T11:00:00Z", "last_seen_addr": "192.0.2.10", "revoked_at": null, "push": false, "current": false}',
    },
    {
        id => 'device-remove', title => 'Remove a device', method => 'DELETE', path => '/devices/:uuid', who => 'signed-in', scope => 'write',
        summary => 'Take a device off the account: its sessions end and its tokens stop working at once.',
        description => 'Every sign-in session the device made (and every token of it), every personal or app token tied to it -- an app\'s refresh token with its access token, through every rotation -- and its notifications go; the row stays 90 days, marked removed. Signing in from the device again (with the password and the second factor) brings it back. What holds is the server\'s revocation: a lost phone cannot call with tokens that are gone.',
        params => [ { name => 'uuid', in => 'path', required => 1, about => 'The device\'s uuid.', example => '3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d' } ],
        response => '{"uuid": "3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d", "name": "Pixel 9", "kind": "android", "created_at": "2026-12-30T10:00:00Z", "last_seen_at": "2026-12-30T11:00:00Z", "last_seen_addr": "192.0.2.10", "revoked_at": "2026-12-30T12:00:00Z", "push": false, "current": false, "revoked": {"sessions": 1, "tokens": 0}}',
        notes => [ 'Removing the device the call comes from signs the call\'s own token out with it.', 'An app\'s token (OAuth) may not remove a device: that is the person\'s, on the account page or with hearth-cli.' ],
    },
    {
        id => 'notifications-check', title => 'Check for notifications', method => 'GET', path => '/notifications', who => 'signed-in', scope => 'read', mcp => 0,
        summary => 'What came for this device after the cursor: one line each, and the new cursor; with wait, held until something comes.',
        description => 'The device\'s poll. Each item: `uuid`, `kind` (security, mail, chat, device-control, system), `seq` (the device\'s own counter), `created_at`, `expires_at` (28 days on), `summary` (one line), `needs_ack` (true: send notification-ack once it is handled), `delivered_at`, `acked_at`. Send back the `cursor` as `after` next time: nothing is ever skipped or repeated across calls. notification-get has the payload. '
                     . 'With nothing new and no wait the answer is the empty page (cheap: one indexed look) with an ETag; sending that ETag back in If-None-Match answers 304 with no body while nothing came. wait=1..50 holds the request until something comes or the seconds run out (the long poll; the empty page then). ' . $WHICH_DEVICE,
        params => [ { name => 'device', in => 'query', about => 'The device\'s uuid (left out: the token\'s device).', example => '3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d' },
                    { name => 'after', in => 'query', about => 'The cursor of the last answer; left out: from the start (everything not expired).', example => '41' },
                    { name => 'wait', in => 'query', about => 'Seconds to hold the request while nothing is there, 0 to 50 (0: answer at once).', example => '30' },
                    { name => 'limit', in => 'query', about => 'Items per answer, 1 to 500 (100 by default); `more` says there are further ones.', example => '100' } ],
        response => '{"items": [' . $NOTE_ITEM . '], "cursor": "42", "more": false}',
        notes => [ 'A server holds a limited number of waiting requests: 200 per API daemon, 6 per account, 2 per token (a newer poll of the same token ends the older with its empty page); past a cap 503 with Retry-After: 5 (the daemon), 429 (the account). The waiting requests are looked after together, once every few seconds, not one query per request.', 'Notifications are hints to wake a device, never the content itself: a chat wake-up names the conversation, never a message.' ],
    },
    {
        id => 'notification-get', title => 'Read a notification', method => 'GET', path => '/notifications/:uuid', who => 'signed-in', scope => 'read', mcp => 0,
        summary => 'One notification of this device with its payload.',
        description => 'The item as notifications-check gives it, with `payload`: the fields its kind carries (docs/notifications.md "Kinds"). ' . $WHICH_DEVICE,
        params => [ { name => 'uuid', in => 'path', required => 1, about => 'The notification\'s uuid.', example => '8b1d2c3e-4f50-4a61-9b72-83c4d5e6f708' },
                    { name => 'device', in => 'query', about => 'The device\'s uuid (left out: the token\'s device).', example => '3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d' } ],
        response => '{"uuid": "8b1d2c3e-4f50-4a61-9b72-83c4d5e6f708", "kind": "security", "seq": 42, "created_at": "2026-12-30T11:00:00Z", "expires_at": "2027-01-27T11:00:00Z", "summary": "A new sign-in from 192.0.2.10", "needs_ack": true, "delivered_at": "2026-12-30T11:00:05Z", "acked_at": null, "payload": {"event": "login.new-place", "title": "A new sign-in from 192.0.2.10", "client": "192.0.2.10"}}',
        notes => [ 'A notification that is not this device\'s (another device\'s, another account\'s, expired) answers 404.' ],
    },
    {
        id => 'notification-ack', title => 'Acknowledge a notification', method => 'POST', path => '/notifications/:uuid/ack', who => 'signed-in', scope => 'write', mcp => 0,
        summary => 'This device has the notification and handled it: acked_at is set (the first time; again is fine).',
        description => $WHICH_DEVICE,
        params => [ { name => 'uuid', in => 'path', required => 1, about => 'The notification\'s uuid.', example => '8b1d2c3e-4f50-4a61-9b72-83c4d5e6f708' },
                    { name => 'device', in => 'body', about => 'The device\'s uuid (left out: the token\'s device).', example => '3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d' } ],
        response => '{"uuid": "8b1d2c3e-4f50-4a61-9b72-83c4d5e6f708", "acked_at": "2026-12-30T11:01:00Z", "ok": true}',
        notes => [ 'A notification that is not this device\'s answers 404: one device never acknowledges another\'s.',
                   'A token that belongs to a device acknowledges for that device only: naming another device answers 403. An app\'s token (OAuth) tied to no device acknowledges nothing.' ],
    },
    {
        id => 'admin-devices', title => 'List an account\'s devices', method => 'GET', path => '/admin/accounts/#id/devices', who => 'admin',
        summary => 'The devices one account signed in from: name, kind, when made and last seen, from where.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' },
                    { name => 'all', in => 'query', about => '1: the removed devices too.', example => '1' } ],
        response => '{"email": "ann@example.com", "account_id": 12, "items": [{"uuid": "3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d", "name": "Pixel 9", "kind": "android", "created_at": "2026-12-30T10:00:00Z", "last_seen_at": "2026-12-30T11:00:00Z", "last_seen_addr": "192.0.2.10", "revoked_at": null, "push": false, "current": false}], "total": 1}',
    },
    {
        id => 'admin-notifications-send', title => 'Send a notification to an account', method => 'POST', path => '/admin/accounts/#id/notifications', who => 'admin', status => 201,
        summary => 'A notification to every live device of an account, or to one of them.',
        description => 'The kind must be one the realm knows (security, mail, chat, device-control, system) and the payload only the fields that kind takes, 4 KB of JSON at most (docs/notifications.md "Kinds"). Every device the account has now gets it; one registered later does not. `devices` says how many (0: the account has none). Audited.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' },
                    { name => 'kind', in => 'body', required => 1, about => 'security, mail, chat, device-control or system.', example => 'system' },
                    { name => 'payload', in => 'body', about => 'The fields of the kind, as an object.', example => '{"title": "Maintenance tonight at 22:00"}' },
                    { name => 'device', in => 'body', about => 'One device\'s uuid; left out: every live device of the account.', example => '3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d' } ],
        response => '{"uuid": "8b1d2c3e-4f50-4a61-9b72-83c4d5e6f708", "kind": "system", "devices": 2, "email": "ann@example.com"}',
        notes => [ 'An unknown kind, a field the kind does not take, or a payload over 4 KB answers 400; a device that is not the account\'s 404.' ],
    },
);

# ---- the Vault's availability (docs/vault.md; Hearth::API::Vault, schema identity 034): whether an account MAY turn its Vault
# on, and until when. Not whether it did: `enrolled` is false for everyone until the enrolment step exists, and an administrator
# sees only that, never anything else about an enrolment.
my $VAULT_STATUS = '{"available": true, "available_until": "2027-06-30T12:00:00Z", "enrolled": false}';
my $VAULT_GRANT = '{"id": 7, "email": "ann@example.com", "source": "admin", "starts_at": "2027-01-01T12:00:00Z", "ends_at": "2027-01-31T12:00:00Z", "granted_by": "root@example.com", "note": "alpha friend", "created_at": "2027-01-01T12:00:00Z", "revoked_at": null, "active": true}';
my @VAULT = (
    {
        id => 'vault-status', title => 'Show my Vault availability', method => 'GET', path => '/vault', who => 'signed-in', scope => 'read',
        summary => 'Whether you may turn your Vault on, until when, and whether you did.',
        description => 'The same three fields the account answer carries as `vault`: `available` (a grant of the realm is running now, or the realm makes the Vault available to everyone), `available_until` (ISO 8601; null with `available: true` = no end; null when it is not available) and `enrolled` (always false until enrolment exists). Available is not enrolled: it only says you may enrol.',
        response => $VAULT_STATUS,
    },
    {
        id => 'vault-list', title => 'List Vault grants', method => 'GET', path => '/admin/vault', who => 'admin',
        summary => 'Who the Vault was made available to, for how long, by whom: one account or all, with the history.',
        description => 'Every grant newest first (revoked and ended ones too, each with `active`), paged. With `account` (an address or id) only that account\'s, and `status` -- its availability now and whether it enrolled (yes or no: nothing else about an enrolment is visible to an administrator). `realm_default` says whether the realm makes the Vault available to everyone (vault.available_to_all).',
        params => [ { name => 'account', in => 'query', about => 'An account\'s address or id; left out: every account.', example => 'ann@example.com' },
                    { name => 'active', in => 'query', about => '1: only the grants running now.', example => '1' },
                    { name => 'limit', in => 'query', about => 'How many, 50 by default, 500 at most.', example => '50' },
                    { name => 'offset', in => 'query', about => 'How many to skip (paging).', example => '0' } ],
        response => '{"items": [' . $VAULT_GRANT . '], "total": 1, "limit": 50, "offset": 0, "realm_default": false, "status": {"email": "ann@example.com", "available": true, "available_until": "2027-01-31T12:00:00Z", "enrolled": false}}',
        notes => [ '`status` is present only with `account`. A realm without identity 034 answers 503.' ],
    },
    {
        id => 'vault-grant', title => 'Make the Vault available to an account', method => 'POST', path => '/admin/accounts/#id/vault', who => 'admin', status => 201,
        summary => 'The account may enrol in a Vault for a term: days, weeks, or 0 for no end.',
        description => '`for` is minutes (`90`) or units y mo w d h m in any combination (`30d`, `2d4h5m`, `4w`); `0` = no end. It adds a grant starting now; grants add up (the Vault is available while any is running). It does not enrol anyone: the person does that themselves. Audited (vault.granted); the account is not mailed yet.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => 'ann@example.com' },
                    { name => 'for', in => 'body', required => 1, about => 'How long: minutes, or units y mo w d h m (1y, 6mo, 30d, 2d4h5m), or 0 for no end.', example => '30d' },
                    { name => 'note', in => 'body', about => 'A few words for the history, up to 200 characters.', example => 'alpha friend' } ],
        response => '{"grant": ' . $VAULT_GRANT . ', "email": "ann@example.com", "available": true, "available_until": "2027-01-31T12:00:00Z", "enrolled": false, "said": "ann@example.com: the Vault is available until 2027-01-31T12:00:00Z."}',
        notes => [ 'A length that is not one: 400 with the reason. An unknown account: 404.' ],
    },
    {
        id => 'vault-revoke', title => 'Take the Vault away from an account', method => 'DELETE', path => '/admin/accounts/#id/vault', who => 'admin',
        summary => 'Every running or waiting grant of the account ends now. Nothing is lost; nobody is switched off.',
        description => 'The grants stay as the history with a `revoked_at`. An account already enrolled keeps what is locked (an administrator cannot turn a person\'s Vault off: only the person can unlock it); what ends is new enrolments and new locking (docs/vault.md "When a term ends"). The realm-wide default (vault.available_to_all) is config, not a grant: `available` may stay true because of it. Audited (vault.revoked).',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => 'ann@example.com' },
                    { name => 'note', in => 'query', about => 'A few words for the history.', example => 'term ended' } ],
        response => '{"email": "ann@example.com", "revoked": 1, "available": false, "available_until": null, "enrolled": false, "said": "ann@example.com: 1 grant ended; the Vault is not available."}',
    },
);

# ---- app passwords (docs/login.md "App passwords"; Hearth::API::AppPasswords, schema identity 031): a password Hearth makes for
# one mail program, calendar app or file manager each, shown once, that opens only mail (IMAP, sending), calendars and contacts
# (CalDAV/CardDAV) and files (WebDAV) -- never a sign-in, the account page, an ability or OAuth. The `about` of these
# parameters never says the word for a secret: hearth-cli asks at a prompt for any field whose words carry it.
my $AP_ROW = '{"id": 7, "name": "Thunderbird on the laptop", "scopes": ["mail", "calendar", "contacts"], "device": {"uuid": "3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d", "name": "Laptop"}, "created_at": "2026-12-30T10:00:00Z", "last_used_at": "2026-12-30T11:00:00Z", "last_used_addr": "192.0.2.10", "last_used_service": "mail", "revoked_at": null, "revoked_why": null}';
my $AP_POLICY = '{"state": "grace", "required": true, "why": "second_factor", "since": "2026-12-30T10:00:00Z", "main_password_until": "2027-01-13T10:00:00Z", "opted_in": false, "words": "App passwords are required (the account has a second factor): your main password stops working for mail, calendars, contacts and files on 2027-01-13. Make an app password for each program before then."}';
my $AP_CODE = 'With a second factor enrolled this asks for a FRESH code in `code` (the authenticator app\'s six digits, ten from a code mailed for this session, or a recovery code), checked by Hearth::Identity::StepUp (purpose app_passwords) and audited; without one it asks for the account\'s current password in `current_password` instead (400 without it, 403 when wrong) -- a session or write token alone makes none.';
my $AP_CURRENT = { name => 'current_password', in => 'body', about => 'The account\'s current password, when it has no second factor (asked for at the prompt by hearth-cli: --current-password).', example => '...' };
my @APP_PASSWORDS = (
    {
        id => 'app-passwords', title => 'List my app passwords', method => 'GET', path => '/app-passwords', who => 'signed-in', scope => 'read',
        summary => 'The app passwords of the account -- name, services, device, made, last used and from where -- and the account\'s rule on its main password for mail, calendar, contacts and files programs. Never a secret.',
        description => 'An app password opens only the services in `scopes`: mail (IMAP and SMTP submission), calendar and contacts (CalDAV/CardDAV at calendar.<base_domain>: one server serves both, so either opens it), files (WebDAV). It never signs in to a page, the API or OAuth. '
                     . '`policy` says what the MAIN password may still do there: `state` off (it works, app passwords beside it), grace (it works until `main_password_until`, each use mails a notice, one a day), on (refused: only app passwords). `why`: opted_in (the account asked, app-passwords-require), second_factor (the realm requires app passwords of every account with a second factor), realm (of every account). By default nothing is required: the state is off unless the account opted in or the realm set app_passwords_enforce. Revoked ones are left out unless all=1 (kept 90 days).',
        params => [ { name => 'all', in => 'query', about => '1: the revoked ones too, with revoked_at.', example => '1' } ],
        response => '{"items": [' . $AP_ROW . '], "total": 1, "policy": ' . $AP_POLICY . '}',
    },
    {
        id => 'app-password-create', title => 'Make an app password', method => 'POST', path => '/app-passwords', who => 'signed-in', scope => 'write', status => 201, mcp => 0,
        summary => 'A new app password for one program: the answer carries it ONCE, in `password` (xxxx-xxxx-xxxx-xxxx); it is never shown again.',
        description => 'Type it into the program as the password, with the account\'s address as the user name, dashes included. `scopes` limits it to some services (all four by default); `device` ties it to one of your devices: removing the device revokes it. 50 live ones per account at most. Audited, and a security notice is mailed. ' . $AP_CODE,
        params => [ { name => 'name', in => 'body', required => 1, about => 'What it is for: the program or the device ("Thunderbird on the laptop"); up to 100 characters.', example => 'Thunderbird on the laptop' },
                    { name => 'scopes', in => 'body', about => 'The services it opens, a list of mail, calendar, contacts, files (all four when left out).', example => '["mail", "calendar", "contacts"]' },
                    { name => 'device', in => 'body', about => 'One of your devices (its uuid) it belongs to: removing that device revokes it.', example => '3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c0d' },
                    { name => 'code', in => 'body', type => 'code', about => 'A fresh second-factor code, when the account has a second factor. Asked for at the prompt by hearth-cli (--code).', example => '123456' },
                    $AP_CURRENT ],
        body => '{"name": "Thunderbird on the laptop", "scopes": ["mail", "calendar", "contacts"], "code": "123456"}',
        response => '{"password": "k7mp-2xqa-hv9r-tw4e", "id": 7, "name": "Thunderbird on the laptop", "scopes": ["mail", "calendar", "contacts"], "device": null, "created_at": "2026-12-30T10:00:00Z", "last_used_at": null, "last_used_addr": null, "last_used_service": null, "revoked_at": null, "revoked_why": null, "said": "Type it into the program as its password, with ann@example.com as the user name. It is not shown again."}',
        notes => [ 'No name, an unknown service, a device that is not yours, or 50 live ones already: 400 before any code is looked at.', 'With a factor: no code 400, a wrong or used one 403, too many wrong codes in ten minutes 429.', 'An app\'s token (OAuth) may not make one: that is the person\'s, on the account page or with hearth-cli.' ],
    },
    {
        id => 'app-password-rename', title => 'Rename an app password', method => 'PATCH', path => '/app-passwords/:id', who => 'signed-in', scope => 'write',
        summary => 'A new name for one of the account\'s app passwords.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'Its id (app-passwords lists them).', example => '7' },
                    { name => 'name', in => 'body', required => 1, about => 'The new name, up to 100 characters.', example => 'Thunderbird on the new laptop' } ],
        response => $AP_ROW,
        notes => [ 'An id that is not one of yours: 404; a revoked one: 400.' ],
    },
    {
        id => 'app-password-revoke', title => 'Revoke an app password', method => 'DELETE', path => '/app-passwords/:id', who => 'signed-in', scope => 'write',
        summary => 'One app password stops working at once, everywhere; the others and the main password are untouched.',
        description => 'The program that held it is asked for a password at its next sign-in. The row is kept 90 days, marked revoked. Audited, and a security notice is mailed. Revoking a revoked one answers the same.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'Its id (app-passwords lists them).', example => '7' } ],
        response => '{"id": 7, "name": "Thunderbird on the laptop", "scopes": ["mail", "calendar", "contacts"], "device": null, "created_at": "2026-12-30T10:00:00Z", "last_used_at": "2026-12-30T11:00:00Z", "last_used_addr": "192.0.2.10", "last_used_service": "mail", "revoked_at": "2026-12-30T12:00:00Z", "revoked_why": "revoked"}',
        notes => [ 'An id that is not one of yours: 404.', 'An app\'s token (OAuth) may not revoke one.' ],
    },
    {
        id => 'app-passwords-require', title => 'Require app passwords of my account', method => 'PUT', path => '/app-passwords/required', who => 'signed-in', scope => 'write', mcp => 0,
        summary => 'Your own choice: true = mail, calendar, contacts and files programs take only app passwords from now on (the main one refused there at once); false = your choice withdrawn.',
        description => 'Beside the realm\'s rule (app_passwords_enforce: off by default; a realm may require app passwords of every account with a second factor, or of every account, after a grace): withdrawing your own choice does not lift the realm\'s. The answer is the policy as app-passwords shows it. Make the app passwords first: a program still on the main password is refused at once. ' . $AP_CODE,
        params => [ { name => 'required', in => 'body', required => 1, about => 'true or false.', example => 'true' },
                    { name => 'code', in => 'body', type => 'code', about => 'A fresh second-factor code, when the account has a second factor. Asked for at the prompt by hearth-cli (--code).', example => '123456' },
                    $AP_CURRENT ],
        body => '{"required": true, "code": "123456"}',
        response => '{"state": "on", "required": true, "why": "opted_in", "since": "2026-12-30T10:00:00Z", "main_password_until": "2026-12-30T10:00:00Z", "opted_in": true, "words": "App passwords are required (you asked for it): mail programs, calendar and contact apps and file managers sign in with an app password; your main password no longer works there."}',
    },
    {
        id => 'admin-app-passwords', title => 'List an account\'s app passwords', method => 'GET', path => '/admin/accounts/#id/app-passwords', who => 'admin',
        summary => 'One account\'s app passwords (names, services, last used; never a secret) and its rule on the main password.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' },
                    { name => 'all', in => 'query', about => '1: the revoked ones too.', example => '1' } ],
        response => '{"email": "ann@example.com", "account_id": 12, "items": [' . $AP_ROW . '], "total": 1, "policy": ' . $AP_POLICY . '}',
    },
    {
        id => 'admin-app-password-revoke', title => 'Revoke an account\'s app password', method => 'DELETE', path => '/admin/accounts/#id/app-passwords/:pid', who => 'admin',
        summary => 'One app password of an account stops working at once (a lost laptop, a program that misbehaves). Audited on the account, and the person is mailed a notice.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' },
                    { name => 'pid', in => 'path', required => 1, about => 'The app password\'s id (admin-app-passwords lists them).', example => '7' } ],
        response => '{"email": "ann@example.com", "id": 7, "name": "Thunderbird on the laptop", "scopes": ["mail"], "device": null, "created_at": "2026-12-30T10:00:00Z", "last_used_at": null, "last_used_addr": null, "last_used_service": null, "revoked_at": "2026-12-30T12:00:00Z", "revoked_why": "revoked by an administrator"}',
    },
);

my @ADMIN = (
# ---- accounts -------------------------------------------------------------------------------------------------
    {
        id => 'list-accounts', title => 'Find accounts', method => 'GET', path => '/admin/accounts', who => 'admin',
        summary => 'Search the accounts by address or name, or list them by status.',
        description => 'With q, the search the admin page\'s box uses: accounts whose address or name contains the text, the ones whose address starts with it first (deprovisioned accounts only with all=1). Without q: the active and suspended accounts; archived=1 the archived ones alone; all=1 everyone. The page itself never lists every account -- that list grows for ever -- so prefer q. '
                     . 'Every row carries `second_factor`: whether one is `required` of the account, the kinds `enrolled` (totp, mail), and -- while nothing is enrolled -- `grace_ends_at`, when its grace to enrol ends or ended (null once a factor is enrolled, or when nothing is required).',
        params => [ { name => 'q', in => 'query', about => 'Text of an address or a name.', example => 'ann' }, { name => 'archived', in => 'query', about => '1: the archived accounts alone.', example => '1' },
                    { name => 'all', in => 'query', about => '1: every account, deprovisioned ones too.', example => '1' }, { name => 'limit', in => 'query', about => 'How many, 50 by default, 500 at most.', example => '50' } ],
        response => '{"items": [{"account_id": 12, "email": "ann@example.com", "display_name": "Ann", "status": "active", "status_word": "active", "roles": ["admin", "user"], "created_at": "2026-12-01T09:00:00Z", "second_factor": {"required": true, "enrolled": [], "grace_ends_at": "2027-01-01T10:00:00Z"}}], "total": 1, "counts": {"active": 8, "disabled": 1, "archived": 0, "deleted": 2}}',
    },
    {
        id => 'show-account', title => 'Show an account', method => 'GET', path => '/admin/accounts/#id', who => 'admin',
        summary => 'What the admin page shows of one account.',
        description => 'Who it is, its status in words with its stamp, roles, since when, the last sign-in, open sessions, whether a password is set, the recovery address, its second factor (`required`, the kinds `enrolled`, `grace_ends_at` while nothing is enrolled), its own domain and how many addresses and blocks it has, its mailbox and drive limits and use, and its ten most recent audit rows.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' } ],
        response => '{"account_id": 12, "email": "ann@example.com", "display_name": "Ann", "status": "active", "status_word": "active", "roles": ["user"], "created_at": "2026-12-01T09:00:00Z", "second_factor": {"required": false, "enrolled": ["totp"], "grace_ends_at": null}, "recovery_email": null, "disabled_at": null, "archived_at": null, "has_password": true, "sessions": 1, "last_login": "2026-12-23T10:40:12Z", "domain": "ann.example.com", "addresses": 4, "blocked": 1, "limits": {"mail": {"limit_mb": 1048576, "own_limit": false, "over": false}}, "usage": {}, "recent": []}',
    },
    {
        id => 'invite', title => 'Invite someone', method => 'POST', path => '/admin/accounts/invite', who => 'admin', status => 201,
        summary => 'A new account without a password, and its invitation link.',
        description => 'The account is made at once (active, the user role, the admin role too with admin: true); the person sets a password through the link, which works once, for features.login.invite_days days. The link is mailed to the new address unless link: true asks for it in the answer instead (hand it over yourself); mail: true with link: true does both. An address that exists already answers 409.',
        params => [ { name => 'email', in => 'body', required => 1, about => 'The new account\'s address.', example => 'new@example.com' }, { name => 'name', in => 'body', about => 'The display name.', example => 'New Person' },
                    { name => 'admin', in => 'body', about => 'true: the admin role too.', example => 'false' }, { name => 'link', in => 'body', about => 'true: answer the invitation link instead of mailing it.', example => 'true' },
                    { name => 'mail', in => 'body', about => 'With link: true, mail it as well.', example => 'false' } ],
        response => '{"account_id": 13, "email": "new@example.com", "display_name": "New Person", "roles": ["user"], "link": "https://login.example.com/reset/...", "mailed": false, "expires_in_days": 7}',
    },
    {
        id => 'set-status', title => 'Suspend, archive or restore an account', method => 'POST', path => '/admin/accounts/#id/status', who => 'admin',
        summary => 'What the page\'s Suspend/Unsuspend and Archive/Restore buttons do.',
        description => 'suspended: signed out everywhere; sign-in, IMAP, SMTP and delivery to it and its addresses are refused; everything kept. archived: the same lock, meant to stay, out of the day-to-day lists. active: back in. You cannot suspend or archive your own account (400).',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' }, { name => 'status', in => 'body', required => 1, about => 'active, suspended or archived.', example => 'suspended' } ],
        response => '{"account_id": 12, "email": "ann@example.com", "status": "disabled", "status_word": "suspended", "said": "ann@example.com is suspended: signed out everywhere; sign-in and mail are refused until unsuspended."}',
    },
    {
        id => 'set-standing', title => 'Limit, ban or reinstate an account', method => 'POST', path => '/admin/accounts/#id/standing', who => 'admin',
        summary => 'What the admin page\'s Limit, Ban and Reinstate buttons do, with the reason kept in the account\'s history.',
        description => 'limited: mail still comes in, at most the realm\'s number of recipients a day go out (send-limit-settings, 20 by default; an account\'s own number, set-send-limit, goes first), the account\'s shared links are paused and it cannot invite. banned: mail to it is refused, nothing goes out but to whathappened@<base_domain>, every link is off, and signing in shows a page that says why. good: reinstated -- and every point the limit or ban took from the accounts above it in the invite tree is given back. A limit or a ban for abuse (the default) costs the accounts above it points; abuse: false (an account limited for another reason) costs nothing. Everyone concerned gets a mail. The admin\'s Suspend (set-status) is apart: it stops sign-in altogether.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' },
                    { name => 'standing', in => 'body', required => 1, about => 'limited, banned or good.', example => 'limited' },
                    { name => 'reason', in => 'body', required => 1, about => 'Why, in a sentence: kept in the history and told to the account.', example => 'Sent mail to people who never asked for it.' },
                    { name => 'abuse', in => 'body', required => 0, about => 'false: not for abuse, so the invite tree above loses nothing (true by default).', example => 'true' } ],
        response => '{"account_id": 12, "email": "ann@example.com", "from": "good", "to": "limited", "event_id": 7, "penalties": [{"account_id": 9, "depth": 1, "points": -100}], "restored": [], "said": "ann@example.com is limited."}',
        notes => [ 'Without a reason, or to the standing the account has, answers 400. You cannot limit or ban your own account (400).' ],
    },
    {
        id => 'standing-history', title => 'Show an account\'s standing', method => 'GET', path => '/admin/accounts/#id/standing', who => 'admin',
        summary => 'An account\'s standing, score and history: every limit, ban and reinstatement with when, by whom and why, and how many of each.',
        description => 'What the admin page\'s account page shows under Standing: the score and its changes, the history of the standing (newest first), the counts, who invited the account, how many it invited and how big its tree below is.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' } ],
        response => '{"account_id": 12, "email": "ann@example.com", "standing": "limited", "score": -40, "counts": {"limited": 1, "banned": 0, "reinstated": 0}, "history": [{"event_id": 7, "action": "limit", "from_standing": "good", "to_standing": "limited", "reason": "...", "by_email": "admin@example.com", "at": "2026-12-27T10:00:00Z"}], "invited_by": "root@example.com", "invited": 2, "tree": 3, "changes": []}',
    },
    {
        id => 'set-invite-allowance', title => 'Set an account\'s invite numbers', method => 'POST', path => '/admin/accounts/#id/invites', who => 'admin',
        summary => 'What the admin page\'s Invites block does: how many invites the account may send in any so many days (0 = unlimited), its own window, or back to the realm\'s numbers.',
        description => 'An account may send at most N invites within any trailing D days; an invite counts from the day it was sent, and one that runs out unused or is withdrawn gives its place back. left: N sets the account\'s own N (`limit` is the same field by its other name; 0 makes it unlimited, an empty string the realm\'s again); days: D its own window (1 to 3650; 0 the realm\'s). Either alone leaves the other as it is. default: true puts both back to the realm\'s numbers (`invite-settings`: features.login.invites, 5 in 30 days, or what an administrator set for everyone, plus the extra invites a score earns). The 14-day wait of a new account (administrators never wait) and a limit or a ban still apply. Audited on the account (invite.allowance); the account is not mailed. The answer carries the account\'s invites as the `invites` ability words them for the person: `left` stays a number (999 for an unlimited account, so a client that reads only `left` shows an open box) beside `unlimited`, `custom`, `limit`, `window_days`, `custom_window`, `next_free_in_days`; plus `wait_days_left` (0 when the wait is over) and `admin`.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' },
                    { name => 'left', in => 'body', required => 0, about => 'The invites the account may send in its window, a whole number; 0 = unlimited.', example => '3' },
                    { name => 'days', in => 'body', required => 0, about => 'The account\'s own window in days, 1 to 3650; 0 = the realm\'s.', example => '30' },
                    { name => 'default', in => 'body', required => 0, about => 'true: both back to the realm\'s numbers (left and days are then ignored).', example => 'false' } ],
        response => '{"account_id": 12, "email": "ann@example.com", "set": "3 per 30 days", "invites": {"open": true, "left": 1, "quota": 3, "used": 2, "unlimited": false, "custom": true, "default_quota": 5, "opens_in_days": null, "reason": null, "limit": 3, "window_days": 30, "custom_window": false, "default_window_days": 30, "next_free_in_days": null, "next_free_at": null, "wait_days_left": 0, "admin": false}, "said": "ann@example.com: 1 invite left (3 per 30 days)."}',
        notes => [ 'None of left, days or default: 400. Before schema identity 016 is in the database: 503 with the sentence (days needs identity 018).' ],
    },
    {
        id => 'invite-settings', title => 'Show the realm\'s invite numbers', method => 'GET', path => '/admin/invite-settings', who => 'admin',
        summary => 'How many invites every account may send in any so many days, the wait of a new account, and how long a link works.',
        description => 'The numbers every account goes by unless an administrator set its own (`set-invite-allowance`): `limit` invites in any `window_days` days (plus what a score earns), from the account\'s `wait_days`th day; an invite\'s link works `link_days` days. `limit_set`/`window_days_set` say an administrator set that number for the realm (the admin page\'s Invite, `set-invite-settings`); otherwise it is the config\'s (`config_limit`, `config_window_days`: features.login.invites.quota and window_days, 5 and 30 by default). `editable` is false before schema identity 018.',
        response => '{"limit": 5, "window_days": 30, "wait_days": 14, "link_days": 14, "enabled": true, "limit_set": false, "window_days_set": false, "config_limit": 5, "config_window_days": 30, "editable": true}',
    },
    {
        id => 'set-invite-settings', title => 'Set the realm\'s invite numbers', method => 'PUT', path => '/admin/invite-settings', who => 'admin',
        summary => 'How many invites every account may send (limit) in any so many days (days): what the admin page\'s Invite sets.',
        description => 'limit: N (1 to 100000) and days: D (1 to 3650), either or both; null or an empty string puts that one back to the config\'s (features.login.invites). An account\'s own numbers stay as they are. Audited (invite.settings). The answer is the `invite-settings` answer with `said`.',
        params => [ { name => 'limit', in => 'body', required => 0, about => 'Invites per window for every account, 1 to 100000; null = the config\'s.', example => '5' },
                    { name => 'days', in => 'body', required => 0, about => 'The window in days, 1 to 3650; null = the config\'s.', example => '30' } ],
        response => '{"limit": 5, "window_days": 30, "wait_days": 14, "link_days": 14, "enabled": true, "limit_set": true, "window_days_set": true, "config_limit": 5, "config_window_days": 30, "editable": true, "said": "Every account: at most 5 invites in any 30 days (plus what a score earns)."}',
        notes => [ 'Neither limit nor days: 400. Before schema identity 018 is in the database: 503 with the sentence.' ],
    },
# ---- mail out while limited (identity 020; docs/invites.md "Mail out while limited") -----------------------------------
    {
        id => 'send-limit-settings', title => 'Show the mail-out number for limited accounts', method => 'GET', path => '/admin/send-limit', who => 'admin',
        summary => 'How many recipients a day a limited account may send to, realm-wide. An account in good standing has no limit at all.',
        description => 'What the admin page\'s Limits shows: `per_day` (20 unless an administrator changed it; 0 = a limited account sends nothing out but to whathappened@<base_domain>), '
                     . '`default` (the rules\' number, identity.scs_rules), the bounds `min` and `max`, `custom` (an administrator set it) with `updated_at` and `updated_by`, and `editable` (false before schema identity 020). '
                     . 'An account\'s own number (send-limit) goes before it. Accounts in good standing are never counted.',
        response => '{"per_day": 20, "default": 20, "min": 0, "max": 100000, "custom": false, "updated_at": null, "updated_by": null, "editable": true}',
    },
    {
        id => 'set-send-limit-settings', title => 'Set the mail-out number for limited accounts', method => 'PUT', path => '/admin/send-limit', who => 'admin',
        summary => 'Change how many recipients a day a limited account may send to (0 to 100000), or back to the default (20).',
        description => 'What the Save button under Limits on the admin page does: per_day: N for every limited account without its own number; 0 means a limited account sends nothing out (mail to whathappened@<base_domain> still goes). '
                     . 'default: true puts it back to the rules\' number. Accounts in good standing have no limit whatever this says. Audited on your account (`settings.changed`, from and to). The answer is the `send-limit-settings` answer with `said`.',
        params => [ { name => 'per_day', in => 'body', required => 0, about => 'Recipients a day for a limited account, 0 to 100000.', example => '20' },
                    { name => 'default', in => 'body', required => 0, about => 'true: back to the default (per_day is then ignored).', example => 'false' } ],
        response => '{"per_day": 50, "default": 20, "min": 0, "max": 100000, "custom": true, "updated_at": "2026-12-28T10:00:00Z", "updated_by": "admin@example.com", "editable": true, "said": "A limited account now may send to at most 50 recipients a day. Accounts in good standing have no limit; an account\'s own number stays."}',
        notes => [ 'Neither per_day nor default, or a number out of bounds: 400 with the sentence. Before schema identity 020 is in the database: 503.' ],
    },
    {
        id => 'send-limit', title => 'Show an account\'s mail out while limited', method => 'GET', path => '/admin/accounts/#id/send-limit', who => 'admin',
        summary => 'What the admin page\'s "Mail out per day while limited" block shows: the account\'s own number, the realm\'s, and what holds now.',
        description => '`standing` (no limit in good standing), `own` (null = the realm\'s number, -1 = no limit even while limited, N), `unlimited`, `per_day` (what holds for it while limited; null when unlimited), '
                     . '`suite` (the realm\'s number), `custom`, `applies` (it is limited now and a number holds), `sent_today` (the recipients counted today), `editable`.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' } ],
        response => '{"account_id": 12, "email": "ann@example.com", "standing": "good", "own": null, "unlimited": false, "per_day": 20, "suite": 20, "custom": false, "applies": false, "sent_today": 0, "editable": true, "said": "no limit now (good standing); at most 20 recipients a day while limited (the realm\'s number)"}',
    },
    {
        id => 'set-send-limit', title => 'Set an account\'s mail out while limited', method => 'POST', path => '/admin/accounts/#id/send-limit', who => 'admin',
        summary => 'The account\'s own number of recipients a day while it is limited, no limit even while limited, or back to the realm\'s number.',
        description => 'per_day: N (0 to 100000) the account\'s own number while limited (0 = nothing goes out); unlimited: true -- the clamp never applies to this account, even while limited; default: true (or per_day empty) -- the realm\'s number again (send-limit-settings). '
                     . 'An account in good standing has no limit whatever is set here. Audited on the account (send.limit); the account is not mailed. The answer is the `send-limit` answer with `said`.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' },
                    { name => 'per_day', in => 'body', required => 0, about => 'Recipients a day while limited, 0 to 100000.', example => '5' },
                    { name => 'unlimited', in => 'body', required => 0, about => 'true: no limit even while limited.', example => 'false' },
                    { name => 'default', in => 'body', required => 0, about => 'true: back to the realm\'s number.', example => 'false' } ],
        response => '{"account_id": 12, "email": "ann@example.com", "standing": "limited", "own": 5, "unlimited": false, "per_day": 5, "suite": 20, "custom": true, "applies": true, "sent_today": 0, "editable": true, "said": "limited now; at most 5 recipients a day while limited (its own number)"}',
        notes => [ 'None of per_day, unlimited or default, or a number out of bounds: 400. Before schema identity 020 is in the database: 503 with the sentence.' ],
    },
    {
        id => 'set-password', title => 'Set a password or make a reset link', method => 'POST', path => '/admin/accounts/#id/password', who => 'admin',
        summary => 'Set an account\'s password (everything they had signed in ends), or answer a reset link.',
        description => 'With password: set, at least 10 characters; every session, personal API token, connected app and trusted browser of the account goes, and `revoked` says how many of each. With reset_link: true, a link the person sets a new password through -- a reset link (features.login.reset_hours) for an account with a password, an invitation link (invite_days) for one without; mail: true mails it to them as well. The link is answered either way.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' }, { name => 'password', in => 'body', about => 'The new password, 10 characters or more.', example => 'a long new password' },
                    { name => 'reset_link', in => 'body', about => 'true: make a link instead.', example => 'true' }, { name => 'mail', in => 'body', about => 'With reset_link: mail it too.', example => 'false' } ],
        response => '{"account_id": 12, "email": "ann@example.com", "link": "https://login.example.com/reset/...", "kind": "reset", "expires_in": "2 hours", "mailed": false}',
    },
    {
        id => 'grant-role', title => 'Grant a role', method => 'POST', path => '/admin/accounts/#id/roles', who => 'admin',
        summary => 'Give an account a role (admin, user).',
        description => 'The admin role brings the second factor\'s requirement with it on a realm that asks its administrators for one (features.login.admin_second_factor, the default): the account is marked required from now, with features.login.second_factor_grace_days (7) to enrol; the answer\'s `second_factor` says so. Revoking the role leaves the mark: `hearth account 2fa require --off` lifts it.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' }, { name => 'role', in => 'body', required => 1, about => 'One of the known roles.', example => 'admin' } ],
        response => '{"account_id": 12, "email": "ann@example.com", "roles": ["admin", "user"], "second_factor": {"required": true, "enrolled": [], "grace_ends_at": "2027-01-01T10:00:00Z"}}',
    },
    {
        id => 'revoke-role', title => 'Revoke a role', method => 'DELETE', path => '/admin/accounts/#id/roles/:role', who => 'admin',
        summary => 'Take a role from an account.',
        description => 'You cannot take the admin role from your own account (400).',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' }, { name => 'role', in => 'path', required => 1, about => 'The role.', example => 'admin' } ],
        response => '{"account_id": 12, "email": "ann@example.com", "roles": ["user"]}',
    },
    {
        id => 'set-limits', title => 'Set the mailbox and drive limits', method => 'PUT', path => '/admin/accounts/#id/limits', who => 'admin',
        summary => 'An account\'s mailbox or drive folder limit, as the page takes them.',
        description => 'Each key given is set: a size ("500M", "2G", "1.5T", a bare number of MB), 0 or "unlimited" for none, "default" for the realm\'s. Dovecot reads a mailbox limit at the next sign-in or delivery, the drive at once. A feature whose tables are not in the realm\'s database answers 400.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' }, { name => 'mail', in => 'body', about => 'The mailbox limit.', example => '2G' }, { name => 'drive', in => 'body', about => 'The drive folder limit.', example => 'default' } ],
        response => '{"account_id": 12, "email": "ann@example.com", "set": {"mail": 2048}, "limits": {"mail": {"limit_mb": 2048, "own_limit": true, "over": false}}, "usage": {}}',
    },
    {
        id => 'delete-account', title => 'Delete an account', method => 'DELETE', path => '/admin/accounts/#id', who => 'admin',
        summary => 'Delete an account for good, the address typed in the body to confirm.',
        description => 'What the page\'s Delete does: the identity rows go now (status deleted, every session ended, the credentials dropped, the account row purged with its aliases, roles and tokens), and one request per store feature the realm has asks the nodes to remove the mailbox, the drive folder and the calendars within a minute (see list-requests). The body\'s email must be the account\'s address (400 otherwise); your own account cannot be deleted (400). Without the request queue the files stay and the answer names the command.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' }, { name => 'email', in => 'body', required => 1, about => 'The account\'s address, typed to confirm.', example => 'ann@example.com' } ],
        response => '{"deleted": "ann@example.com", "account_id": 12, "queued": ["mail", "drive"], "failed": [], "said": "ann@example.com is deleted: the account, its addresses, roles and sessions are gone now. The mailbox and drive folder are removed by the nodes within a minute: see Requests."}',
    },
# ---- the fleet -------------------------------------------------------------------------------------------------
    {
        id => 'fleet', title => 'Show the fleet', method => 'GET', path => '/admin/fleet', who => 'admin',
        summary => 'The fleet overview: every node, every feature on it, ok/problem/down.',
        description => 'What login.<base_domain>/admin/fleet.json answers: the overview a master\'s hearth-fleet-refresh.timer keeps every minute in the realm\'s database (nodes, features, summary, who wrote it and when), with age_seconds and stale (older than three minutes). 404 until a master has written one.',
        response => '{"features": ["db", "login", "mail"], "nodes": [{"node": "198.51.100.1", "hostname": "node-a", "hearthd": "0.89.0", "reachable": true, "features": {"mail": {"state": "ok", "problems": [], "notes": []}}}], "summary": {"nodes": 1, "reachable": 1, "unreachable": 0, "features": 3, "problems": 0, "nodes_with_problems": 0}, "generated_at": 1766486412, "written_by": "node-a", "age_seconds": 40, "stale": false}',
    },
    {
        id => 'fleet-node', title => 'Show one node', method => 'GET', path => '/admin/fleet/nodes/#name', who => 'admin',
        summary => 'One node\'s row of the overview, with its problem lines.',
        params => [ { name => 'name', in => 'path', required => 1, about => 'The node\'s hostname or address.', example => 'node-a' } ],
        response => '{"node": "198.51.100.1", "hostname": "node-a", "hearthd": "0.89.0", "reachable": true, "features": {"mail": {"state": "ok", "problems": [], "notes": []}}, "counts": {"ok": 3, "problem": 0, "down": 0}, "problems": [], "problem_lines": []}',
    },
    {
        id => 'fleet-problems', title => 'List the fleet\'s problems', method => 'GET', path => '/admin/fleet/problems', who => 'admin',
        summary => 'Everything that is not ok, node by node, in words; and the floating addresses.',
        response => '{"items": ["node-b: mail: DOWN -- dovecot.service inactive"], "total": 1, "vips": [{"feature": "mail", "address": "198.51.100.241", "holders": ["node-a"], "members": ["node-a", "node-b"]}], "summary": {"nodes": 2, "reachable": 2, "unreachable": 0, "features": 3, "problems": 1, "nodes_with_problems": 1}}',
    },
    {
        id => 'fleet-features', title => 'List the features', method => 'GET', path => '/admin/fleet/features', who => 'admin',
        summary => 'One card per feature of the realm: nodes, ok/problem/down, the first problem, a headline from the facts.',
        response => '{"items": [{"name": "certificates", "nodes": 2, "ok": 2, "problem": 0, "down": 0, "first_problem": null, "headline": "soonest expiry: mail.example.com in 5 days", "href": "/admin/features/certificates"}], "total": 1}',
    },
    {
        id => 'fleet-certificates', title => 'Show the certificates', method => 'GET', path => '/admin/fleet/certificates', who => 'admin',
        summary => 'The realm\'s certificate bundles and every node\'s installed certificates, from the facts.',
        response => '{"items": [{"name": "suite", "domains": ["example.com"], "days_left": 40, "ordered_by": "node-a", "ordered_at": 1762000000, "node": "node-a"}], "total": 1, "nodes": [{"node": "node-a", "at": 1766486412, "certificates": [{"names": ["login.example.com"], "issuer": "Hearth CA", "days_left": 40, "bundle": "suite"}], "error": null}]}',
    },
    {
        id => 'fleet-backups', title => 'Show the backups', method => 'GET', path => '/admin/fleet/backups', who => 'admin',
        summary => 'Per node: the last archive, the repository, how many archives, the next run.',
        response => '{"items": [{"node": "node-a", "at": 1766486412, "repository": "ssh://backups/./node-a", "last": {"at": 1766480000, "archive": "node-a-2026-12-23", "ok": true, "bytes": 5242880}, "archives": 12, "next": 1766566412}], "total": 1}',
    },
    {
        id => 'fleet-mail', title => 'Show the mail nodes', method => 'GET', path => '/admin/fleet/mail', who => 'admin',
        summary => 'Per mail node: the queue, the mailboxes and when their use was counted, the DKIM selectors, who holds the vip.',
        response => '{"items": [{"node": "node-a", "at": 1766486412, "queue": 2, "mailboxes": 40, "usage_counted_at": 1766486100, "storage": "shared", "vip_holder": true, "dkim": [{"selector": "h2026a", "domain": "example.com", "state": "signing", "signing": true, "key": true}]}], "total": 1}',
    },
    {
        id => 'fleet-upgrades', title => 'Show the hearthd versions', method => 'GET', path => '/admin/fleet/upgrades', who => 'admin',
        summary => 'Every node\'s hearthd and the version the apt repository offers; the nodes behind it.',
        description => 'When candidate is newer than some node\'s hearthd, add-request with kind fleet.upgrade is what the page\'s Upgrade the fleet button does: a master runs the roll-out.',
        response => '{"items": [{"node": "node-a", "hearthd": "0.88.5", "candidate": "0.89.0", "uptime": 400000}], "total": 1, "candidate": "0.89.0", "behind": ["node-a"], "masters": ["node-a"]}',
    },
# ---- the requests ------------------------------------------------------------------------------------------------
    {
        id => 'list-requests', title => 'List the requests', method => 'GET', path => '/admin/requests', who => 'admin',
        summary => 'The queue of requests the buttons make, newest first: queued, running, done, failed, cancelled.',
        description => 'Every button of the admin page writes a row here and a node takes it within a minute (docs/fleet.md "Admin requests and facts"). Each row: what was asked (words), by whom and when, its state, the node that took it, the result.',
        params => [ { name => 'state', in => 'query', about => 'queued, running, done, failed or cancelled.', example => 'queued' }, { name => 'kind', in => 'query', about => 'One kind.', example => 'backup.run' }, { name => 'limit', in => 'query', about => 'How many, 50 by default, 500 at most.', example => '50' } ],
        response => '{"items": [{"request_id": 7, "kind": "backup.run", "args": {}, "target": "node-a", "asked_by": "ann@example.com", "asked_at": "2026-12-23T10:40:12Z", "state": "done", "node": "node-a", "started_at": "2026-12-23T10:41:00Z", "ended_at": "2026-12-23T10:43:10Z", "result": "archive node-a-2026-12-23 written", "words": "back up node-a now"}], "total": 1, "in_flight": 0}',
    },
    {
        id => 'add-request', title => 'Ask the fleet for something', method => 'POST', path => '/admin/requests', who => 'admin', status => 201,
        summary => 'Queue a request: what every button of the admin page does.',
        description => 'kind fleet.upgrade (a master runs hearth fleet upgrade), certificates.renew with bundle and force (a dns node reissues the bundle; without a bundle, every one that is due), backup.run with node (that node backs up now), or mail.purge-account, drive.purge-account, calendar.purge-account, webmail.purge-account (the Roundcube user and its identities) with account (the address of an account deleted already) and account_id -- the removal of what a deleted account left on the nodes, which delete-account queues by itself. A node that serves the kind takes it within a minute; a kind nobody serves fails after an hour.',
        params => [ { name => 'kind', in => 'body', required => 1, about => 'The request kind.', example => 'backup.run' }, { name => 'bundle', in => 'body', about => 'certificates.renew: the bundle name.', example => 'suite' },
                    { name => 'force', in => 'body', about => 'certificates.renew: reissue though it is not due.', example => 'true' }, { name => 'node', in => 'body', about => 'backup.run: the node (hostname).', example => 'node-a' },
                    { name => 'account', in => 'body', about => '*.purge-account: the deleted account\'s address.', example => 'gone@example.com' }, { name => 'account_id', in => 'body', about => '*.purge-account: its id, when known (the drive folder is named by it).', example => '12' } ],
        response => '{"request_id": 8, "kind": "backup.run", "args": {}, "target": "node-a", "words": "back up node-a now", "state": "queued"}',
        notes => [ 'A purge of an account that still exists is refused (400): delete it instead, which queues the purges itself.' ],
    },
    {
        id => 'cancel-request', title => 'Cancel a request', method => 'POST', path => '/admin/requests/:id/cancel', who => 'admin',
        summary => 'Cancel a queued request; one running or finished cannot be (409).',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The request id.', example => '8' } ],
        response => '{"request_id": 8, "state": "cancelled"}',
    },
# ---- the mail domains ----------------------------------------------------------------------------------------------
    {
        id => 'list-domains', title => 'List the mail domains', method => 'GET', path => '/admin/domains', who => 'admin',
        summary => 'The realm\'s mail domains: accounts and addresses at each, the DKIM keys as the mail nodes report them, and with check=1 what DNS publishes.',
        description => 'The base domain and every domain of features.mail.domains (an account under one owns <local>.<domain>): how many accounts have their address there, how many alias rows (an account\'s own-domain addresses, aliases, forwards and catch-alls at the domain and under it) and how many of those are blocked; the DKIM selectors the mail nodes report in their facts (which signs, which is next or retiring, whether every mail node holds the key); the mail host and the DMARC policy the mail feature is set to. With `check=1` the API node asks its resolver for each domain\'s MX, SPF and DMARC records and each selector\'s key (`dns`, as show-domain gives it); without it `dns` is null and nothing is looked up -- a realm with many domains answers at once that way.',
        params => [ { name => 'check', in => 'query', about => '1: look the records up in DNS for every domain (a few seconds for many domains).', example => '0' } ],
        response => '{"items": [{"domain": "example.com", "base": true, "accounts": 8, "aliases": 120, "blocked": 14, "mail_host": "mail.example.com", "dmarc_policy": "quarantine", "dkim_selector": "hearth1", "dkim": [{"selector": "hearth1", "state": "signing", "signing": true, "nodes": ["mail-a", "mail-b"], "key_everywhere": true, "published": null}], "dns": null}], "total": 1, "checked": false, "nodes": 2}',
        notes => [ 'The DKIM rows come from the mail nodes\' facts (hearth-fleet-requests.timer writes them every minute); a realm whose nodes have written none has an empty `dkim` and `nodes` 0.', 'The counts are read from the realm\'s database here, so they are current to the second.' ],
    },
    {
        id => 'show-domain', title => 'Show a domain', method => 'GET', path => '/admin/domains/#domain', who => 'admin',
        summary => 'One domain of the realm: its status (as domain-status gives it, in `managed`) and, when it is a mail domain, its counts, its DKIM keys and what DNS publishes for it now.',
        description => '`managed` is the domain\'s row in the domains table as domain-status answers it (null when the table has no row for it), `mail_domain` whether the realm takes mail for it. A domain of the table that is no mail domain here (a zone alone, one removed) answers its status with `mail_domain` false and `said`, the reason in a sentence -- never "no such mail domain". For a mail domain: what list-domains says of it, and `dns`: the API node asks its resolver (the first nameserver of /etc/resolv.conf) for the MX records (`points_here` when one names the mail host), the SPF TXT at the apex (`present`, `record`), the DMARC TXT at _dmarc (`present`, `policy`, `record`) and, per DKIM selector, the TXT at <selector>._domainkey -- `published` true when it carries the key the mail nodes report, false when it is missing or another key, null when the nodes\' facts carry no key to compare (hearthd before 0.96 on the mail nodes). `error` names a lookup that failed; `resolver` the server asked.',
        params => [ { name => 'domain', in => 'path', required => 1, about => 'The domain.', example => 'example.com' } ],
        response => '{"domain": "example.com", "base": true, "accounts": 8, "aliases": 120, "blocked": 14, "mail_host": "mail.example.com", "dmarc_policy": "quarantine", "dkim_selector": "hearth1", "dkim": [{"selector": "hearth1", "state": "signing", "signing": true, "nodes": ["mail-a", "mail-b"], "key_everywhere": true, "published": true}], "dns": {"resolver": "127.0.0.53", "checked_at": "2026-12-25T10:00:00Z", "mx": {"records": ["10 mail.example.com"], "points_here": true}, "spf": {"present": true, "record": "v=spf1 mx -all"}, "dmarc": {"present": true, "policy": "quarantine", "record": "v=DMARC1; p=quarantine; rua=mailto:postmaster@example.com"}, "error": null}}',
        notes => [ 'A domain that is neither in the domains table nor one of the realm\'s mail domains answers 404.', 'Read-only: the catch-all and the DKIM rotation stay with `hearth account alias` and `hearth mail dkim rotate` for now.' ],
    },
# ---- the realm's domains (docs/domains.md): owners, registrars, states, the delegation and the registration ----------------------
    {
        id => 'domains-list', title => 'List the realm\'s domains', method => 'GET', path => '/admin/managed-domains', who => 'admin',
        summary => 'Every domain the realm serves or is bringing in: its owner (or no user), its registrar account, its state, the glue as two public resolvers see it and the registration as the registrar last said.',
        description => 'The rows of the domains table (identity.domains, `hearth domains import` made them): `state` is added, glue-pending (waiting for the public resolvers to send the domain to the realm\'s nameservers), active, removing or removed (a tombstone: `restore_until` says until when domain-restore brings it back); `badge` is "TEST (no registrar)" for a domain added with registrar none; '
                     . '`glue` per resolver (8.8.8.8 and 1.1.1.1 unless features.domains.resolvers says otherwise) with the nameservers and addresses each saw and when, against `expected` (the realm\'s nameservers at their public addresses); '
                     . '`registration` what the registrar said at its last ask (at most hourly): good standing, status, expiry and the days left, the transfer lock, auto-renew, WHOIS privacy, the nameservers it holds. '
                     . '`level` (ok, note, waiting, problem, unknown), `headline` and `words` say the same for a person, as the admin page\'s Domains does. Nothing is asked here: domain-status with `fresh=1` asks now. '
                     . '`uuid` is the domain\'s id (identity 025; null before it): made with the row and kept through a removal and a restore, it confirms a change that cannot be taken back (domain-set-glue, domain-remove: `confirm` the name and `id` the uuid).',
        params => [ { name => 'state', in => 'query', about => 'One state: added, glue-pending, active, removing, removed.', example => 'active' },
                    { name => 'owner', in => 'query', about => 'One owner\'s domains: an address or an account id; `none` the domains with no user.', example => 'ann@example.com' },
                    { name => 'q', in => 'query', about => 'Part of the name, any case: the domains whose name contains it (or whose uuid starts with it, eight characters or more).', example => 'mask' },
                    { name => 'registrar', in => 'query', about => 'One registrar account\'s domains (its name); `none` the ones with no registrar account (TEST ones among them).', example => 'main' },
                    { name => 'level', in => 'query', about => 'One level: ok, note, waiting, problem, unknown, removed.', example => 'problem' },
                    { name => 'expires_within_days', in => 'query', about => 'The domains whose registration runs out within this many days (the expired ones too).', example => '30' },
                    { name => 'glue', in => 'query', about => '`ok`: both public resolvers send it to the realm; `bad`: not (or never checked).', example => 'bad' },
                    { name => 'sort', in => 'query', about => 'domain, owner, registrar, state, expires or checked (the last glue check); a leading - sorts the other way. Left out: the realm\'s own domain first, then by name.', example => '-expires' },
                    { name => 'limit', in => 'query', about => 'At most this many items (1 to 10000); `total` still counts every match. Left out: every one.', example => '100' },
                    { name => 'offset', in => 'query', about => 'Skip this many matches first (paging with limit).', example => '100' },
                    { name => 'format', in => 'query', about => '`csv`: the same rows as text/csv (RFC 4180; columns domain, owner, registrar, state, state_since, expires, days_left, glue_<resolver> per resolver, auto_renew, locked, whois_privacy, level, headline, uuid; a cell that starts with = + - @ gets a \' in front). Left out: JSON.', example => 'csv' } ],
        response => '{"items": [{"domain": "example.org", "base": false, "owner": "ann@example.com", "account_id": 12, "registrar": "main", "state": "active", "state_since": "2026-12-20T13:30:00Z", "active_since": "2026-12-20T13:30:00Z", "added_by": "import", "notes": "", "glue": {"ok": true, "checked_at": "2026-12-29T10:00:00Z", "resolvers": {"1.1.1.1": {"ok": true, "nameservers": ["ns1.example.com", "ns2.example.com"], "addresses": {"ns1.example.com": ["203.0.113.4"], "ns2.example.com": ["203.0.113.5"]}, "error": null, "problems": [], "checked_at": "2026-12-29T10:00:00Z"}, "8.8.8.8": {"ok": true, "nameservers": ["ns1.example.com", "ns2.example.com"], "addresses": {"ns1.example.com": ["203.0.113.4"], "ns2.example.com": ["203.0.113.5"]}, "error": null, "problems": [], "checked_at": "2026-12-29T10:00:00Z"}}, "expected": {"nameservers": ["ns1.example.com", "ns2.example.com"], "addresses": {"ns1.example.com": ["203.0.113.4"], "ns2.example.com": ["203.0.113.5"]}}}, "registration": {"ok": true, "checked_at": "2026-12-29T09:12:00Z", "status": "Ok", "expires": "2027-12-20", "days_left": 356, "locked": true, "auto_renew": true, "whois_privacy": true, "nameservers": ["ns1.example.com", "ns2.example.com"], "error": null}, "level": "ok", "headline": "ok", "words": ["example.org belongs to ann@example.com.", "It is registered through the registrar account \"main\"."], "problems": [], "warnings": [], "uuid": "3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c01"}], "total": 1, "counts": {"active": 1}}',
        notes => [ 'The checks run on the nodes with the domains feature (hearth-domains-check.timer, every 5 minutes; the registrar only where its account is configured). A realm whose database has no domains table yet answers 503.',
                   'Search, filters, sort and paging are all optional and add up: with none, the answer is every row as it always was. `total` counts every match (before limit/offset), `counts` the matches per state; `limit` and `offset` come back in the answer when given. A value that cannot be read answers 400 with the reason.',
                   'For an ad-hoc question jq over the whole list stays the way (`hearth-cli -j admin domains ls | jq ...`); the parameters are for paging a big realm and for the CSV.' ],
    },
    {
        id => 'domain-status', title => 'Show a domain\'s status', method => 'GET', path => '/admin/managed-domains/#domain', who => 'admin',
        summary => 'One domain\'s row and its status in words; with fresh=1 the public resolvers are asked now and the registrar is asked by a node that holds its account.',
        description => 'What domains-list says of the domain. `fresh=1` asks 8.8.8.8 and 1.1.1.1 from the API node for the domain\'s nameservers and their addresses, records the answer (a pending domain becomes active once both agree), '
                     . 'and queues the fleet request `domains.check` for the registrar half -- the API holds no registrar key: a node with the domains feature and the registrar account takes it within a minute and records the standing. '
                     . '`request_id` names that request (list-requests shows its result); null when no request could be queued (no registrar recorded for the domain, or no request queue).',
        params => [ { name => 'domain', in => 'path', required => 1, about => 'The domain.', example => 'example.org' },
                    { name => 'fresh', in => 'query', about => 'true: ask the resolvers now and queue the registrar\'s check.', example => 'true' } ],
        response => '{"domain": "example.org", "uuid": "3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c01", "state": "active", "level": "ok", "headline": "ok", "glue": {"ok": true}, "registration": {"ok": true, "expires": "2027-12-20", "days_left": 356}, "words": ["example.org belongs to ann@example.com."], "fresh": true, "request_id": 41}',
        notes => [ 'A domain that is not in the table answers 404.', 'domain-add, domain-assign, domain-set-glue and domain-remove change a domain; this one only looks (and, with fresh=1, asks).' ],
    },
    {
        id => 'domain-add', title => 'Add a domain', method => 'POST', path => '/admin/managed-domains', who => 'admin', status => 201,
        summary => 'Bring a domain the realm\'s registrar account already holds into the realm: its zone, its mail, its DKIM key, its certificate, then the registrar\'s nameservers pointed at the realm. Never buys anything (domains-buy does, behind its own guard).',
        description => 'The row is made at once (state `added`, what the realm does for it: mail, dns, names) with the owner given (the catch-all @<domain> goes to that account) or none (mail to it is refused at RCPT until it is assigned). From the next minute the realm\'s nameservers serve its zone (SOA, NS, MX, SPF, DMARC, its DKIM key, CAA where Let\'s Encrypt signs, mail.<domain>), every mail node takes its mail with one DKIM key, and it joins a certificate bundle at that bundle\'s next order. '
                     . 'The one registrar write -- the domain\'s nameservers set to the realm\'s (Namecheap: domains.dns.setCustom; Porkbun: domain/updateNs) -- is queued as the fleet request `domains.set-glue` for the node that holds the registrar account (the API never holds a registrar key); that node first waits until the realm\'s nameservers answer for the zone, then checks with a read that the account holds the domain, that it has not expired and may be changed, and writes only if the registrar does not name the realm\'s nameservers already. The state is then `glue-pending`, and the checker asks 8.8.8.8 and 1.1.1.1 every 5 minutes until both agree: `active`, and a mail to the administrators. '
                     . '`registrar` names the registrar account (domains-list shows the ones the realm holds; one alone is taken by itself); `none` makes no registrar call at all, ever -- for a domain no registrar account of the realm holds (a test domain, one whose registration expired): it is shown as TEST (no registrar), and its nameservers are set at the registrar by hand if it is ever to be live. A domain goes into a certificate bundle only once it is active (both public resolvers send it to the realm): one Let\'s Encrypt cannot validate would fail its whole bundle. A removed domain (its tombstone) may be added again: it comes back as a new domain (domain-restore undoes the removal itself). `dry_run` answers the steps and writes nothing (201 is then 200).',
        params => [ { name => 'domain', in => 'body', required => 1, about => 'The domain, as registered.', example => 'example.org' },
                    { name => 'registrar', in => 'body', about => 'The registrar account\'s name, or `none` (by hand). Left out: the only account the realm holds.', example => 'main' },
                    { name => 'owner', in => 'body', about => 'The account it belongs to: an address or an id. Left out: no user.', example => 'ann@example.com' },
                    { name => 'dry_run', in => 'body', about => 'true: answer the steps only; nothing is written and no request is queued.', example => 'true' } ],
        body => '{"domain": "example.org", "registrar": "main", "owner": "ann@example.com"}',
        response => '{"domain": "example.org", "state": "added", "registrar": "main", "owner": "ann@example.com", "request_id": 52, "dry_run": false, "steps": ["check the registrar: ...", "make the row example.org (state added), ..."], "said": "example.org is added: the realm serves its zone and takes its mail within a minute. ...", "item": {"domain": "example.org", "state": "added", "level": "waiting", "headline": "added, waiting for the registrar"}}',
        notes => [ '400 with the reasons when the domain cannot be added: not a domain name, the realm\'s own domain or a name under it, one of the realm\'s domains already, in the config already, no such registrar account or owner.', 'Never a purchase, a renewal or a payment: the domain must be in the registrar account already (domains-buy buys one).' ],
    },
    {
        id => 'domain-assign', title => 'Assign a domain', method => 'PUT', path => '/admin/managed-domains/#domain/owner', who => 'admin',
        summary => 'Give a domain to an account -- mail to any address at it goes there -- or to nobody, so mail to it is refused when it is sent.',
        description => 'The owner and the catch-all @<domain> move in one step: every catch-all row at the domain goes and one to the new owner comes. `owner` `none` (or null) leaves the domain with no user: no catch-all, and the mail servers refuse a message to an address at it at RCPT with "Nobody receives mail at <domain> here: the domain has no owner in this realm" -- an account or an alias row at the exact address still gets its mail. The realm\'s own domain belongs to no account; a domain being removed cannot be assigned. Audited (domain.assigned).',
        params => [ { name => 'domain', in => 'path', required => 1, about => 'The domain.', example => 'example.org' },
                    { name => 'owner', in => 'body', required => 1, about => 'An address or an account id, or `none` for no user.', example => 'ann@example.com' } ],
        body => '{"owner": "ann@example.com"}',
        response => '{"domain": "example.org", "from": null, "to": "ann@example.com", "said": "example.org belongs to ann@example.com now: mail to any address at it goes to that account (the catch-all @example.org).", "item": {"domain": "example.org", "owner": "ann@example.com"}}',
    },
    {
        id => 'domain-set-glue', title => 'Set a domain\'s nameservers', method => 'PUT', path => '/admin/managed-domains/#domain/nameservers', who => 'admin', status => 202,
        summary => 'Point a domain\'s nameservers at the realm (setCustom) or hand its DNS back to the registrar (setDefault), confirmed with the domain\'s name and its id.',
        description => '`to` `suite`: the registrar is to name the realm\'s nameservers -- written once the realm\'s nameservers answer for the zone, and not at all when the registrar names them already; the state goes to glue-pending until both public resolvers agree. `to` `registrar`: the registrar is to use its own DNS again; the realm keeps serving the zone and the mail, and the checks stop calling the delegation a fault. '
                     . 'The write is queued as the fleet request `domains.set-glue` for the node that holds the registrar account (the API holds no key) and the row shows it as `pending` until it is made; a refusal (the account does not hold the domain, it has expired, the registrar\'s error) stops it with the reason, shown in `pending.error`. The realm\'s own domain is refused: its glue records (ns1/ns2 at their addresses) stay with `hearth registrar glue`, by hand. A domain with no registrar account recorded is refused too: change its nameservers at the registrar. '
                     . 'Confirmed with BOTH the domain\'s name (`confirm`) and its id (`id`: the `uuid` domains-list and domain-status answer); 400 when either is not the domain\'s, and the refusal never names the id. Audited (domain.glue; the node that writes records domain.glue-set).',
        params => [ { name => 'domain', in => 'path', required => 1, about => 'The domain.', example => 'example.org' },
                    { name => 'to', in => 'body', required => 1, about => '`suite` or `registrar`.', example => 'suite' },
                    { name => 'confirm', in => 'body', required => 1, about => 'The domain\'s name typed again.', example => 'example.org' },
                    { name => 'id', in => 'body', required => 1, about => 'The domain\'s id: its uuid as domains-list and domain-status answer it (`uuid` is taken under that name too).', example => '3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c01' } ],
        body => '{"to": "suite", "confirm": "example.org", "id": "3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c01"}',
        response => '{"domain": "example.org", "to": "suite", "request_id": 53, "said": "example.org: the registrar account \\"main\\" is asked to name the realm\'s nameservers (ns1.example.com, ns2.example.com) once they answer for it (request 53); then the public resolvers are watched until both agree.", "item": {"domain": "example.org", "delegate": "suite", "pending": {"action": "set-glue", "to": "suite", "request_id": 53}}}',
    },
    {
        id => 'domain-remove', title => 'Remove a domain', method => 'DELETE', path => '/admin/managed-domains/#domain', who => 'admin', status => 202,
        summary => 'Take a domain out of the realm -- one a node\'s config names too -- confirmed with its name and its id: mail to it is refused at once, its zone goes once the registrar no longer sends the world here; restorable for 14 days. Mailboxes stay.',
        description => 'Refused while an account has its own address at the domain (the answer names them: give them another address or delete them first) and for the realm\'s own domain. Otherwise the state is `removing` at once: every alias row at the domain goes (the catch-all among them; listed in the answer), the mail nodes refuse its mail from the next minute ("<domain> was removed from this realm") and archive its DKIM keys, and it leaves its certificate bundle at that bundle\'s next renewal (the certificate in use keeps the name until then; nothing is revoked). '
                     . 'The row is a TOMBSTONE: it subtracts the domain from every list the config makes too, so a domain features.mail.domains or features.dns.zones names on some node is removed all the same (a config domain with no row yet gets one), and `hearth domains import` never adds it again. '
                     . 'The zone stays on the realm\'s nameservers until both public resolvers send the domain elsewhere (or do not know it), then the state is `removed` and the dns nodes drop the zone; `force` true drops it at the next check without waiting. domain-restore brings everything back until `restore_until` (features.domains.keep_days, 14 days); after that the checker deletes the row once no node\'s config names the domain. '
                     . 'No registrar is asked unless `restore_registrar_dns` is true, which queues the write that hands the DNS back to the registrar (setDefault) -- refused for a domain added with no registrar and for one whose registration is not in good standing (expired, on hold: the registrar takes no change to it, and an expired domain sits on its parking nameservers already). A domain the registrar let expire is removed with no registrar call at all, and the answer says only the realm\'s side is removed. Mailboxes are accounts\', never removed here. '
                     . 'Confirmed with BOTH the domain\'s name (`confirm`) and its id (`id`, the `uuid` of domains-list); a domain only a config names has no row and so no id yet: `sudo hearth domains import` records it first. Audited (domain.removing; the checker domain.removed, domain.purged).',
        params => [ { name => 'domain', in => 'path', required => 1, about => 'The domain.', example => 'example.org' },
                    { name => 'confirm', in => 'body', required => 1, about => 'The domain\'s name typed again.', example => 'example.org' },
                    { name => 'id', in => 'body', required => 1, about => 'The domain\'s id: its uuid as domains-list and domain-status answer it (`uuid` is taken under that name too).', example => '3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c01' },
                    { name => 'force', in => 'body', about => 'true: drop the zone at the next check, without waiting for the resolvers.', example => 'false' },
                    { name => 'restore_registrar_dns', in => 'body', about => 'true: ask the registrar to use its own DNS again (setDefault) as part of the removal.', example => 'false' } ],
        body => '{"confirm": "example.org", "id": "3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c01"}',
        response => '{"domain": "example.org", "state": "removing", "aliases": ["@example.org"], "request_id": null, "force": false, "restore_registrar_dns": false, "restore_until": "2027-01-12T10:00:00Z", "said": "example.org is being removed: mail to it is refused from the next minute on (\\"example.org was removed from this realm\\") (1 address at it removed: @example.org); mailboxes stay, they belong to accounts. The registrar is left alone: ..."}',
    },
    {
        id => 'domain-restore', title => 'Restore a removed domain', method => 'POST', path => '/admin/managed-domains/#domain/restore', who => 'admin',
        summary => 'Undo a domain\'s removal within its time (14 days by default): its state, mail, zone, DKIM keys and the addresses at it come back.',
        description => 'For a domain in state removing or removed whose `restore_until` has not passed. The state it had before the removal comes back; from the next minute the mail nodes take its mail again and bring its DKIM keys back from their archive (the key its zone published, never a new one), and the dns nodes serve its zone again (written anew when it had been dropped). The alias rows the removal took (the catch-all among them) are made again for their accounts -- not one whose account is gone or whose address is in use again (listed in `skipped`). '
                     . 'A registrar write the removal had queued (restore_registrar_dns) and that has not been made is called off; one already made is not undone: set the nameservers to the realm again (domain-set-glue). After `restore_until`, domain-add brings the domain back as a new one. Audited (domain.restored).',
        params => [ { name => 'domain', in => 'path', required => 1, about => 'The domain.', example => 'example.org' } ],
        response => '{"domain": "example.org", "state": "active", "aliases": ["@example.org"], "skipped": [], "said": "example.org is restored: it is active again. ...", "item": {"domain": "example.org", "state": "active", "level": "ok"}}',
        notes => [ '400 when the domain is not removed, or its time to be restored has passed (the answer says when it did).', 'A database before identity 023 answers 503.' ],
    },
    {
        id => 'domains-buy', title => 'Buy a domain', method => 'POST', path => '/admin/managed-domains/#domain/buy', who => 'admin', status => 202,
        summary => 'Buy a domain at a registrar account that registers by API -- a dry run (it gives a quote) unless the domain, the registrar\'s own price and the dry run\'s quote are sent again (confirm, cost, quote_id). Money: off unless the realm sets a ceiling.',
        description => 'Queued as the fleet request `domains.buy` for the node that holds the domains vip and the registrar account (the API holds no registrar key); `list-requests` shows its result in words within a minute. '
                     . 'Without `confirm`, `cost` and `quote_id` it is a DRY RUN: the registrar\'s availability answer (available, premium, its price) and the registrar\'s own dry run of the order -- nothing is bought; when nothing is in the way the node writes a QUOTE (identity 025): its `quote_id` (a uuid), good for 15 minutes and for ONE order of that domain at that registrar account at that price -- domains-buy-status answers it once the node has answered. '
                     . 'With all three, the order is made only when every guard holds: features.domains.buy.max_usd on the domains nodes is above 0 (0, the default, means buying is off) and the price is at or under it; `confirm` is the domain again; `quote_id` is a quote of this domain at this registrar account, unused and not expired (the order spends it: a second order needs a new dry run); `cost` (dollars, as the dry run said it) equals the quote\'s price and the registrar\'s price now; the name is available and not premium (the registrar\'s API does not register premium names); the registrar\'s dry run passes; at most features.domains.buy.per_day orders (1) in any 24 hours, one at a time; the request is carried out within 15 minutes of the ask or not at all. '
                     . 'The order\'s Idempotency-Key is written into the database before the order leaves, so a lost answer, a crash or a failover never orders twice: asking again sends the same key and the registrar answers the first order; a domain bought already answers its order. '
                     . 'Every attempt is audited (domain.buy-asked here; domain.buy-sent, domain.bought, domain.buy-failed on the node). After a purchase the domain is not served yet: domain-add brings it into the realm. '
                     . 'The answer: `dry_run`, `request_id`, and from the purchases recorded for the domain `price` (the last order\'s, dollars as a string; null before any), `order_id` (null until an order was taken) and `purchases` (newest first: state sent, ordered or failed, the key, the registrar\'s request id).',
        params => [ { name => 'domain', in => 'path', required => 1, about => 'The domain to buy.', example => 'example.org' },
                    { name => 'registrar', in => 'body', about => 'The registrar account (one alone is taken by itself).', example => 'main' },
                    { name => 'years', in => 'body', about => 'Years (1: the registrar\'s minimum term; the only one taken for now).', example => '1' },
                    { name => 'confirm', in => 'body', about => 'The domain\'s name typed again: with cost, a real order.', example => 'example.org' },
                    { name => 'cost', in => 'body', about => 'The price in dollars exactly as the dry run said it: with confirm and quote_id, a real order.', example => '9.73' },
                    { name => 'quote_id', in => 'body', about => 'The dry run\'s quote (a uuid, from domains-buy-status): with confirm and cost, a real order. Good for 15 minutes and one order.', example => '0b7e8c2a-4f61-4d0e-8a3b-2c9d1e5f7a60' } ],
        body => '{"registrar": "main"}',
        response => '{"domain": "example.org", "registrar": "main", "dry_run": true, "request_id": 61, "price": null, "order_id": null, "purchases": [], "said": "A dry run of buying example.org is queued for the node that holds the registrar account (request 61): its words are in list-requests within a minute. Nothing is bought."}',
        notes => [ '400 when confirm is not the domain, when only some of confirm, cost and quote_id are given, or quote_id is not a uuid; 503 without a request queue, before identity 024, or (an order) before identity 025. A quote that is used, expired, for another domain, account or price is refused by the node that buys, in the request\'s words.', 'Never a renewal, a transfer or a top-up: only a new registration.', 'No second factor is asked for a purchase itself (the admin token is enough); changing the guard (set-domains-buy-settings) asks for a fresh code.' ],
    },
    {
        id => 'domains-buy-status', title => 'Show a purchase request', method => 'GET', path => '/admin/managed-domains/#domain/buy/:request_id', who => 'admin',
        summary => 'What became of one domains-buy request: its state, the node\'s words and -- a dry run with nothing in the way -- the quote the order names.',
        description => 'The fleet request domains-buy queued, read back: `state` (queued, running, done, failed, cancelled), `result` (the words of the node that holds the registrar account, one line each), `ready` (a dry run found nothing in the way), and then `price` and `quote_id` -- what the real domains-buy sends as `cost` and `quote_id`, with `confirm` the domain, within 15 minutes. For an order: `price` and `quote_id` as it was asked, the outcome in `result`.',
        params => [ { name => 'domain', in => 'path', required => 1, about => 'The domain.', example => 'example.org' },
                    { name => 'request_id', in => 'path', required => 1, about => 'The request_id domains-buy answered.', example => '61' } ],
        response => '{"domain": "example.org", "request_id": 61, "state": "done", "dry_run": true, "registrar": "main", "result": ["example.org: a dry run -- nothing bought", "example.org at the registrar account main: available, $9.73 for 1 year.", "ready to buy: example.org for $9.73 at main (quote 0b7e8c2a-4f61-4d0e-8a3b-2c9d1e5f7a60)"], "ready": true, "price": "9.73", "quote_id": "0b7e8c2a-4f61-4d0e-8a3b-2c9d1e5f7a60", "said": "Ready to buy example.org for $9.73 at main: send domains-buy with confirm example.org, cost 9.73 and quote_id 0b7e8c2a-4f61-4d0e-8a3b-2c9d1e5f7a60 within 15 minutes."}',
        notes => [ 'A request that is not a purchase of this domain answers 404.' ],
    },
# ---- the registrar accounts (docs/domains.md "Registrar accounts: caps and who may buy"; identity 027) ---------------
    {
        id => 'registrar-types', title => 'List the registrar types', method => 'GET', path => '/admin/registrars/types', who => 'admin',
        summary => 'The registrar drivers this hearthd has (namecheap, porkbun, fake): what adding an account of each takes and what each can do.',
        description => 'One item per type: `secret_lines` (how many lines its key has: 0 none, 1 an API key, 2 the API key and the secret API key -- registrar-add takes them as `key`), `secret_what` in words, `fields` (the settings it takes beside the key: `name` as registrar-add takes it, the config\'s `setting`, `about`), and `capabilities`: what an account of the type can do, read from the driver itself (a capability is true when the driver has the calls behind it) -- verify, list, info, nameservers, set_nameservers, glue, set_glue, contacts, set_contacts, search, purchase, tld_rules, auto_renew, renew, transfer.',
        response => '{"items": [{"type": "porkbun", "secret_lines": 2, "secret_what": "API key and secret API key (two lines)", "fields": [], "capabilities": {"verify": true, "purchase": true, "set_glue": true, "auto_renew": false}}, {"type": "namecheap", "secret_lines": 1, "secret_what": "API key", "fields": [{"option": "user", "name": "user", "setting": "api_user", "about": "the login at the registrar"}, {"option": "client-ip", "name": "client_ip", "setting": "client_ip", "about": "the IPv4 address the registrar has whitelisted"}], "capabilities": {"verify": true, "purchase": false, "set_glue": true}}]}',
    },
    {
        id => 'registrars', title => 'List the registrar accounts', method => 'GET', path => '/admin/registrars', who => 'admin',
        summary => 'Every registrar account of the realm: its type, the domains nodes that hold it, what it can do, its spend cap and what it spent, who may buy there, whether it is the default for buying, its last check. Never a key.',
        description => 'The accounts live on the domains nodes (features.registrar.providers and a root-only key file each); this answer is from their facts, written every minute, and from the realm\'s rules (identity 027). '
                     . '`default` is the default registrar for buying (the realm\'s choice, `default_from` realm, else the only account that registers by API, `only`; null when neither). Each item: `name`, `type`, `known` (a domains node holds it; false for a rule set for an account no node holds), `nodes`, `holder` (the domains vip holder, the node that writes to the registrar), `settings` (only those that are no secret: api_user, client_ip, sandbox, username, state_file, endpoint), `key_file` (the key file is there), `problems` (the config\'s), `capabilities` (as registrar-types), `can_buy`, `default`, '
                     . '`cap` {`max_usd`, `days`, `unlimited`, `on`, `from` (registrar: its own; realm or config: the default registrar\'s older guard, domains-buy-settings; default: $0.01 a day, off), `spent_usd` and `left_usd` in the window, `words`}, `allow` and `deny` ("all", "none" or a list of addresses and ids; the defaults allow "none", deny "all"), `rules_from`, `verified` (the last check: `at`, `ok`, `words`, `node`).',
        response => '{"default": "pb", "default_from": "only", "stored": true, "items": [{"name": "pb", "type": "porkbun", "known": true, "nodes": ["dom1", "dom2"], "holder": "dom1", "settings": {}, "key_file": true, "problems": [], "capabilities": {"verify": true, "list": true, "info": true, "nameservers": true, "set_nameservers": true, "glue": true, "set_glue": true, "contacts": true, "set_contacts": true, "search": true, "purchase": true, "tld_rules": true, "auto_renew": false, "renew": false, "transfer": false}, "can_buy": true, "default": true, "cap": {"max_usd": "25.00", "days": 1, "unlimited": false, "on": true, "from": "registrar", "spent_usd": "12.52", "left_usd": "12.48", "words": "$25.00 in any day", "updated_at": "2026-12-30T10:00:00Z", "updated_by": "admin@example.com"}, "allow": "none", "deny": "all", "rules_from": {"allow": "default", "deny": "default"}, "verified": {"at": "2026-12-30T10:01:00Z", "ok": true, "words": "ok (3 domains)", "node": "dom1"}}], "types": ["fake", "namecheap", "porkbun"]}',
        notes => [ 'A new account shows within a minute of its node writing it (the facts). Before identity 027 the rules are the defaults and nothing can be set (`stored` false).' ],
    },
    {
        id => 'registrar-add', title => 'Set up a registrar account', method => 'POST', path => '/admin/registrars', who => 'admin', status => 202, mcp => 0,
        mcp_why => 'it carries a registrar\'s API key, which never goes through an AI client: hearth-cli asks for the key at its prompt',
        summary => 'Add a registrar account: its type, its settings, its key -- written by the node that holds the domains vip, then checked once.',
        description => 'Queued as the fleet request `domains.registrar-add` for the domains vip holder (the API holds no registrar key and asks no node directly). The key travels SEALED in the request (AES-256-GCM under the realm\'s login secret, bound to the account\'s name and the request): the node opens it, writes it into a root-only key file (0600), adds the account to features.registrar.providers, checks it with one cheap call and records the check (registrar-request shows the result; registrars shows the account within a minute). The sealed copy is removed from the queue the minute the request has run (or failed, or expired). '
                     . 'What a type takes is registrar-types\': `type`, then its `fields` (namecheap: `user` and `client_ip`, `sandbox`, `username`; porkbun: nothing but the key; fake: `state_file`), and `key` -- its lines joined by a newline (porkbun: the API key, then the secret API key) -- or `key` and `secret` for a two-line key. The key is never answered, logged or audited. '
                     . 'A new account has the default rules: the cap $0.01 a day (buying there is off) and nobody but the administrators may buy there. When the default registrar was the only account that buys by API, it is made the realm\'s explicit choice first, so a second such account never turns buying off at the first. The other domains nodes of a pool take the account with `sudo hearth export | sudo hearth import` (the answer says so). Audited (registrar.add-asked; registrar.added on the node).',
        params => [ { name => 'name', in => 'body', required => 1, about => 'The account\'s name in the realm: lower-case letters, digits and dashes (not types, default or requests).', example => 'pb' },
                    { name => 'type', in => 'body', required => 1, about => 'The driver: namecheap, porkbun or fake (registrar-types).', example => 'porkbun' },
                    { name => 'user', in => 'body', about => 'namecheap: the login at the registrar.', example => 'you' },
                    { name => 'client_ip', in => 'body', about => 'namecheap: the IPv4 address the registrar has whitelisted.', example => '203.0.113.5' },
                    { name => 'sandbox', in => 'body', about => 'namecheap: true for the registrar\'s sandbox API.', example => 'false' },
                    { name => 'username', in => 'body', about => 'namecheap: the account\'s user name where it differs from the login.', example => 'you' },
                    { name => 'state_file', in => 'body', about => 'fake (tests): the JSON file under /var/lib/hearth/ the test driver keeps its domains in.', example => '/var/lib/hearth/registrar-fake.json' },
                    { name => 'key', in => 'body', type => 'secret', about => 'The key, its lines joined by a newline (none for fake). Asked for at the prompt by hearth-cli, never an argument.', example => '...' },
                    { name => 'secret', in => 'body', type => 'secret', about => 'porkbun: the secret API key, when `key` holds the API key alone.', example => '...' } ],
        body => '{"name": "pb", "type": "porkbun", "key": "...", "secret": "..."}',
        response => '{"name": "pb", "type": "porkbun", "request_id": 71, "default_pinned": null, "said": "The registrar account pb (porkbun) is queued for the node that holds the domains vip (request 71): registrar-request shows what it said within a minute, registrars lists the account. Its rules are the defaults: the cap $0.01 a day (off), nobody but the administrators may buy there."}',
        notes => [ '400: a name that is taken (a domains node holds it) or reserved, an unknown type, a field the type does not take, a key with the wrong number of lines or (porkbun) not a pk1_/sk1_ pair -- nothing is queued. 503: no request queue, or no login secret on this API node to seal the key with.',
                   'The request is carried out only by the domains vip holder with the registrar feature enabled; it fails in words otherwise (registrar-request).' ],
    },
    {
        id => 'set-registrar-default', title => 'Set the default registrar for buying', method => 'PUT', path => '/admin/registrars/default', who => 'admin',
        summary => 'Which registrar account a purchase uses when none is named, and whose cap the domain purchase guard (domains-buy-settings) shows and sets.',
        description => '`name` an account a domains node holds, or `none`: no choice of the realm\'s, so the only account that registers by API is the default (when there is exactly one). Stored in the realm\'s settings (identity.settings domains_default_registrar); audited (`settings.changed`). ' . 'Besides the admin token this asks for a FRESH second factor in `code` (six digits from the authenticator app, ten from a mail sent for this session, or a recovery code), checked by Hearth::Identity::StepUp for the purpose registrars.settings and audited (step_up.confirmed, or second_factor.failed / step_up.refused with the reason). The values are checked before the code is looked at: a typo never spends a code.',
        params => [ { name => 'name', in => 'body', required => 1, about => 'The account, or none.', example => 'pb' }, { name => 'code', in => 'body', required => 1, type => 'code', about => 'A fresh second-factor code: the authenticator app\'s six digits (or a recovery code, or a code mailed for this session). Asked for at the prompt by hearth-cli.', example => '123456' } ],
        body => '{"name": "pb", "code": "123456"}',
        response => '{"default": "pb", "default_from": "realm", "said": "The default registrar for buying is pb."}',
        notes => [ '400: an account no domains node holds. 503: before identity 019.', 'No code: 400. No second factor enrolled, a wrong code, a code used already, an expired mailed code: 403 with the reason in words; too many wrong codes in ten minutes: 429. `sudo hearth domains registrars ...` on a domains node stays root\'s, with no code.' ],
    },
    {
        id => 'registrar-request', title => 'Show a registrar request', method => 'GET', path => '/admin/registrars/requests/:request_id', who => 'admin',
        summary => 'What became of a registrar-add or registrar-verify: its state and the node\'s words.',
        description => '`state` (queued, running, done, failed, cancelled), `kind` (domains.registrar-add or domains.registrar-verify), `name` (the account), `result` (the node\'s words, one line each: the account added, the check, what it can and cannot do), `ok` (done), `said`.',
        params => [ { name => 'request_id', in => 'path', required => 1, about => 'The request_id registrar-add or registrar-verify answered.', example => '71' } ],
        response => '{"request_id": 71, "kind": "domains.registrar-add", "name": "pb", "state": "done", "ok": true, "result": ["pb: registrar account added on dom1 (porkbun); its key in /etc/hearth/secrets/registrar-pb.key (root, 0600); config /etc/hearth/config.d/registrar.yml", "pb: ok (3 domains)", "pb can: verify, list, info, nameservers, set_nameservers, glue, set_glue, contacts, set_contacts, search, purchase, tld_rules", "pb cannot: auto_renew, renew, transfer"], "said": "Done."}',
        notes => [ 'A request of another kind answers 404.' ],
    },
    {
        id => 'registrar', title => 'Show a registrar account', method => 'GET', path => '/admin/registrars/:name', who => 'admin',
        summary => 'One registrar account as registrars lists it, with the recent purchases made there. Never a key.',
        description => 'The item registrars answers for the account, and `purchases`: the last orders at it (state sent, ordered or failed, the price, the order id, when). An account no domains node holds answers with `known` false when the realm has a rule for it.',
        params => [ { name => 'name', in => 'path', required => 1, about => 'The account\'s name.', example => 'pb' } ],
        response => '{"name": "pb", "type": "porkbun", "known": true, "default": true, "can_buy": true, "cap": {"max_usd": "25.00", "days": 1, "on": true, "from": "registrar", "spent_usd": "12.52", "left_usd": "12.48"}, "allow": "none", "deny": "all", "purchases": [{"domain": "example.org", "price": "12.52", "state": "ordered", "order_id": "1234", "sent_at": "2026-12-30 04:05:00+00"}]}',
        notes => [ '404: no domains node holds it and the realm has no rule for it.' ],
    },
    {
        id => 'registrar-verify', title => 'Check a registrar account', method => 'POST', path => '/admin/registrars/:name/verify', who => 'admin', status => 202,
        summary => 'Prove the account\'s credentials with one cheap call at the registrar and say what it can do -- on the node that holds it.',
        description => 'Queued as the fleet request `domains.registrar-verify` for the domains vip holder: one read at the registrar (Namecheap: the domain list; Porkbun: ping and the list; the fake: its file), never a write. The result -- ok or the registrar\'s words, and the capabilities -- is in registrar-request within a minute and recorded (registrars\' `verified`).',
        params => [ { name => 'name', in => 'path', required => 1, about => 'The account\'s name.', example => 'pb' } ],
        response => '{"name": "pb", "request_id": 72, "capabilities": {"verify": true, "purchase": true, "set_glue": true, "auto_renew": false}, "said": "A check of pb is queued for the node that holds it (request 72): registrar-request shows its words within a minute."}',
        notes => [ '404: no domains node holds the account. 503: no request queue.' ],
    },
    {
        id => 'set-registrar-cap', title => 'Set a registrar account\'s spend cap', method => 'PUT', path => '/admin/registrars/:name/cap', who => 'admin',
        summary => 'What may be spent at the account in any window of days (0 = no limit), or back to the default ($0.01 a day: buying there is off).',
        description => '`max_usd`: dollars, 0 to 100000 with at most two decimals; 0 means no limit; `default` (or null) unsets it -- the account then has the default cap, $0.01 a day, so nothing can be bought there; the default registrar\'s unset cap is the realm\'s older guard (domains-buy-settings: its max_usd a day, 0 = off). `days`: the window, 1 to 3650, or default (1). '
                     . 'A purchase there is refused when its price and the window\'s orders at the account (sent or ordered) would pass the cap. Stored in the realm\'s rules (identity 027); audited (`settings.changed`, name registrar_cap, from and to in words). The answer is the cap as registrars shows it, with `said`. ' . 'Besides the admin token this asks for a FRESH second factor in `code` (six digits from the authenticator app, ten from a mail sent for this session, or a recovery code), checked by Hearth::Identity::StepUp for the purpose registrars.settings and audited (step_up.confirmed, or second_factor.failed / step_up.refused with the reason). The values are checked before the code is looked at: a typo never spends a code.',
        params => [ { name => 'name', in => 'path', required => 1, about => 'The account\'s name.', example => 'pb' },
                    { name => 'max_usd', in => 'body', about => 'Dollars in the window (0 = no limit), or default.', example => '25' },
                    { name => 'days', in => 'body', about => 'The window in days (1 to 3650), or default.', example => '1' }, { name => 'code', in => 'body', required => 1, type => 'code', about => 'A fresh second-factor code: the authenticator app\'s six digits (or a recovery code, or a code mailed for this session). Asked for at the prompt by hearth-cli.', example => '123456' } ],
        body => '{"max_usd": "25", "days": 1, "code": "123456"}',
        response => '{"name": "pb", "cap": {"max_usd": "25.00", "days": 1, "unlimited": false, "on": true, "from": "registrar", "spent_usd": "0.00", "left_usd": "25.00", "words": "$25.00 in any day"}, "said": "The cap of pb: $25.00 in any day."}',
        notes => [ 'Neither field, or a value out of bounds: 400 with the sentence. Before identity 027: 503.', 'No code: 400. No second factor enrolled, a wrong code, a code used already, an expired mailed code: 403 with the reason in words; too many wrong codes in ten minutes: 429. `sudo hearth domains registrars ...` on a domains node stays root\'s, with no code.' ],
    },
    {
        id => 'set-registrar-allow', title => 'Set who may buy at a registrar account', method => 'PUT', path => '/admin/registrars/:name/allow', who => 'admin',
        summary => 'Who besides the administrators may buy at the account: all, none, or a list of addresses and account ids (default: none).',
        description => '`who`: "all", "none", "default" (back to none), or one or more addresses and account ids (a list, or words split on commas and spaces). The deny rule wins over this one: with the default deny "all", nobody but the administrators buys there until deny is none or a list (set-registrar-deny). Stored in the realm\'s rules (identity 027), read by every purchase for an account (Hearth::Domains::Policy::may_purchase); audited (`settings.changed`, name registrar_allow). ' . 'Besides the admin token this asks for a FRESH second factor in `code` (six digits from the authenticator app, ten from a mail sent for this session, or a recovery code), checked by Hearth::Identity::StepUp for the purpose registrars.settings and audited (step_up.confirmed, or second_factor.failed / step_up.refused with the reason). The values are checked before the code is looked at: a typo never spends a code.',
        params => [ { name => 'name', in => 'path', required => 1, about => 'The account\'s name.', example => 'pb' },
                    { name => 'who', in => 'body', required => 1, about => 'all, none, default, or one or more addresses and account ids.', example => 'ann@example.com' }, { name => 'code', in => 'body', required => 1, type => 'code', about => 'A fresh second-factor code: the authenticator app\'s six digits (or a recovery code, or a code mailed for this session). Asked for at the prompt by hearth-cli.', example => '123456' } ],
        body => '{"who": ["ann@example.com", 12], "code": "123456"}',
        response => '{"name": "pb", "allow": ["12", "ann@example.com"], "deny": "all", "rules_from": {"allow": "set", "deny": "default"}, "said": "pb: allow 12, ann@example.com; deny all (the default) -- deny wins: nobody but the administrators buys there yet."}',
        notes => [ 'An entry that is neither an address nor an id, or all/none inside a list: 400. Before identity 027: 503.', 'No code: 400. No second factor enrolled, a wrong code, a code used already, an expired mailed code: 403 with the reason in words; too many wrong codes in ten minutes: 429. `sudo hearth domains registrars ...` on a domains node stays root\'s, with no code.' ],
    },
    {
        id => 'set-registrar-deny', title => 'Set who may not buy at a registrar account', method => 'PUT', path => '/admin/registrars/:name/deny', who => 'admin',
        summary => 'Who may not buy at the account whatever the allow rule says: all (the default), none, or a list of addresses and account ids. Administrators always may.',
        description => '`who`: "all", "none", "default" (back to all), or one or more addresses and account ids. Deny wins over allow. Stored in the realm\'s rules (identity 027); audited (`settings.changed`, name registrar_deny). ' . 'Besides the admin token this asks for a FRESH second factor in `code` (six digits from the authenticator app, ten from a mail sent for this session, or a recovery code), checked by Hearth::Identity::StepUp for the purpose registrars.settings and audited (step_up.confirmed, or second_factor.failed / step_up.refused with the reason). The values are checked before the code is looked at: a typo never spends a code.',
        params => [ { name => 'name', in => 'path', required => 1, about => 'The account\'s name.', example => 'pb' },
                    { name => 'who', in => 'body', required => 1, about => 'all, none, default, or one or more addresses and account ids.', example => 'none' }, { name => 'code', in => 'body', required => 1, type => 'code', about => 'A fresh second-factor code: the authenticator app\'s six digits (or a recovery code, or a code mailed for this session). Asked for at the prompt by hearth-cli.', example => '123456' } ],
        body => '{"who": "none", "code": "123456"}',
        response => '{"name": "pb", "allow": ["ann@example.com"], "deny": "none", "rules_from": {"allow": "set", "deny": "set"}, "said": "pb: allow ann@example.com; deny none."}',
        notes => [ 'As set-registrar-allow.', 'No code: 400. No second factor enrolled, a wrong code, a code used already, an expired mailed code: 403 with the reason in words; too many wrong codes in ten minutes: 429. `sudo hearth domains registrars ...` on a domains node stays root\'s, with no code.' ],
    },
# ---- the OAuth clients: the apps that registered themselves (docs/api.md "Apps and AI clients") --------------------
    {
        id => 'oauth-clients', title => 'List the OAuth clients', method => 'GET', path => '/admin/oauth-clients', who => 'admin',
        summary => 'The apps and AI clients registered with the login service (OAuth 2.1, RFC 7591): each with how many accounts allowed it.',
        description => 'Every client of kind `app` -- the ones that registered themselves at `POST https://login.<base_domain>/oauth/register`, or that an operator registered as one -- '
                     . 'with its redirect URIs, the scopes it may ask for, who registered it (the client address), when, when a token of its last opened a door, how many accounts '
                     . 'allowed it (`accounts`) and how many of its tokens are live. The realm\'s own clients (Roundcube, the API\'s, the search daemon\'s) are not apps and are not listed.',
        response => '{"items": [{"client_id": "app_k3m9x2q7w1v5n8b4c6z0a2s4", "name": "Claude", "public": true, "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"], "client_uri": "https://claude.ai", "scope": "read write offline_access", "registered_by": "203.0.113.9", "created_at": "2026-12-25T15:00:00Z", "last_used_at": "2026-12-25T15:20:00Z", "accounts": 1, "tokens": 2}], "total": 1}',
        notes => [ 'Whether apps may register themselves is `features.login.oauth.registration` (on unless switched off); the metadata document names no registration endpoint when it is off.' ],
    },
    {
        id => 'delete-oauth-client', title => 'Remove an OAuth client', method => 'DELETE', path => '/admin/oauth-clients/:client_id', who => 'admin',
        summary => 'The app is gone from the realm: every account\'s consent to it and every token of its go with it.',
        description => 'For an app that should not be here -- a registration nobody recognises, a client that misbehaves. Each account that had allowed it is disconnected (audited `app.removed`). '
                     . 'Only a client of kind `app` can be removed; the realm\'s own clients are the features\' and answer 409.',
        params => [ { name => 'client_id', in => 'path', required => 1, about => 'The client id from oauth-clients.', example => 'app_k3m9x2q7w1v5n8b4c6z0a2s4' } ],
        response => '{"ok": true, "accounts_disconnected": 1}',
        notes => [ 'An unknown client id answers 404; one of the realm\'s own 409.' ],
    },
# ---- the realm's settings (identity 019; the admin page's Settings) -------------------------------------------------
    {
        id => 'second-factor-lifetime', title => 'Show the second factor\'s lifetime', method => 'GET', path => '/admin/settings/second-factor-lifetime', who => 'admin',
        summary => 'How long a step-up holds: the admin page\'s second factor and the admin token from admin-token, in minutes.',
        description => 'The realm\'s setting the admin page shows under Settings: `minutes` (60 unless an administrator changed it), `default`, the bounds `min` and `max`, '
                     . '`custom` (an administrator set it) with `updated_at` and `updated_by`. A sign-in that proved the second factor counts as a step-up for this long too.',
        response => '{"minutes": 60, "default": 60, "min": 5, "max": 1440, "custom": false, "updated_at": null, "updated_by": null}',
    },
    {
        id => 'set-second-factor-lifetime', title => 'Set the second factor\'s lifetime', method => 'PUT', path => '/admin/settings/second-factor-lifetime', who => 'admin',
        summary => 'Change how long a step-up holds, in minutes (5 to 1440), or back to the default (60).',
        description => 'What the Save button under Settings on the admin page does. The new lifetime applies to the step-ups after it -- the admin page\'s and the admin token\'s -- '
                     . 'and the ones made before keep their own expiry (the admin token you send this with included). Audited on your account (`settings.changed`, from and to).',
        params => [ { name => 'minutes', in => 'body', required => 0, about => 'A whole number of minutes, 5 to 1440.', example => '60' },
                    { name => 'default', in => 'body', required => 0, about => 'true: back to the default (minutes is then ignored).', example => 'false' } ],
        response => '{"minutes": 120, "default": 60, "min": 5, "max": 1440, "custom": true, "updated_at": "2026-12-28T10:00:00Z", "updated_by": "admin@example.com", "said": "A step-up now holds for 120 minutes."}',
        notes => [ 'Neither minutes nor default, or minutes out of bounds: 400 with the sentence. Before schema identity 019 is in the database: 503.' ],
    },
    {
        id => 'domains-buy-settings', title => 'Show the domain purchase guard', method => 'GET', path => '/admin/settings/domains-buy', who => 'admin',
        summary => 'The ceiling of one domain purchase in dollars (0: buying is off) and the orders allowed in any 24 hours: the realm\'s settings where an administrator set them, else the domains nodes\' config file.',
        description => 'What Settings on the admin page shows under "Buying domains" and what domains-buy\'s guard uses: `max_usd` (dollars as a string, "0.00" = off) and `per_day`, `on` (max_usd above 0), `from` per number (`realm`: an administrator set it here; `config`: features.domains.buy in the config file), '
                     . '`config` (the config file\'s numbers, as the domains nodes report them in their facts), `custom`, `updated_at`, `updated_by`, `stored` (false before identity 019: nothing can be set yet). The node that buys reads the realm\'s settings first and its own config file only for a number the realm has not set.',
        response => '{"max_usd": "25.00", "per_day": 1, "on": true, "from": {"max_usd": "realm", "per_day": "config"}, "config": {"max_usd": "0.00", "per_day": 1}, "custom": true, "updated_at": "2026-12-29T10:00:00Z", "updated_by": "admin@example.com", "stored": true, "max_usd_max": 100000, "per_day_max": 1000}',
    },
    {
        id => 'set-domains-buy-settings', title => 'Set the domain purchase guard', method => 'PUT', path => '/admin/settings/domains-buy', who => 'admin',
        summary => 'Change the ceiling of one domain purchase (dollars; 0 turns buying off) and the orders allowed in any 24 hours, or put either back to the config file\'s.',
        description => 'What the Save button under Settings -> Buying domains does. `max_usd`: dollars, 0 to 100000 with at most two decimals (0 = buying is off); `per_day`: 0 to 1000. A field left out stays as it is; `default` (the word) or null puts that number back to the domains nodes\' config file (features.domains.buy). '
                     . 'Stored in the realm\'s settings (identity.settings), read by the node that buys before its config file. Every change is audited on your account (`settings.changed`, name domains_buy_max_usd or domains_buy_per_day, from and to). The answer is domains-buy-settings\' after the change, with `said`. '
                     . 'Money: besides the admin token this asks for a FRESH second factor in `code` (six digits from the authenticator app, ten from a mail sent for this session, or a recovery code), checked by Hearth::Identity::StepUp for the purpose domains.buy-settings and audited (step_up.confirmed, or second_factor.failed / step_up.refused with the reason). A code the step-up used already does not count again.',
        params => [ { name => 'max_usd', in => 'body', about => 'The ceiling of one order in dollars (0 = off), or default.', example => '25' },
                    { name => 'per_day', in => 'body', about => 'Orders in any 24 hours, or default.', example => '1' },
                    { name => 'code', in => 'body', required => 1, type => 'code', about => 'A fresh second-factor code: the authenticator app\'s six digits (or a recovery code, or a code mailed for this session). Asked for at the prompt by hearth-cli.', example => '123456' } ],
        body => '{"max_usd": "25", "per_day": 1, "code": "123456"}',
        response => '{"max_usd": "25.00", "per_day": 1, "on": true, "from": {"max_usd": "realm", "per_day": "realm"}, "config": {"max_usd": "0.00", "per_day": 1}, "custom": true, "updated_at": "2026-12-29T10:00:00Z", "updated_by": "admin@example.com", "stored": true, "max_usd_max": 100000, "per_day_max": 1000, "said": "Buying is on: at most $25.00 an order, 1 order in any 24 hours."}',
        notes => [ 'Neither field, or a value out of bounds: 400 with the sentence. Before identity 019 is in the database: 503.',
                   'No code: 400. No second factor enrolled, a wrong code, a code used already, an expired mailed code: 403 with the reason in words; too many wrong codes in ten minutes: 429 (the same count as the sign-in\'s). `sudo hearth domains buy-settings` on a domains node stays root\'s, with no code.' ],
    },
# ---- leasing domains, the administrator's side (docs/domains.md "Leasing domains") --------------------------------------------
    {
        id => 'admin-domain-offers', title => 'List every lease offer', method => 'GET', path => '/admin/domain-offers', who => 'admin',
        summary => 'Every offer of a lease between accounts, and the realm\'s own offers of domains leased to nobody, newest first (the last 1000).',
        description => 'The rows domains-offers shows each account, for every account: `from` (null with `from_realm` true: an administrator\'s offer, admin-domain-give), `to`, `state`, `note`, the times, and the `lease` handed on.',
        params => [ { name => 'state', in => 'query', about => 'One state: open, accepted, declined, withdrawn, expired, void.', example => 'open' },
                    { name => 'domain', in => 'query', about => 'One domain\'s offers.', example => 'example.org' } ],
        response => '{"items": [{"offer_id": 4, "domain": "example.org", "from": "ann@example.com", "from_realm": false, "to": "bob@example.com", "state": "open", "note": "", "created_at": "2026-12-30T10:00:00Z", "expires_at": "2027-01-13T10:00:00Z", "ended_at": null, "lease": {"carried": true, "expires_at": "2027-12-30T10:00:00Z", "days_left": 365, "term_years": 1}}], "total": 1}',
    },
    {
        id => 'admin-domain-requests', title => 'List every lease request', method => 'GET', path => '/admin/domain-requests', who => 'admin',
        summary => 'Every request of an account for a lease, newest first (the last 1000): the ones to holders and the ones to the administrators.',
        description => '`to` is the holder\'s address, or "the administrators" for a domain leased to nobody -- those are answered with admin-domain-request-answer (`lease.term_years`: the term asked for).',
        params => [ { name => 'state', in => 'query', about => 'One state: open, approved, declined, withdrawn, expired, void.', example => 'open' },
                    { name => 'domain', in => 'query', about => 'One domain\'s requests.', example => 'example.org' } ],
        response => '{"items": [{"request_id": 9, "domain": "example.org", "from": "bob@example.com", "to": "the administrators", "state": "open", "message": "", "created_at": "2026-12-30T10:00:00Z", "expires_at": "2027-01-13T10:00:00Z", "ended_at": null, "lease": {"carried": false, "term_years": 1}}], "total": 1}',
    },
    {
        id => 'admin-domain-give', title => 'Offer a lease of a domain leased to nobody', method => 'POST', path => '/admin/managed-domains/#domain/offer', who => 'admin', status => 201,
        summary => 'Offer an account a lease of a domain of the realm that is leased to nobody, for a term (1 year unless asked): it begins when they accept (domains-offer-accept). The offer runs 14 days.',
        description => 'The realm\'s offer (`from_realm`): mailed to the account, listed in its domains-offers. The realm stays the registrant; the account leases the domain\'s mail. A domain leased to an account is its holder\'s to offer on (domain-assign moves it without asking; admin-domain-revoke ends the lease). Audited (domain.offered, from the realm).',
        params => [ { name => 'domain', in => 'path', required => 1, about => 'The domain.', example => 'example.org' },
                    { name => 'to', in => 'body', required => 1, about => 'The address of the account.', example => 'ann@example.com' },
                    { name => 'years', in => 'body', about => 'The term in whole years, 1 to lease_max_years (1 when left out).', example => '1' },
                    { name => 'note', in => 'body', about => 'A line for them (500 characters at most).', example => 'for the shop' } ],
        body => '{"to": "ann@example.com", "years": 1, "note": "for the shop"}',
        response => '{"offer_id": 5, "domain": "example.org", "from": null, "from_realm": true, "to": "ann@example.com", "state": "open", "note": "for the shop", "created_at": "2026-12-30T10:00:00Z", "expires_at": "2027-01-13T10:00:00Z", "ended_at": null, "lease": {"carried": false, "term_years": 1}, "said": "A lease of example.org for 1 year is offered to ann@example.com until 2027-01-13T10:00:00Z.", "mailed": ["ann@example.com"]}',
    },
    {
        id => 'admin-domain-revoke', title => 'End an account\'s lease of a domain', method => 'POST', path => '/admin/managed-domains/#domain/revoke', who => 'admin',
        summary => 'End the lease an account holds: the domain is leased to nobody from now on (mail to it refused) and the account is told. For a domain leased to nobody: withdraw the realm\'s open offer of it.',
        description => 'Type the domain\'s name again in `confirm`. The same step as domain-assign with owner none, and also: the holder\'s own address rows at the domain go, the lease ends (`revoked`), an open offer of it is void, the holder is mailed (with `reason` when given). The realm\'s registration is untouched. Audited (domain.revoked).',
        params => [ { name => 'domain', in => 'path', required => 1, about => 'The domain.', example => 'example.org' },
                    { name => 'confirm', in => 'body', required => 1, about => 'The domain\'s name, typed again.', example => 'example.org' },
                    { name => 'reason', in => 'body', about => 'A line for the account (500 characters at most).', example => 'the lease was for the trial' } ],
        body => '{"confirm": "example.org", "reason": "the lease was for the trial"}',
        response => '{"domain": "example.org", "from": "ann@example.com", "said": "ann@example.com no longer leases example.org: it has no holder now, and mail to addresses at it is refused.", "aliases_removed": 0, "mailed": ["ann@example.com"]}',
    },
    {
        id => 'admin-domain-request-answer', title => 'Answer a request for a domain leased to nobody', method => 'POST', path => '/admin/domain-requests/:request_id', who => 'admin',
        summary => 'Approve (a new lease of the term asked for begins at once) or decline a request for a domain leased to nobody.',
        description => 'Only a request for a domain leased to nobody (`to`: "the administrators"); one with a holder is the holder\'s to answer. Approving moves the holder and the catch-all to the asker, begins a lease of the `term_years` the asker asked for (`how` admin) and mails them; declining mails them too. Audited.',
        params => [ { name => 'request_id', in => 'path', required => 1, about => 'The request\'s id (admin-domain-requests).', example => '9' },
                    { name => 'answer', in => 'body', required => 1, about => 'approve or decline.', example => 'approve' } ],
        body => '{"answer": "approve"}',
        response => '{"request_id": 9, "domain": "example.org", "state": "approved", "holder": "bob@example.com", "lease": {"how": "admin", "leased_at": "2026-12-30T10:00:00Z", "term_years": 1, "expires_at": "2027-12-30T10:00:00Z", "state": "active", "grace_until": "2028-01-13T10:00:00Z", "days_left": 365, "renewed_at": null, "price_cents": 0}, "said": "bob@example.com leases example.org now, until 2027-12-30.", "mailed": ["bob@example.com"]}',
        notes => [ 'A request that is no longer open, or a domain leased to an account now: 409.' ],
    },
    {
        id => 'domains-account-settings', title => 'Show the settings of leases for accounts', method => 'GET', path => '/admin/settings/domains-account', who => 'admin',
        summary => 'Whether the realm leases its domains leased to nobody from a pool, how many an account may lease, and how long offers and requests run.',
        description => '`pool`: `none` (the default: nothing is leased from a pool; requests for a domain leased to nobody go to the administrators) or `unassigned` (every domain leased to nobody may be leased by any account in good standing); `max_leases` (3): how many domains an account may lease; `max_open_requests` (5); `max_new_per_day` (10): the requests and offers one account may make in any 24 hours (each mails someone); `offer_days` (14); `request_days` (14) -- also how long after a withdrawal or a decline the same request (or offer to the same account) waits. '
                     . 'The realm\'s settings (identity.settings) over features.domains.accounts.<name> in the config over the defaults; `custom` names the ones set here. The term, the grace and the reminder are domains-lease-settings.',
        response => '{"pool": "none", "max_leases": 3, "max_open_requests": 5, "max_new_per_day": 10, "offer_days": 14, "request_days": 14, "custom": [], "updated_at": null, "updated_by": null}',
    },
    {
        id => 'set-domains-account-settings', title => 'Set the settings of leases for accounts', method => 'PUT', path => '/admin/settings/domains-account', who => 'admin',
        summary => 'Change any of pool, max_leases, max_open_requests, max_new_per_day, offer_days, request_days -- or put one back to its default.',
        description => 'A field left out stays as it is; `default` (the word) or null puts it back. `pool` is none or unassigned; the numbers are whole: offer_days and request_days 1 to 365, max_open_requests 0 to 100, max_new_per_day 0 to 1000, max_leases 0 to 1000. An offer or request already made keeps its time. Audited (domains.account-settings).',
        params => [ { name => 'pool', in => 'body', about => 'none or unassigned (or default).', example => 'unassigned' },
                    { name => 'max_leases', in => 'body', about => 'Domains an account may lease (or default).', example => '3' },
                    { name => 'max_open_requests', in => 'body', about => 'Open requests an account may have (or default).', example => '5' },
                    { name => 'max_new_per_day', in => 'body', about => 'Requests and offers an account may make in any 24 hours (or default).', example => '10' },
                    { name => 'offer_days', in => 'body', about => 'How long an offer runs (or default).', example => '14' },
                    { name => 'request_days', in => 'body', about => 'How long a request runs (or default).', example => '14' } ],
        body => '{"pool": "unassigned"}',
        response => '{"pool": "unassigned", "max_leases": 3, "max_open_requests": 5, "max_new_per_day": 10, "offer_days": 14, "request_days": 14, "custom": ["pool"], "updated_at": "2026-12-30T10:00:00Z", "updated_by": "admin@example.com", "said": "Set: pool unassigned."}',
    },
    {
        id => 'domains-lease-settings', title => 'Show the lease terms', method => 'GET', path => '/admin/settings/domains-lease', who => 'admin',
        summary => 'The longest term a lease may run ahead (lease_max_years, 10), the grace after its end (lease_grace_days, 14) and the reminder before it (lease_reminder_days, 30; 0 = none).',
        description => 'A lease runs whole years, 1 to `lease_max_years` (also the furthest ahead of today a renewal may reach; a registrar registers for 10 years at most). After its end it is held for the account `lease_grace_days` (renewable meanwhile), then goes back to the realm with mail refused. `lease_reminder_days` before the end the account is mailed once. '
                     . 'The ends are kept by `hearth fleet requests run` on the domains vip holder once a minute (no timer of its own) and by every API call that reads a lease. The realm\'s settings over features.domains.accounts.<name> over the defaults.',
        response => '{"lease_max_years": 10, "lease_grace_days": 14, "lease_reminder_days": 30, "custom": [], "updated_at": null, "updated_by": null}',
    },
    {
        id => 'set-domains-lease-settings', title => 'Set the lease terms', method => 'PUT', path => '/admin/settings/domains-lease', who => 'admin',
        summary => 'Change lease_max_years (1 to 10), lease_grace_days (0 to 365) or lease_reminder_days (0 to 365; 0 = no reminder) -- or put one back to its default.',
        description => 'A field left out stays as it is; `default` (the word) or null puts it back. A lease already running keeps its end; the grace and the reminder apply to every lease from the next sweep. Audited (domains.lease-settings).',
        params => [ { name => 'lease_max_years', in => 'body', about => 'The longest term, and how far ahead a renewal may reach (or default).', example => '10' },
                    { name => 'lease_grace_days', in => 'body', about => 'Days a lease is held after its end (or default).', example => '14' },
                    { name => 'lease_reminder_days', in => 'body', about => 'Days before the end the reminder goes; 0 = none (or default).', example => '30' } ],
        body => '{"lease_grace_days": 30}',
        response => '{"lease_max_years": 10, "lease_grace_days": 30, "lease_reminder_days": 30, "custom": ["lease_grace_days"], "updated_at": "2026-12-30T10:00:00Z", "updated_by": "admin@example.com", "said": "Set: lease_grace_days 30."}',
    },
    {
        id => 'security-settings', title => 'Show the sign-in security settings', method => 'GET', path => '/admin/settings/security', who => 'admin',
        summary => 'The realm\'s sign-in security: the throttle\'s two counts and windows, what a forgot-password reset revokes, the password change\'s default, the password rules, and whether session ids are stored hashed.',
        description => 'What Settings -> Sign-in security on the admin page shows (docs/login.md "Sign-in security settings"). '
                     . '`client_failures` in `client_minutes` (10 in 15): failed sign-ins from one client address before it is refused; `account_failures` in `account_minutes` (50 in 15): for one account from every client -- the sign-in page, the API\'s sign-in and HTTP Basic (calendar and contacts sync, WebDAV) alike. '
                     . '`reset_revokes_tokens`, `reset_revokes_apps`, `reset_revokes_browsers` (all true): what a forgot-password reset takes besides every session. `revoke_all_default` (false): the account page\'s "Also disconnect apps ..." box ticked by default, and change-password\'s revoke_all when the body leaves it out. '
                     . '`weak_check` (true) and `min_length` (10): the password rules at every door where a password is chosen. `session_ids_hashed`: read-only here, `sudo hearth account sessions hash` turns it on. '
                     . '`app_passwords_enforce` (off; second_factor, all): whose MAIN password IMAP, SMTP submission, CalDAV/CardDAV and WebDAV refuse so that only app passwords work there -- every account with a second factor, every account, or none but those that opt in; `app_passwords_grace_days` (14; 0 to 90): how long the main password still works there after the realm\'s requirement starts for an account (from the moment the setting is changed, or the account\'s factor is confirmed, whichever is later), each use mailing a notice (docs/login.md "App passwords"). '
                     . '`from` says per setting where it comes from (`realm`: set here; `config`: features.login.max_failures or max_failures_account in the config file; `default`), with `defaults`, `bounds` (min and max of the numbers), `custom`, `updated_at`, `updated_by`, `stored` (false before identity 019: nothing can be set yet).',
        response => '{"client_failures": 10, "client_minutes": 15, "account_failures": 50, "account_minutes": 15, "reset_revokes_tokens": true, "reset_revokes_apps": true, "reset_revokes_browsers": true, "revoke_all_default": false, "weak_check": true, "min_length": 10, "app_passwords_enforce": "off", "app_passwords_grace_days": 14, "session_ids_hashed": false, "from": {"client_failures": "default", "client_minutes": "default", "account_failures": "default", "account_minutes": "default", "reset_revokes_tokens": "default", "reset_revokes_apps": "default", "reset_revokes_browsers": "default", "revoke_all_default": "default", "weak_check": "default", "min_length": "default"}, "defaults": {"client_failures": 10, "client_minutes": 15, "account_failures": 50, "account_minutes": 15, "reset_revokes_tokens": true, "reset_revokes_apps": true, "reset_revokes_browsers": true, "revoke_all_default": false, "weak_check": true, "min_length": 10}, "bounds": {"client_failures": {"min": 3, "max": 1000}, "client_minutes": {"min": 3, "max": 1440}, "account_failures": {"min": 3, "max": 100000}, "account_minutes": {"min": 3, "max": 1440}, "min_length": {"min": 8, "max": 128}}, "custom": false, "updated_at": null, "updated_by": null, "stored": true}',
    },
    {
        id => 'set-security-settings', title => 'Set the sign-in security settings', method => 'PUT', path => '/admin/settings/security', who => 'admin',
        summary => 'Change one or more of the sign-in security settings, or put one back to its default; needs a fresh second-factor code.',
        description => 'What the Save button under Settings -> Sign-in security does. Give any of the fields security-settings shows (session_ids_hashed excepted); a field left out stays as it is; `default` (the word) or null puts one back to the config file\'s or the default. '
                     . 'Numbers: client_failures 3 to 1000, account_failures 3 to 100000 and never below client_failures, the windows 3 to 1440 minutes, min_length 8 to 128. The switches: true or false. '
                     . 'Stored in the realm\'s settings (identity.settings), read by every login and API node before the config file. Every change is audited on your account (`settings.changed`, the setting\'s name, from and to). The answer is security-settings\' after the change, with `said`. '
                     . 'Besides the admin token this asks for a FRESH second factor in `code` (six digits from the authenticator app, ten from a mail sent for this session, or a recovery code), checked by Hearth::Identity::StepUp for the purpose settings.security and audited. A code the step-up used already does not count again.',
        params => [ { name => 'client_failures', in => 'body', about => 'Failed sign-ins from one client address before it is refused (3 to 1000), or default.', example => '10' },
                    { name => 'client_minutes', in => 'body', about => 'Their window in minutes (3 to 1440), or default.', example => '15' },
                    { name => 'account_failures', in => 'body', about => 'Failed sign-ins for one account from every client (3 to 100000, not below client_failures), or default.', example => '50' },
                    { name => 'account_minutes', in => 'body', about => 'Their window in minutes (3 to 1440), or default.', example => '15' },
                    { name => 'reset_revokes_tokens', in => 'body', about => 'A forgot-password reset revokes personal API tokens: true or false, or default.', example => 'true' },
                    { name => 'reset_revokes_apps', in => 'body', about => 'A forgot-password reset disconnects apps: true or false, or default.', example => 'true' },
                    { name => 'reset_revokes_browsers', in => 'body', about => 'A forgot-password reset forgets trusted browsers: true or false, or default.', example => 'true' },
                    { name => 'revoke_all_default', in => 'body', about => 'The password change\'s "also disconnect" box ticked by default: true or false, or default.', example => 'false' },
                    { name => 'weak_check', in => 'body', about => 'Refuse easy passwords: true or false, or default.', example => 'true' },
                    { name => 'min_length', in => 'body', about => 'The shortest password a person may choose (8 to 128), or default.', example => '12' },
                    { name => 'app_passwords_enforce', in => 'body', about => 'Whose main password mail, calendar and file programs refuse (only app passwords work there): off (the default: nobody but the accounts that opt in), second_factor (every account with a second factor), all -- or default.', example => 'second_factor' },
                    { name => 'app_passwords_grace_days', in => 'body', about => 'Days the main password still works there after the requirement starts (0 to 90), or default.', example => '14' },
                    { name => 'code', in => 'body', required => 1, type => 'code', about => 'A fresh second-factor code: the authenticator app\'s six digits (or a recovery code, or a code mailed for this session). Asked for at the prompt by hearth-cli.', example => '123456' } ],
        body => '{"account_failures": 100, "min_length": 12, "code": "123456"}',
        response => '{"client_failures": 10, "client_minutes": 15, "account_failures": 100, "account_minutes": 15, "reset_revokes_tokens": true, "reset_revokes_apps": true, "reset_revokes_browsers": true, "revoke_all_default": false, "weak_check": true, "min_length": 12, "session_ids_hashed": false, "from": {"account_failures": "realm", "min_length": "realm"}, "custom": true, "updated_at": "2026-12-30T10:00:00Z", "updated_by": "admin@example.com", "stored": true, "said": "Saved: failed sign-ins per account 50 -> 100, the shortest password 10 -> 12."}',
        notes => [ 'No field, an unknown field, a value out of bounds, or an account limit below the client limit: 400 with the sentence, before any code is looked at. Before identity 019 is in the database: 503.',
                   'No code: 400. No second factor enrolled, a wrong code, a code used already, an expired mailed code: 403 with the reason in words; too many wrong codes in ten minutes: 429. `sudo hearth account security --set ...` on an identity node stays root\'s, with no code.' ],
    },
# ---- the lock (docs/login.md "Locking an account") --------------------------------------------------------------
    {
        id => 'admin-lock-account', title => 'Lock an account', method => 'POST', path => '/admin/accounts/#id/lock', who => 'admin',
        summary => 'Lock an account: everything signed in goes, nothing signs in or is sent until it is unlocked; mail still arrives. Not a suspension.',
        description => 'Unlike set-status suspended (no sign-in and no mail in or out), a lock keeps the mailbox taking mail. The person is told by mail, with how to ask to be unlocked. You cannot lock your own account here (lock-account does).',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' },
                    { name => 'why', in => 'body', required => 0, about => 'A few words (the mail says them).', example => 'a phone of theirs was stolen' } ],
        response => '{"account_id": 12, "email": "ann@example.com", "locked": true, "already": false, "revoked": {"sessions": 2, "tokens": 0, "apps": 1, "browsers": 1}, "said": "ann@example.com is locked."}',
    },
    {
        id => 'admin-unlock-account', title => 'Unlock an account', method => 'POST', path => '/admin/accounts/#id/unlock', who => 'admin',
        summary => 'Unlock a locked account (another administrator\'s too): it can sign in again, and is told by mail.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The account id, or its address.', example => '12' } ],
        response => '{"account_id": 12, "email": "ann@example.com", "unlocked": true, "already": false, "said": "ann@example.com is unlocked."}',
        notes => [ 'An account that is not locked answers 200 with `already` true.' ],
    },
    {
        id => 'admin-unlock-requests', title => 'List the unlock requests', method => 'GET', path => '/admin/unlock-requests', who => 'admin',
        summary => 'The requests of locked accounts to be let back in: the open ones, or all.',
        params => [ { name => 'state', in => 'query', about => 'open (the default) or all.', example => 'open' } ],
        response => '{"items": [{"id": 3, "account_id": 12, "email": "ann@example.com", "locked": true, "locked_at": "2026-12-30T10:00:00Z", "locked_why": null, "at": "2026-12-30T10:05:00Z", "via": "link", "client": "192.0.2.7", "note": "it was me", "state": "open", "answered_at": null, "answered_by": null, "answer_note": null, "admin": false}], "total": 1}',
    },
    {
        id => 'admin-unlock-request-answer', title => 'Answer an unlock request', method => 'POST', path => '/admin/unlock-requests/:id', who => 'admin',
        summary => 'Approve (the account is unlocked) or turn down (it stays locked) a request; the account is told by mail either way.',
        params => [ { name => 'id', in => 'path', required => 1, about => 'The request\'s id from admin-unlock-requests.', example => '3' },
                    { name => 'answer', in => 'body', required => 1, about => 'approve or deny.', example => 'approve' },
                    { name => 'note', in => 'body', required => 0, about => 'A few words, kept with the request.', example => 'checked by phone' } ],
        response => '{"id": 3, "account_id": 12, "email": "ann@example.com", "state": "approved", "said": "ann@example.com is unlocked."}',
        notes => [ 'No such request: 404. A request answered already: 409.' ],
    },
# ---- the activity ------------------------------------------------------------------------------------------------
    {
        id => 'admin-activity', title => 'Show the activity', method => 'GET', path => '/admin/activity', who => 'admin',
        summary => 'The identity audit log in words, newest first: everyone\'s, or one address\'s.',
        params => [ { name => 'q', in => 'query', about => 'One address: its events alone (failed sign-ins name the address they were for).', example => 'ann@example.com' },
                    { name => 'limit', in => 'query', about => 'How many, 50 by default, 500 at most.', example => '50' }, { name => 'before', in => 'query', about => 'Only rows older than this id.', example => '1200' } ],
        response => '{"items": [{"id": 1201, "at": "2026-12-23T10:40:12Z", "event": "account.disabled", "words": "suspended", "who": "bob@example.com", "client": "", "details": {}}], "total": 1, "next": null}',
    },
# ---- billing (docs/billing.md) -----------------------------------------------------------------------------------
    {
        id => 'billing-customers', title => 'List the billing customers', method => 'GET', path => '/admin/billing/customers', who => 'admin',
        summary => 'The accounts that are Stripe customers in this realm\'s billing mode: the customer id, live subscriptions, invoices, what they paid, a link to the customer in Stripe\'s dashboard.',
        params => [ { name => 'q', in => 'query', about => 'Part of an address, or a customer id.', example => 'ann' }, { name => 'limit', in => 'query', about => 'How many, 100 by default.', example => '100' } ],
        response => '{"items": [{"customer_id": 3, "account_id": 12, "account": "ann@example.com", "email": "ann@example.com", "stripe_customer_id": "cus_...", "mode": "test", "created_at": "2026-12-29T10:00:00Z", "live_subscriptions": 1, "invoices": 1, "paid_cents": 2000, "dashboard_url": "https://dashboard.stripe.com/test/customers/cus_..."}], "total": 1, "mode": "test"}',
        notes => [ 'A customer whose account was deleted stays (the records): `account` and `account_id` are null. A realm without billing answers 503.' ],
    },
);

# a record as a reader sees it: a copy, with what a record may leave out filled in the way Hearth::API::App's ability()
# fills it -- the scope from who and the method (admin: admin; signed-in: read for a GET, write otherwise; anyone: none),
# status 200, no parameters, no notes
sub complete ($r) {
    my %a = %$r;
    $a{scope} //= $a{who} eq 'admin' ? 'admin' : $a{who} eq 'signed-in' ? ($a{method} eq 'GET' ? 'read' : 'write') : undef;
    delete $a{scope} unless defined $a{scope};
    $a{status} //= 200; $a{params} //= []; $a{notes} //= [];
    return \%a;
}
sub auth    { return map { complete($_) } @AUTH }
sub account { return map { complete($_) } @ACCOUNT }
sub mail    { return map { complete($_) } @MAIL }
sub drive   { return map { complete($_) } @DRIVE }
sub notes   { return map { complete($_) } @NOTES }
sub calendar { return map { complete($_) } @CALENDAR }
sub contacts { return map { complete($_) } @CONTACTS }
sub search  { return map { complete($_) } @SEARCH }
sub billing { return map { complete($_) } @BILLING }
sub chat    { return map { complete($_) } @CHAT }
sub devices { return map { complete($_) } @DEVICES }
sub vault   { return map { complete($_) } @VAULT }
sub app_passwords { return map { complete($_) } @APP_PASSWORDS }
sub admin   { return map { complete($_) } @ADMIN }
sub all     { return (auth(), account(), mail(), drive(), notes(), calendar(), contacts(), search(), billing(), chat(), devices(), app_passwords(), vault(), admin()) }

# what an app's token (OAuth, kind app) may never do: the auth group but check-token, the recovery address (set-account), and
# what hands a leased domain away (remove, give, approve a request) -- Hearth::API::App refuses them, the reference says so
# (device-register too: an app names its device at the token exchange; here it could resurrect or claim another device --
# the review of 2026-12-31, S7. invite-send, invite-revoke and ai-consent-agree stay open to apps: the phone apps call them.)
use constant NOT_FOR_APPS_IDS => qw(set-account lock-account domains-remove domains-give domains-request-approve device-remove device-register app-password-create app-password-revoke app-password-rename app-passwords-require);
sub not_for_apps ($a) { return (($a->{path} // '') =~ m{^/auth(?:/|$)} && ($a->{id} // '') ne 'check-token') || (grep { $_ eq ($a->{id} // '') } NOT_FOR_APPS_IDS) ? 1 : 0 }
sub is_admin (@roles) { return (grep { ($_ // '') eq 'admin' } map { ref $_ eq 'ARRAY' ? @$_ : split /,/, ($_ // '') } @roles) ? 1 : 0 }
sub visible (@roles) { my $adm = is_admin(@roles); return grep { $adm || $_->{who} ne 'admin' } all() }

# the handler of an ability in the module that registers it: the sub named after the id (block-address -> block_address)
sub handler_of ($class, $id) {
    my $name = ($id // '') =~ tr/-/_/r;
    my $code = $class->can($name) or Carp::croak("$class has no handler $name for the ability '$id'");
    return $code;
}

# ---- the apt source hearth-cli installs from ------------------------------------------------------------------------

# features.api.apt_source when set, else the node's own line for the repository hearthd came from (undef when none can
# be told -- the page then says the administrator names it). %o: dir (the apt directory, /etc/apt), lists
# (/var/lib/apt/lists), for the tests.
sub apt_source ($cfg, %o) {
    my $f = ref $cfg eq 'HASH' && ref $cfg->{features}{api} eq 'HASH' ? $cfg->{features}{api} : {};
    return "$f->{apt_source}" =~ s/^\s+|\s+$//gr if defined $f->{apt_source} && !ref $f->{apt_source} && "$f->{apt_source}" =~ /\S/;
    return node_apt_source(%o);
}
sub apt_key_url ($cfg) {
    my $f = ref $cfg eq 'HASH' && ref $cfg->{features}{api} eq 'HASH' ? $cfg->{features}{api} : {};
    return (defined $f->{apt_key_url} && !ref $f->{apt_key_url} && "$f->{apt_key_url}" =~ m{^https?://\S+$}) ? "$f->{apt_key_url}" : undef;
}
# the keyring path a source line names (signed-by=...), or undef
sub apt_keyring_of ($line) { my ($k) = ($line // '') =~ /\bsigned-by=([^\s\],]+)/i; return $k }

# the sources this node has, as one-line entries: /etc/apt/sources.list, sources.list.d/*.list (one-line format) and
# *.sources (deb822; an inline key cannot be put on one line, so such a stanza is skipped). Each: { line, host, path,
# suites, components }. The distribution's own archives are told by their host.
my $OS_HOST = qr/(?:^|\.)(?:ubuntu|debian|canonical)\.(?:com|org|net)$/i;
sub node_apt_sources (%o) {
    my $dir = $o{dir} // $ENV{HEARTH_APT_DIR} // '/etc/apt';
    my @entries;
    my $one = sub ($line) {
        my ($opts, $uri, $suite, @comps) = $line =~ /^deb\s+(?:\[([^\]]*)\]\s+)?(\S+)\s+(\S+)\s*(.*)$/ ? ($1, $2, $3, split ' ', $4 // '') : return;
        my ($host, $path) = $uri =~ m{^[a-z][a-z0-9+.-]*://([^/\s]+)(/[^\s]*)?$} or return;
        push @entries, { line => "deb " . (defined $opts && length $opts ? "[$opts] " : '') . "$uri $suite" . (@comps ? ' ' . join(' ', @comps) : ''),
                         host => lc $host, path => ($path // '/') =~ s{/+$}{}r, suites => [$suite], components => \@comps };
    };
    for my $f (grep { -f } "$dir/sources.list", sort glob("$dir/sources.list.d/*.list")) {
        open my $fh, '<', $f or next;
        while (my $l = <$fh>) { $l =~ s/^\s+|\s+$//g; $one->($l) if $l =~ /^deb\s/ }
        close $fh;
    }
    for my $f (sort glob("$dir/sources.list.d/*.sources")) {
        open my $fh, '<', $f or next;
        my $text = do { local $/; <$fh> }; close $fh;
        for my $stanza (split /\n\s*\n/, $text) {
            my %h;
            for my $l (split /\n/, $stanza) { next if $l =~ /^\s*#/; if ($l =~ /^([A-Za-z-]+):\s*(.*)$/) { $h{lc $1} = $2 } }
            next unless ($h{types} // 'deb') =~ /\bdeb\b/ && defined $h{uris} && defined $h{suites};
            next if defined $h{'signed-by'} && $h{'signed-by'} !~ m{^/};     # an inline key: nothing a one-line entry can carry
            my $opts = defined $h{'signed-by'} ? "signed-by=$h{'signed-by'}" : '';
            for my $uri (split ' ', $h{uris}) { for my $suite (split ' ', $h{suites}) { $one->("deb " . ($opts ? "[$opts] " : '') . "$uri $suite " . ($h{components} // '')) } }
        }
    }
    return @entries;
}
# the apt list file of an entry, as apt names it (host and path with / as _, then the realm, component and architecture),
# holds "Package: hearthd" when the repository carries hearthd
sub entry_has_hearthd ($e, $lists) {
    my $stem = ($e->{host} . $e->{path}) =~ s{/}{_}gr;
    for my $suite (@{ $e->{suites} }) {
        for my $comp (@{ $e->{components} }) {
            for my $f (glob("$lists/${stem}_dists_${suite}_${comp}_binary-*_Packages")) {
                open my $fh, '<', $f or next;
                while (my $l = <$fh>) { if ($l eq "Package: hearthd\n") { close $fh; return 1 } }
                close $fh;
            }
        }
    }
    return 0;
}
sub node_apt_source (%o) {
    my $lists = $o{lists} // $ENV{HEARTH_APT_LISTS} // '/var/lib/apt/lists';
    my @third = grep { $_->{host} !~ $OS_HOST } node_apt_sources(%o);
    my ($with) = grep { entry_has_hearthd($_, $lists) } @third;
    my $e = $with // $third[0] or return undef;
    return $e->{line};
}

1;
