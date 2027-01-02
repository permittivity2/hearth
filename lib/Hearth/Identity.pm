package Hearth::Identity;
use v5.36;
use parent 'Hearth::Module';
use JSON::PP ();
use Hearth::Duration ();
use Hearth::Util qw(table errmsg);
use Hearth::DB::Client;
use Hearth::DB::Schema;
use Hearth::Identity::Store;
use Hearth::Identity::Admin ();
use Hearth::Identity::Invites ();
use Hearth::Identity::Standing ();
use Hearth::Identity::Credit ();
use Hearth::Identity::Password;
use Hearth::Mailer;
# ---- app connect ----
use Hearth::Login::Connect ();
# ---- end app connect ----

# Feature module `identity`: the realm's accounts, roles and sessions. No daemon
# yet -- the schema (schema/identity/*.sql, applied on enable) and the
# `hearth account` verbs. Every account-owned table cascades from
# identity.accounts, so deprovisioning is one delete and `check-schema` proves
# the rule holds for every module's tables (REWRITE-PLAN §K).

sub init ($self, %o) { $self->{connect} = $o{connect}; $self->{store} = $o{store}; $self->{mailer} = $o{mailer}; $self->{link_base} = $o{link_base} }   # tests inject

sub verbs ($self) {
    return (
        { name => 'list', args => '[--all|--archived]', summary => 'the active and disabled accounts; --archived the archived ones alone, --all everything, deprovisioned ones included', code => 'cmd_list', root => 1, read => 1 },
        { name => 'add', args => '<email> [--name <display name>] [--role <role>]... [--no-password]', summary => 'create an account; the password is read from stdin, never from the command line', code => 'cmd_add', root => 1 },
        { name => 'show', args => '<email>', summary => 'details, roles, and every table holding rows of this account', code => 'cmd_show', root => 1, read => 1 },
        { name => 'passwd', args => '<email>', summary => 'set a new password (read from stdin)', code => 'cmd_passwd', root => 1 },
        { name => 'invite', args => '<email> [--name <display name>] [--role <role>]... [--mail]', summary => 'an account without a password, and a one-time link (7 days) for them to set one: printed, or mailed to them with --mail', code => 'cmd_invite', root => 1 },
        { name => 'reset-link', args => '<email> [--mail]', summary => 'a one-time link (2 hours) to set a new password: printed, or mailed to the account with --mail', code => 'cmd_reset_link', root => 1 },
        { name => 'disable', args => '<email>', summary => 'suspend the account: no sign-in and no mail in or out, its sessions ended (the admin page\'s Suspend)', code => 'cmd_disable', root => 1 },
        { name => 'enable', args => '<email>', summary => 'unsuspend it', code => 'cmd_enable', root => 1 },
        # the lock (identity 030; Hearth::Identity::Lock, docs/login.md "Locking an account"): not a suspension -- mail still arrives
        { name => 'lock', args => '<email> [--why <words>]', summary => 'lock the account: everything signed in goes (sessions, tokens, apps, trusted browsers), nothing signs in or is sent until it is unlocked, mail to it still arrives; the person is told by mail', code => 'cmd_lock', root => 1 },
        { name => 'unlock', args => '<email>', summary => 'unlock it (the one way back for a locked administrator\'s account besides another administrator); the person is told by mail', code => 'cmd_unlock', root => 1 },
        { name => 'unlock-requests', args => '[--all]', summary => 'the requests of locked accounts to be unlocked: the open ones, --all every one', code => 'cmd_unlock_requests', root => 1, read => 1 },
        { name => 'unlock-requests', args => 'approve|deny <id> [--note <words>]', mcp_words => 'answer', summary => 'answer one: approve unlocks the account, deny leaves it locked; the account is told by mail either way', code => 'cmd_unlock_requests', root => 1 },
        { name => 'archive', args => '<email>', summary => 'set the account aside: locked out and its sessions ended like disable, everything it owns kept, out of the lists until restore (or deprovision)', code => 'cmd_archive', root => 1 },
        { name => 'restore', args => '<email>', summary => 'an archived (or disabled) account is active again', code => 'cmd_restore', root => 1 },
        { name => 'role', args => '<email> grant|revoke <role>', summary => 'change roles', code => 'cmd_role', root => 1 },
        { name => 'roles', summary => 'the roles that exist', code => 'cmd_roles', root => 1, read => 1 },
        { name => 'deprovision', args => '<email> [--purge] [--dry-run]', summary => 'soft-delete (status deleted, sessions and credentials gone); --purge deletes every row the account owns', code => 'cmd_deprovision', root => 1 },
        { name => 'sessions', args => 'purge|hash', summary => 'purge: delete expired sessions and spent or expired one-time links; hash: store session ids as hashes from now on and rewrite the plain ones (once every node runs this version)', code => 'cmd_sessions', root => 1 },
        # the realm's sign-in security (identity.settings; Hearth::Identity::Security, docs/login.md "Sign-in security settings")
        { name => 'security', summary => 'the realm\'s sign-in security: failed sign-ins per client address and per account and their windows, what a forgot-password reset revokes, the password change\'s default, the password rules, whether session ids are stored hashed', code => 'cmd_security', root => 1, read => 1 },
        { name => 'security', args => '[--set <name>=<value>]... [--default <name>]...', mcp_words => 'set', summary => 'set them (client_failures, client_minutes, account_failures, account_minutes, reset_revokes_tokens|apps|browsers, revoke_all_default, weak_check, min_length); --default puts one back to the config file\'s or the default; audited; no code asked of root', code => 'cmd_security', root => 1 },
        { name => 'audit', args => '[<email>] [--last <count>] [--since <when>]', summary => 'the audit log, newest first: sign-ins, failures, throttles, changes; --since 24h, 7d, a date or a stamp', code => 'cmd_audit', root => 1, read => 1 },
        { name => '2fa', args => 'status <email>', summary => 'the account\'s second factor: the authenticator app and the code by mail (since when, last used), recovery codes left, the recovery address and its confirmation, trusted browsers, the last step-ups', code => 'cmd_2fa', root => 1, read => 1 },
        { name => '2fa', args => 'reset <email>', summary => 'remove the account\'s factors, recovery codes and trusted browsers (a person locked out of theirs): audited, the person told by mail; they enrol again on the account page', code => 'cmd_2fa', root => 1 },
        { name => '2fa', args => 'lifetime [<minutes>|default]', summary => 'how long a step-up holds (the admin page\'s second factor and the API\'s admin token), in minutes; with a number (5 to 1440) or default, set it for the step-ups after this', code => 'cmd_2fa', root => 1 },
        { name => '2fa', args => 'require <email> [--off]', summary => 'an operator\'s mark: the account must have a second factor (the page sends it to enrol at sign-in and says so; the API\'s `required`); --off lifts it', code => 'cmd_2fa', root => 1 },
        # the administrator's exception: accounts make no aliases themselves -- every account owns <local>.<domain>,
        # and any address at it is the account's already (docs/mail.md); an exact row is for an address elsewhere,
        # a forward, a catch-all, or an import
        { name => 'alias', args => 'add <address> <email> [--forward-to <outside address>]', summary => 'an extra address that delivers to the account (or forwards outside); @domain is a catch-all. Addresses at an account\'s own domain need no alias', code => 'cmd_alias', root => 1 },
        { name => 'alias', args => 'remove <address>', summary => 'drop an alias', code => 'cmd_alias', root => 1 },
        { name => 'alias', args => 'disable|enable <address>', summary => 'pause an alias (mail to it is refused at RCPT) or resume it; disable also blocks an address at an account\'s own domain', code => 'cmd_alias', root => 1 },
        { name => 'alias', args => 'list [<email>]', summary => 'aliases, all or one account\'s (paused ones are the blocked addresses)', code => 'cmd_alias', root => 1, read => 1 },
        { name => 'import', args => '[--dry-run]', summary => 'accounts from another system, one JSON object per line on stdin (email, name, roles, status, password_hash, aliases); passwords stay', code => 'cmd_import', root => 1 },
        { name => 'check-schema', summary => 'every table with an account_id must cascade from identity.accounts', code => 'cmd_check_schema', root => 1, read => 1 },
        # invites, standing and the score (docs/invites.md)
        { name => 'invites', args => '[<email>]', summary => 'the invites an account sent (or every account\'s), with their state; and whether it may invite now', code => 'cmd_invites', root => 1, read => 1 },
        { name => 'invites', args => 'send <email> <address> [--link]', summary => 'send an invite as the account, under the same rules as its page (the 14-day wait, the quota, similar addresses, the realm\'s domains); --link prints the link too, to hand over by another way', code => 'cmd_invites', root => 1 },
        { name => 'invites', args => 'revoke <email> <invite_id>', summary => 'withdraw an invite the account has out', code => 'cmd_invites', root => 1 },
        { name => 'invites', args => '<email> [--set <N>] [--days <D>] [--default]', mcp_words => 'set', summary => 'the account\'s own invite numbers: --set N lets it send N invites in any D days (0 = unlimited), --days D its own window (0 = the realm\'s), --default puts both back to the realm\'s (invite-settings, plus what its score earns); audited', code => 'cmd_invites', root => 1 },
        { name => 'invite-settings', summary => 'the realm\'s invite numbers: how many invites every account may send in any so many days (identity 018\'s, else features.login.invites: 5 in 30)', code => 'cmd_invite_settings', root => 1, read => 1 },
        { name => 'invite-settings', args => '[--limit <N>] [--days <D>] [--default]', mcp_words => 'set', summary => 'set the realm\'s invite numbers: --limit N invites in any --days D days, for every account without its own; --default = the config\'s again; audited', code => 'cmd_invite_settings', root => 1 },
        # mail out while limited (identity 020): good standing has no limit at all
        { name => 'send-settings', summary => 'the realm\'s mail-out number for a LIMITED account: recipients a day (identity 020\'s, else the rules\' 20); good standing has no limit', code => 'cmd_send_settings', root => 1, read => 1 },
        { name => 'send-settings', args => '[--limit <N>] [--default]', mcp_words => 'set', summary => 'set it: --limit N recipients a day for every limited account without its own number (0 = nothing goes out but to whathappened), --default = the rules\' number again; audited', code => 'cmd_send_settings', root => 1 },
        { name => 'send-limit', args => '<email>', summary => 'the account\'s mail out: no limit in good standing; while limited its own number, the realm\'s, or no limit even while limited; and today\'s count', code => 'cmd_send_limit', root => 1, read => 1 },
        { name => 'send-limit', args => '<email> [--set <N>] [--unlimited] [--default]', mcp_words => 'set', summary => 'the account\'s own number while limited: --set N recipients a day (0 = nothing goes out), --unlimited = no limit even while limited, --default = the realm\'s; audited', code => 'cmd_send_limit', root => 1 },
        { name => 'standing', args => '<email>', summary => 'the account\'s standing (good, limited, banned), its score and changes, the history of limits, bans and reinstatements, who invited it and its tree', code => 'cmd_standing', root => 1, read => 1 },
        { name => 'limit', args => '<email> --reason <words> [--not-abuse]', summary => 'limit the account: mail out capped per day, shared links paused, no invites; for abuse (the default) the accounts above it in the invite tree lose points', code => 'cmd_limit', root => 1 },
        { name => 'ban', args => '<email> --reason <words> [--not-abuse]', summary => 'ban the account: no mail in, none out but to whathappened@<base_domain>, links off, sign-in shows why; the tree above loses points', code => 'cmd_ban', root => 1 },
        { name => 'reinstate', args => '<email> --reason <words>', summary => 'good standing again; every point its limit or ban took from the tree above is given back', code => 'cmd_reinstate', root => 1 },
        { name => 'credit', args => 'run [--day <YYYY-MM-DD>]', summary => 'the daily job (hearth-identity-standing.timer): good days, expired invites, the score\'s limits, the reviews -- once a day across the realm, whichever node runs it first', code => 'cmd_credit', root => 1 },
        { name => 'credit', args => 'rules [<name> <value>]', summary => 'the score\'s constants (identity.scs_rules), or set one: the score is replayed from the log with the new value', code => 'cmd_credit', root => 1 },
        # BEGIN devices and notifications (identity 029; docs/notifications.md)
        { name => 'devices', args => '<email> [--all]', summary => 'the devices the account signed in from (apps, terminals, browsers): name, kind, uuid, last seen and from where; --all the removed ones too', code => 'cmd_devices', root => 1, read => 1 },
        { name => 'devices', args => 'rm <email> <uuid>', summary => 'remove one of the account\'s devices: its sessions end and its tokens stop working at once; audited', code => 'cmd_devices', root => 1 },
        { name => 'notifications', args => 'ls [<email>] [--device <uuid>] [--last <count>]', summary => 'the newest notifications (every account\'s, or one\'s): kind, device, seq, the summary, delivered and acknowledged', code => 'cmd_notifications', root => 1, read => 1 },
        { name => 'notifications', args => 'kinds', summary => 'the kinds of notification the realm knows and the payload fields each takes', code => 'cmd_notifications', root => 1, read => 1 },
        { name => 'notifications', args => 'send <email> --kind <kind> [--payload <json>] [--device <uuid>]', summary => 'a notification to every live device of the account (or one): the kind\'s fields only, 4 KB of JSON at most; audited', code => 'cmd_notifications', root => 1 },
        { name => 'notifications', args => 'purge', summary => 'delete the expired notifications and the devices removed 90 days ago (hearth fleet requests run does it every minute)', code => 'cmd_notifications', root => 1 },
        # END devices and notifications
        # app passwords (identity 031; docs/login.md "App passwords")
        { name => 'vault', args => 'list [<email>]', summary => 'the Vault grants (every account, or one with its history): who may enrol in a Vault and until when (docs/vault.md)', code => 'cmd_vault', root => 1, read => 1 },
        { name => 'vault', args => 'status <email>', summary => 'whether the Vault is available to the account, until when, and whether it enrolled (yes or no, nothing else)', code => 'cmd_vault', root => 1, read => 1 },
        { name => 'vault', args => 'grant <email> --for <length> [--note <words>]', summary => 'make the Vault available to the account for a length: minutes (90) or units y mo w d h m (1y, 6mo, 30d, 2d4h5m); 0 = no end; audited', code => 'cmd_vault', root => 1 },
        { name => 'vault', args => 'revoke <email>', summary => 'the Vault is not available to the account any more (every grant ends now; nothing that is locked is touched); audited', code => 'cmd_vault', root => 1 },
        { name => 'app-passwords', args => '<email> [ls] [--all]', summary => 'the account\'s app passwords (name, services, device, made, last used and from where; never a secret) and its rule on the main password for mail, calendar, contacts and files programs; --all the revoked ones too', code => 'cmd_app_passwords', root => 1, read => 1 },
        { name => 'app-passwords', args => '<email> revoke <id>|--all', summary => 'revoke one of the account\'s app passwords (or every one): the program holding it is refused from now on; audited, the person told by mail', code => 'cmd_app_passwords', root => 1 },
        { name => 'app-passwords', args => '<email> require on|off', summary => 'the account\'s own requirement (as its owner sets it on the account page): on = its main password is refused at once on mail, calendar, contacts and files; off withdraws it (the realm\'s rule, app_passwords_enforce in hearth account security, still holds)', code => 'cmd_app_passwords', root => 1 },
    );
}

sub dbh ($self) {
    return $self->{dbh} //= $self->{connect} ? $self->{connect}->($self->config->load) : Hearth::DB::Client->connect($self->config->load);
}
sub store ($self) { return $self->{store} //= Hearth::Identity::Store->new(dbh => $self->dbh) }

# Apply identity's own migrations once there is a database (db may have been
# enabled after identity).
sub reconcile ($self) {
    my $schema = Hearth::DB::Schema->new(dbh => $self->dbh, cfg => $self->config->load);
    $schema->ensure;
    my @d = $schema->apply('identity');
    return @d ? ('migrated identity to ' . sprintf('%03d', $d[-1]{version})) : ();
}

# forget: nothing on disk; the accounts are the database's
sub data ($self) { return ({ what => 'the accounts, roles and sessions (schema identity)', db => 1 }) }

sub check ($self) {
    my (@problems, @notes);
    my $cfg = eval { $self->config->load };
    push @notes, 'identity needs the database: `sudo hearth enable db`, or a database: block for a remote cluster'
        unless $cfg && ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} };
    # the accounts live in the database: not reaching it is a problem (a remote cluster has no unit here)
    if ($cfg && ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} } && Hearth::DB::Client::secret_readable($cfg)) { eval { $self->store->count; 1 } or push @problems, 'cannot reach the database: ' . errmsg($@) }
    return { problems => \@problems, notes => \@notes };
}

sub status_text ($self) {
    my $cfg = eval { $self->config->load } or return undef;
    my $db = $cfg->{database};
    return undef unless ref $db eq 'HASH' && %$db;
    return undef if defined $db->{password_file} && !-r $db->{password_file};   # status runs unprivileged: say nothing rather than fail
    my $n = eval { $self->store->counts } or return undef;
    my $all = $n->{active} + $n->{disabled} + $n->{archived} + $n->{deleted};
    return sprintf('%d account%s (%s)', $all, $all == 1 ? '' : 's',
                   join(', ', "$n->{active} active", map { "$n->{$_} $_" } grep { $n->{$_} } qw(disabled archived deleted)));
}

# ---- verbs ---------------------------------------------------------------------

sub cmd_list ($self, @args) {
    my $o = $self->getopts(\@args, 'all', 'archived');
    die "usage: hearth account list [--all|--archived] [--json]\n" if @args || ($o->{all} && $o->{archived});
    my $rows = $self->store->list($o->{archived} ? (status => 'archived') : (all => $o->{all}));
    if ($self->opt('json')) { $self->json($rows); return 0 }
    $self->say(@$rows ? table([ 'EMAIL', 'NAME', 'STATUS', 'ROLES', 'CREATED' ],
        map { [ $_->{email}, $_->{display_name} // '', $_->{status}, $_->{roles} || '-', substr($_->{created_at} // '', 0, 10) ] } @$rows)
        : $o->{archived} ? 'no archived accounts' : 'no accounts yet (hearth account add <email>)');
    return 0;
}

sub cmd_add ($self, @args) {
    my $o = $self->getopts(\@args, 'name=s', 'role=s@', 'no-password');
    my $email = shift @args;
    die "usage: hearth account add <email> [--name <display name>] [--role <role>]... [--no-password]\n" if !defined $email || @args;
    die "usage: hearth account add: '$email' is not an email address\n" unless _email_ok($email);
    if (defined(my $why = Hearth::Identity::Invites::reserved_refusal($email, Hearth::Identity::Invites::managed_domains($self->config->load)))) { die "identity: $why\n" }
    my @roles = @{ $o->{role} // [] };
    my %known = map { $_->{role} => 1 } $self->store->known_roles;
    die "usage: hearth account add: unknown role '$_' (hearth account roles)\n" for grep { !$known{$_} } @roles;
    die "identity: an account with the email $email already exists\n" if $self->store->find($email);
    if ($self->dry_run) { $self->say("identity: would create $email" . (@roles ? " with roles @roles" : '')); return 0 }
    my $hash = $o->{'no-password'} ? undef : Hearth::Identity::Password::hash($self->read_secret_stdin("password for $email"));
    my $id = $self->store->create(email => $email, display_name => $o->{name}, secret_hash => $hash, roles => \@roles, admin_second_factor => $self->admin_factor_on);
    $self->say("identity: account $email created (#$id)" . (@roles ? ", roles: @roles" : '') . ($o->{'no-password'} ? ', no password (hearth account passwd to set one)' : ''));
    $self->say($self->required_line($email)) if grep { $_ eq 'admin' } @roles;
    return 0;
}

# ---- one-time links -------------------------------------------------------------------------------

sub login_fcfg ($self) { my $f = $self->config->load->{features}{login}; return ref $f eq 'HASH' ? $f : {} }
sub reset_hours ($self) { return $self->login_fcfg->{reset_hours} // 2 }
sub invite_days ($self) { return $self->login_fcfg->{invite_days} // 7 }
# the second factor's requirement as the realm sets it (docs/login.md "The second factor"): does the admin role bring it,
# and the days of grace to enrol
sub admin_factor_on ($self) { return Hearth::Identity::Admin::admin_second_factor($self->config->load) }
sub grace_days ($self) { return Hearth::Identity::Admin::grace_days($self->config->load) }
# the line said after the admin role is granted: what the account must do now ('' when the realm asks nothing)
sub required_line ($self, $email) {
    return () unless $self->admin_factor_on && $self->store->can('grace_cols') && eval { $self->store->grace_cols };
    my $a = eval { $self->store->find($email) } or return ();
    my $g = Hearth::Identity::Store::second_factor_grace($a, $self->grace_days) or return ();
    return "identity: a second factor is " . Hearth::Identity::Admin::grace_words($g) . " for $email (the admin role): without one by then a sign-in may do nothing but set one up";
}
sub link_base ($self) {
    return $self->{link_base} if defined $self->{link_base};
    my $cli = $self->cli;
    my $login = $cli && eval { $cli->features->exists('login') } ? eval { $cli->module('login') } : undef;
    return $login && $login->can('url') ? $login->url : 'https://login.' . $self->config->load->{base_domain};
}
sub mailer ($self) { return $self->{mailer} //= Hearth::Mailer->for_suite($self->config->load) }

sub _link_out ($self, $a, $kind, $raw, $mail) {
    my $link = $self->link_base . "/reset/$raw";
    my $life = $kind eq 'reset' ? $self->reset_hours . ' hours' : $self->invite_days . ' days';
    my $bd = $self->config->load->{base_domain};
    unless ($mail) {
        $self->say("identity: " . ($kind eq 'reset' ? 'reset link' : 'invitation') . " for $a->{email}, once, for $life:", "  $link");
        return 0;
    }
    my %m = $kind eq 'reset'
        ? (subject => "Reset your password at $bd", body => "Hello,\n\nA new password for $a->{email} at $bd can be set here; the link works once, for $life:\n\n  $link\n")
        : (subject => "Your account at $bd", body => 'Hello' . (defined $a->{display_name} && length $a->{display_name} ? " $a->{display_name}" : '') . ",\n\nAn account was made for you at $bd: $a->{email}.\nSet your password here; the link works once, for $life:\n\n  $link\n\nThen sign in at " . $self->link_base . "/login\n");
    # ---- app connect ---- the welcome mail carries the phone app's connect link and its QR (Hearth::Login::Connect; off with features.login.app.enabled: false)
    if ($kind eq 'invite') { my %w = Hearth::Login::Connect::welcome_parts($self->config->load, $a->{email}); if (%w) { $m{body} .= "\n$w{text}"; $m{attachments} = $w{attachments} if $w{attachments} } }
    # ---- end app connect ----
    eval { $self->mailer->send(to => $a->{email}, %m); 1 } or do {
        my $e = errmsg($@);
        eval { $self->store->mail_failed($a->{account_id}, $kind, $e) };
        die "identity: could not mail $a->{email} through " . $self->mailer->where . " ($e); hand the link over yourself, it works once, for $life:\n  $link\n";
    };
    $self->say("identity: " . ($kind eq 'reset' ? 'a reset link' : 'an invitation') . " was mailed to $a->{email} (once, for $life)");
    return 0;
}

sub cmd_invite ($self, @args) {
    my $o = $self->getopts(\@args, 'name=s', 'role=s@', 'mail');
    my $email = shift @args;
    die "usage: hearth account invite <email> [--name <display name>] [--role <role>]... [--mail]\n" if !defined $email || @args;
    die "usage: hearth account invite: '$email' is not an email address\n" unless _email_ok($email);
    if (defined(my $why = Hearth::Identity::Invites::reserved_refusal($email, Hearth::Identity::Invites::managed_domains($self->config->load)))) { die "identity: $why\n" }
    my @roles = @{ $o->{role} // [] };
    my %known = map { $_->{role} => 1 } $self->store->known_roles;
    die "usage: hearth account invite: unknown role '$_' (hearth account roles)\n" for grep { !$known{$_} } @roles;
    die "identity: an account with the email $email already exists (hearth account reset-link $email)\n" if $self->store->find($email);
    if ($self->dry_run) { $self->say("identity: would create $email without a password and " . ($o->{mail} ? 'mail' : 'print') . ' an invitation link'); return 0 }
    my $id = $self->store->create(email => $email, display_name => $o->{name}, secret_hash => undef, roles => \@roles, admin_second_factor => $self->admin_factor_on);
    $self->say("identity: account $email created (#$id)" . (@roles ? ", roles: @roles" : '') . ', no password yet');
    $self->say($self->required_line($email)) if grep { $_ eq 'admin' } @roles;
    my $raw = $self->store->create_token($id, 'invite', $self->invite_days * 24);
    return $self->_link_out({ account_id => $id, email => $email, display_name => $o->{name} }, 'invite', $raw, $o->{mail});
}

sub cmd_reset_link ($self, @args) {
    my $o = $self->getopts(\@args, 'mail');
    my $email = shift @args;
    die "usage: hearth account reset-link <email> [--mail]\n" if !defined $email || @args;
    my $a = $self->_find($email);
    die "identity: $email is $a->{status}; only an active account can set a password\n" unless $a->{status} eq 'active';
    if ($self->dry_run) { $self->say("identity: would make a reset link for $email and " . ($o->{mail} ? 'mail it' : 'print it')); return 0 }
    my $kind = $self->store->password_hash($a->{account_id}) ? 'reset' : 'invite';
    my $raw = $self->store->create_token($a->{account_id}, $kind, $kind eq 'reset' ? $self->reset_hours : $self->invite_days * 24);
    return $self->_link_out($a, $kind, $raw, $o->{mail});
}

sub cmd_show ($self, @args) {
    $self->getopts(\@args);
    my $email = shift @args;
    die "usage: hearth account show <email> [--json]\n" if !defined $email || @args;
    my $a = $self->_find($email);
    my @roles = $self->store->roles_of($a->{account_id});
    my $owned = $self->store->owned_rows($a->{account_id});
    if ($self->opt('json')) { $self->json({ %$a, roles => \@roles, owned => $owned }); return 0 }
    # a table may point at accounts twice (drive.grants: the owner and the person granted): name the column then
    my %times; $times{"$_->{schema}.$_->{table}"}++ for @$owned;
    $self->say("$a->{email} (#$a->{account_id})",
        sprintf('  name: %s · status: %s · roles: %s', $a->{display_name} // '-', $a->{status}, @roles ? join(', ', @roles) : '-'),
        sprintf('  created %s%s%s%s', $a->{created_at} // '?', $a->{disabled_at} ? " · disabled $a->{disabled_at}" : '', $a->{archived_at} ? " · archived $a->{archived_at}" : '', $a->{deleted_at} ? " · deleted $a->{deleted_at}" : ''),
        '  rows owned:', map { sprintf('    %-32s %-9s %s', "$_->{schema}.$_->{table}" . ($times{"$_->{schema}.$_->{table}"} > 1 ? " ($_->{column})" : ''), $_->{on_delete}, $_->{rows}) } @$owned);
    return 0;
}

sub cmd_passwd ($self, @args) {
    $self->getopts(\@args);
    my $email = shift @args;
    die "usage: hearth account passwd <email>\n" if !defined $email || @args;
    my $a = $self->_find($email);
    die "identity: $email is deprovisioned\n" if $a->{status} eq 'deleted';
    if ($self->dry_run) { $self->say("identity: would set a new password for $email"); return 0 }
    my $store = $self->store;
    $store->set_password($a->{account_id}, Hearth::Identity::Password::hash($self->read_secret_stdin("new password for $email")), ($store->can('lock_cols') ? (via => 'cli') : ()));
    # an operator sets a password when something went wrong: everything the account had signed in goes with the old one --
    # every session, personal API token, connected app and trusted browser (docs/login.md "What a new password ends")
    my $n = $store->can('revoke_access') ? $store->revoke_access($a->{account_id}, keep => '', reason => 'cli', via => 'cli')
          : { sessions => ($store->can('delete_other_sessions') ? $store->delete_other_sessions($a->{account_id}, '') + 0 : 0) };
    $self->say("identity: password set for $email; " . Hearth::Identity::Store::revoked_words($n, all => 1));
    return 0;
}

sub cmd_disable ($self, @args) { $self->_status_verb('disable', 'disabled', @args) }
sub cmd_enable  ($self, @args) { $self->_status_verb('enable',  'active',   @args) }
# archived: the same lock as disabled, meant to stay -- out of `list` and the admin page's day-to-day lists, everything
# the account owns kept, until it is restored or deprovisioned (docs/identity.md "Suspending and archiving")
sub cmd_archive ($self, @args) { $self->_status_verb('archive', 'archived', @args) }
sub cmd_restore ($self, @args) { $self->_status_verb('restore', 'active',   @args) }

# ---- the lock ----------------------------------------------------------------------------------------------------
sub cmd_lock ($self, @args) {
    my $o = $self->getopts(\@args, 'why=s');
    my $email = shift @args;
    die "usage: hearth account lock <email> [--why <words>]\n" if !defined $email || @args;
    require Hearth::Identity::Lock;
    my $a = $self->_find($email);
    die "identity: $email is deprovisioned\n" if $a->{status} eq 'deleted';
    die "identity: the lock is not in the database yet (identity 030): sudo hearth apply on an identity node\n" unless Hearth::Identity::Lock::ready($self->store);
    if (defined $a->{locked_at}) { $self->say("identity: $email is locked already (since $a->{locked_at})"); return 0 }
    if ($self->dry_run) { $self->say("identity: would lock $email"); return 0 }
    my $r = Hearth::Identity::Lock::lock($self->store, $a->{account_id}, how => 'cli', why => $o->{why}, via => 'cli');
    $self->say("identity: $email is locked: " . Hearth::Identity::Store::revoked_words($r->{revoked}, all => 1) . '; nothing signs in or is sent until it is unlocked (hearth account unlock); mail still arrives');
    return 0;
}
sub cmd_unlock ($self, @args) {
    $self->getopts(\@args);
    my $email = shift @args;
    die "usage: hearth account unlock <email>\n" if !defined $email || @args;
    require Hearth::Identity::Lock;
    my $a = $self->_find($email);
    die "identity: the lock is not in the database yet (identity 030): sudo hearth apply on an identity node\n" unless Hearth::Identity::Lock::ready($self->store);
    unless (defined $a->{locked_at}) { $self->say("identity: $email is not locked"); return 0 }
    if ($self->dry_run) { $self->say("identity: would unlock $email"); return 0 }
    Hearth::Identity::Lock::unlock($self->store, $a->{account_id}, how => 'cli');
    $self->say("identity: $email is unlocked: it can sign in again (its sessions and tokens stay gone); it is told by mail");
    return 0;
}
sub cmd_unlock_requests ($self, @args) {
    my $o = $self->getopts(\@args, 'all', 'note=s');
    require Hearth::Identity::Lock;
    my $store = $self->store;
    die "identity: the lock is not in the database yet (identity 030): sudo hearth apply on an identity node\n" unless Hearth::Identity::Lock::ready($store);
    if (@args) {
        my ($answer, $id) = @args;
        die "usage: hearth account unlock-requests approve|deny <id> [--note <words>]\n" unless @args == 2 && $answer =~ /^(?:approve|deny)$/ && $id =~ /^\d+$/;
        my $r = eval { Hearth::Identity::Lock::answer($store, $id, $answer, by => 'root', note => $o->{note}, via => 'cli') } or die 'identity: ' . errmsg($@) . "\n";
        $self->say("identity: the request #$id of $r->{email} is $r->{state}" . ($r->{state} eq 'approved' ? ': the account is unlocked' : ': the account stays locked') . '; it is told by mail');
        return 0;
    }
    my $rows = Hearth::Identity::Lock::requests($store, state => ($o->{all} ? 'all' : 'open'), limit => 500);
    if ($self->opt('json')) { $self->json($rows); return 0 }
    $self->say(@$rows ? table([ 'ID', 'ACCOUNT', 'ASKED', 'VIA', 'STATE', 'NOTE' ], map { [ $_->{id}, $_->{email} . ($_->{admin} ? ' (admin)' : ''), $_->{at}, $_->{via}, $_->{state}, $_->{note} // '' ] } @$rows)
                      : ($o->{all} ? 'no unlock requests' : 'no open unlock requests'));
    return 0;
}

sub _status_verb ($self, $verb, $status, @args) {
    $self->getopts(\@args);
    my $email = shift @args;
    die "usage: hearth account $verb <email>\n" if !defined $email || @args;
    my $a = $self->_find($email);
    die "identity: $email is deprovisioned; deprovisioned accounts stay gone\n" if $a->{status} eq 'deleted';
    if ($a->{status} eq $status) { $self->say("identity: $email is already $status"); return 0 }
    if ($self->dry_run) { $self->say("identity: would mark $email $status"); return 0 }
    $self->store->set_status($a->{account_id}, $status);
    $self->say("identity: $email is now $status" . ($status eq 'disabled' ? ' (sessions ended)' : $status eq 'archived' ? ' (sessions ended; out of the lists until restored)' : ''));
    return 0;
}

sub cmd_role ($self, @args) {
    $self->getopts(\@args);
    my ($email, $action, $role) = @args;
    die "usage: hearth account role <email> grant|revoke <role>\n" unless defined $email && defined $action && defined $role && @args == 3 && $action =~ /^(grant|revoke)$/;
    my $a = $self->_find($email);
    my %known = map { $_->{role} => 1 } $self->store->known_roles;
    die "identity: unknown role '$role' (hearth account roles)\n" unless $known{$role};
    if ($self->dry_run) { $self->say("identity: would $action $role for $email"); return 0 }
    $action eq 'grant' ? $self->store->grant($a->{account_id}, $role, admin_second_factor => $self->admin_factor_on) : $self->store->revoke($a->{account_id}, $role);
    $self->say("identity: $role " . ($action eq 'grant' ? 'granted to' : 'revoked from') . " $email");
    $self->say($self->required_line($email)) if $action eq 'grant' && $role eq 'admin';
    $self->say("identity: the second factor stays required of $email (hearth account 2fa require --off $email lifts it)") if $action eq 'revoke' && $role eq 'admin' && $a->{second_factor_required};
    return 0;
}

sub cmd_roles ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth account roles\n" if @args;
    my @r = $self->store->known_roles;
    if ($self->opt('json')) { $self->json(\@r); return 0 }
    $self->say(table([ 'ROLE', 'DESCRIPTION' ], map { [ $_->{role}, $_->{description} ] } @r));
    return 0;
}

# the enabled features that hold things for an account outside the database:
# account_objects($email) describes them, account_purge($email) removes them
sub object_modules ($self) {
    my $cli = $self->cli or return ();
    my @m;
    for my $n (grep { $_ ne $self->name } $cli->features->names) {
        my $m = eval { $cli->features->get($n) } or next;
        next unless $m->{module} && $cli->config->is_enabled($n);
        my $mod = eval { $cli->module($n) } or next;
        push @m, $mod if $mod->can('account_objects') && $mod->can('account_purge');
    }
    return @m;
}

# the realm's features that keep an account's things outside the database (Hearth::Identity::Admin::store_features: the
# fleet overview's columns, else the quota tables, else all of mail, drive, calendar and webmail)
sub store_features ($self) {
    my $dbh = eval { my $s = $self->store; $s->can('dbh') ? $s->dbh : undef };
    my $ov = $dbh ? eval { require Hearth::Fleet::Overview; require Hearth::Fleet::Store;
                           scalar Hearth::Fleet::Overview::load(store => Hearth::Fleet::Store->new(dbh => $dbh), path => Hearth::Fleet::Overview::file()) } : undef;
    my $quotas = $dbh ? eval { require Hearth::Quotas; Hearth::Quotas->new(dbh => $dbh) } : undef;
    return Hearth::Identity::Admin::store_features($ov, $quotas);
}
# the realm's request queue (fleet.requests), or undef when it is not there; a test sets $self->{requests}
sub requests ($self) {
    return $self->{requests} if exists $self->{requests};
    my $dbh = eval { my $s = $self->store; $s->can('dbh') ? $s->dbh : undef };
    my $rq = $dbh ? eval { require Hearth::Fleet::Requests; Hearth::Fleet::Requests->new(dbh => $dbh) } : undef;
    return $self->{requests} = ($rq && eval { $rq->table_ok }) ? $rq : undef;
}
# one <feature>.purge-account request per feature not served here, as the admin page's Delete queues them
sub queue_purges ($self, $a, @features) {
    my $rq = $self->requests;
    unless ($rq) {
        $self->say("$_: the account's things stay on the nodes that run $_ (the request queue is not in the realm's database): run this command there too") for @features;
        return;
    }
    for my $f (@features) {
        my $id = eval { $rq->add(kind => "$f.purge-account", args => { email => lc $a->{email}, account_id => $a->{account_id} + 0 }, target => undef, asked_by => 'hearth account deprovision') };
        $self->say(defined $id ? "$f: queued request #$id ($f.purge-account): a node that runs $f removes it within a minute (hearth fleet requests list)"
                               : "$f: could not queue $f.purge-account: " . errmsg($@));
    }
    return;
}

sub cmd_deprovision ($self, @args) {
    my $o = $self->getopts(\@args, 'purge');
    my $email = shift @args;
    die "usage: hearth account deprovision <email> [--purge] [--dry-run]\n" if !defined $email || @args;
    my $a = $self->_find($email);
    my $owned = $self->store->owned_rows($a->{account_id});
    my ($del, $kept) = (0, 0);
    for (@$owned) { $_->{on_delete} eq 'SET NULL' ? ($kept += $_->{rows}) : ($del += $_->{rows}) }
    # what other features hold for the account outside the database (mail: the mailbox)
    # the hooks take the id too: a store names its things by it (the drive), and the admin page's purge runs them
    # once the account row is gone
    my @objects = map { my $m = $_; map { { %$_, feature => $m->name } } eval { $m->account_objects($email, account_id => $a->{account_id}) } } $self->object_modules;
    # the store features of the realm that do not run here: their nodes remove the account's things by request, as after
    # the admin page's Delete (<feature>.purge-account { email, account_id }, docs/fleet.md "Admin requests")
    my %here = map { $_->name => 1 } $self->object_modules;
    my @remote = $o->{purge} ? grep { !$here{$_} } $self->store_features : ();
    my $what = $o->{purge} ? "purge $email: delete the account and the $del row" . ($del == 1 ? '' : 's') . " it owns"
                             . ($kept ? " ($kept audit row" . ($kept == 1 ? '' : 's') . ' kept, unlinked)' : '')
                             . (@objects ? ', and ' . join(', ', map { "its $_->{what} ($_->{feature})" } @objects) : '')
                           : "deprovision $email: status deleted, sessions and credentials removed (--purge deletes the rest)";
    $self->say(($self->dry_run ? 'would ' : 'will ') . $what, (map { sprintf('    %-32s %-9s %s', "$_->{schema}.$_->{table}", $_->{on_delete}, $_->{rows}) } @$owned),
               (map { sprintf('    %-32s %-9s %s', "$_->{feature}: $_->{what}", ($o->{purge} ? 'DELETE' : 'kept'), $_->{detail}) } @objects),
               (map { sprintf('    %-32s %-9s %s', "$_.purge-account", 'REQUEST', 'not here: a node with ' . $_ . ' removes it') } @remote));
    return 0 if $self->dry_run;
    if ($o->{purge}) {
        # the features first: they find the account by email to know what is theirs (drive's folder is
        # named by the account id), so the row must still be there
        for my $m ($self->object_modules) {
            my @c = eval { $m->account_purge($email, account_id => $a->{account_id}) };
            if ($@) { $self->say($m->name . ': ' . errmsg($@)); push @remote, $m->name if grep { $_ eq $m->name } $self->store_features; next }
            $self->say(map { $m->name . ": $_" } @c);
        }
        $self->queue_purges($a, @remote) if @remote;
        $self->store->purge($a->{account_id});
        $self->say("identity: $email purged");
    }
    else {
        if ($a->{status} eq 'deleted') { $self->say("identity: $email was already deprovisioned") }
        else { $self->store->set_status($a->{account_id}, 'deleted'); $self->say("identity: $email deprovisioned") }
    }
    return 0;
}

sub cmd_alias ($self, $action = '', @args) {
    my $usage = "usage: hearth account alias add <address> <email> [--forward-to <address>] | remove <address> | disable|enable <address> | list [<email>]\n";
    if ($action eq 'disable' || $action eq 'enable') {
        $self->getopts(\@args);
        my ($address) = @args;
        die $usage unless defined $address && @args == 1;
        my $on = $action eq 'enable' ? 1 : 0;
        # disable may also block an address at an account's own domain (no row yet): the paused exact row is the
        # block, as the account page and the click-to-block link write it
        my $owner = !$on && !$self->store->find_alias($address) ? $self->_own_domain_owner($address) : undef;
        die "identity: no alias $address\n" unless $owner || $self->store->find_alias($address);
        if ($self->dry_run) { $self->say("identity: would " . ($on ? 'resume' : 'pause') . " alias $address" . ($owner ? " (an address at $owner->{email}'s own domain: a paused alias is added)" : '')); return 0 }
        if ($owner) { $self->store->block_alias($owner->{account_id}, $address, via => 'cli'); $self->say("identity: $address blocked: it is at $owner->{email}'s own domain; mail to it is refused until it is enabled again"); return 0 }
        $self->store->set_alias_enabled($address, $on, via => 'cli');
        $self->say("identity: alias $address " . ($on ? 'resumed: mail to it is delivered again' : 'paused: mail to it is refused until it is enabled again'));
        return 0;
    }
    if ($action eq 'add') {
        my $o = $self->getopts(\@args, 'forward-to=s');
        my ($address, $email) = @args;
        die $usage unless defined $address && defined $email && @args == 2;
        # an address, or @domain: a catch-all -- Postfix looks the full address up first, then @domain
        die "usage: hearth account alias add: '$address' is not an email address (or \@domain for a catch-all)\n" unless _email_ok($address) || $address =~ /^@[^\s@]+\.[^\s@]+$/;
        die "usage: hearth account alias add: --forward-to '$o->{'forward-to'}' is not an email address\n" if defined $o->{'forward-to'} && !_email_ok($o->{'forward-to'});
        my $a = $self->_find($email);
        die "identity: $address is an account, not free for an alias\n" if $self->store->find($address);
        die "identity: $address is already an alias\n" if $self->store->find_alias($address);
        if ($self->dry_run) { $self->say("identity: would add alias $address -> $email" . ($o->{'forward-to'} ? " (forwarding to $o->{'forward-to'})" : '')); return 0 }
        $self->store->add_alias($a->{account_id}, lc $address, $o->{'forward-to'});
        $self->say("identity: alias $address -> $email" . ($o->{'forward-to'} ? " (forwarding to $o->{'forward-to'})" : '') . ' added');
        return 0;
    }
    if ($action eq 'remove') {
        $self->getopts(\@args);
        my ($address) = @args;
        die $usage unless defined $address && @args == 1;
        die "identity: no alias $address\n" unless $self->store->find_alias($address);
        if ($self->dry_run) { $self->say("identity: would remove alias $address"); return 0 }
        $self->store->remove_alias($address);
        $self->say("identity: alias $address removed");
        return 0;
    }
    if ($action eq 'list') {
        $self->getopts(\@args);
        my ($email) = @args;
        die $usage if @args > 1;
        my @rows = defined $email ? map { { %$_, email => $email } } $self->store->aliases_of($self->_find($email)->{account_id}) : $self->store->all_aliases;
        if ($self->opt('json')) { $self->json(\@rows); return 0 }
        $self->say(@rows ? table([ 'ALIAS', 'DELIVERS TO', 'FORWARDS TO', 'STATE', 'SINCE' ], map { [ $_->{address}, $_->{email}, $_->{forward_to} // '-', (($_->{enabled} // 1) ? 'on' : 'paused'), substr($_->{created_at} // '', 0, 10) ] } @rows)
                         : 'no aliases' . (defined $email ? " for $email" : ''));
        return 0;
    }
    die $usage;
}

# --since: 90m, 24h, 7d (ago), YYYY-MM-DD (midnight UTC) or YYYY-MM-DDTHH:MM[:SS][Z] -> unix seconds; undef when it is none of those
sub since_epoch ($s, $now = time) {
    return $now - $1 * { m => 60, h => 3600, d => 86400 }->{$2} if $s =~ /^(\d+)([mhd])$/;
    if ($s =~ /^(\d{4})-(\d\d)-(\d\d)(?:[T ](\d\d):(\d\d)(?::(\d\d))?)?Z?$/) { require Time::Local; return eval { Time::Local::timegm($6 // 0, $5 // 0, $4 // 0, $3, $2 - 1, $1) } }
    return undef;
}
sub cmd_audit ($self, @args) {
    my $o = $self->getopts(\@args, 'last=i', 'since=s');
    my $email = shift @args;
    die "usage: hearth account audit [<email>] [--last <count>] [--since <when>]\n" if @args || (defined $email && $email !~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/) || (defined $o->{last} && $o->{last} < 1);
    my $since = defined $o->{since} ? since_epoch($o->{since}) : undef;
    die "usage: --since takes a span ago (90m, 24h, 7d), a date (YYYY-MM-DD, midnight UTC) or a stamp (YYYY-MM-DDTHH:MM[:SS]Z)\n" if defined $o->{since} && !defined $since;
    my @rows = $self->store->audit_rows(email => $email, limit => $o->{last} // 50, (defined $since ? (since => $since) : ()));
    if ($self->opt('json')) { $self->json(\@rows); return 0 }
    my @t;
    for my $r (@rows) {
        my $d = ref $r->{details} ? $r->{details} : (eval { JSON::PP->new->decode($r->{details} // '{}') } // {});
        my $who = $r->{email} // $d->{email} // '-';
        my %rest = %$d; delete $rest{email};
        push @t, [ ($r->{at} =~ s/\.\d+//r =~ s/[+-]\d\d(:\d\d)?$//r), $r->{event}, $who, (%rest ? JSON::PP->new->canonical->encode(\%rest) : '') ];
    }
    $self->say(@t ? table([ 'WHEN', 'EVENT', 'ACCOUNT', 'DETAILS' ], @t) : 'no audit events' . (defined $email ? " for $email" : ''));
    return 0;
}

# the second factor (docs/login.md "The second factor"): what an account has enrolled, and the operator's reset
sub cmd_2fa ($self, $action = '', @args) {
    my $opts = $self->getopts(\@args, 'off');
    return $self->cmd_2fa_lifetime(@args) if $action eq 'lifetime';
    my $email = shift @args;
    die "usage: hearth account 2fa status|reset|require [--off] <email> | lifetime [<minutes>|default]\n" unless $action =~ /^(status|reset|require)$/ && defined $email && !@args;
    my $a = $self->_find($email);
    my $store = $self->store;
    my $f = $store->second_factor_of($a->{account_id});
    my $mf = $store->can('mail_factor_of') ? eval { $store->mail_factor_of($a->{account_id}) } : undef;
    if ($action eq 'status') {
        my $left = ($f && $f->{confirmed}) ? $store->recovery_codes_left($a->{account_id}) : 0;
        my $any = (($f && $f->{confirmed}) || $mf) ? 1 : 0;
        my @ups = $any ? $store->step_ups($a->{email}, 5) : ();
        my $rec = $store->can('recovery_address') ? eval { $store->recovery_address($a->{account_id}) } : undef;
        my @browsers = $store->can('trusted_browsers_of') ? eval { $store->trusted_browsers_of($a->{account_id}) } : ();
        # the requirement's clock (identity 014): since when, and the grace left -- or run
        my $g = Hearth::Identity::Store::second_factor_grace($a, $self->grace_days);
        if ($self->opt('json')) { $self->json({ email => $a->{email}, factor => $f, mail_factor => $mf, recovery_codes_left => $left, recovery_address => $rec, required => ($a->{second_factor_required} ? JSON::PP::true : JSON::PP::false),
                                                required_since => Hearth::Util::iso_time($g ? $g->{since_epoch} : undef), grace_ends_at => Hearth::Util::iso_time(($g && !$any) ? $g->{ends_epoch} : undef), grace_over => (($g && !$any && $g->{over}) ? JSON::PP::true : JSON::PP::false),
                                                trusted_browsers => \@browsers, step_ups => \@ups }); return 0 }
        my @lines = (!$f ? () : !$f->{confirmed} ? ("an authenticator app enrolment was started $f->{enrolled_at} and not confirmed yet") :
                     ("authenticator app since $f->{enrolled_at}" . ($f->{last_used_at} ? ", last used $f->{last_used_at}" : '') . ", $left recovery code" . ($left == 1 ? '' : 's') . ' left'));
        push @lines, "code by mail to $mf->{address} since $mf->{enrolled_at}" . ($mf->{last_used_at} ? ", last used $mf->{last_used_at}" : '') if $mf;
        $self->say("$a->{email}: " . (@lines ? join('; ', @lines) : 'no second factor enrolled') . ($a->{second_factor_required} ? ' (required of this account' . (($g && !$g->{open}) ? '' : ' by an operator') . ')' : ''));
        $self->say('  ' . ($any ? 'required since ' . Hearth::Identity::Admin::when_text($g->{since_epoch}) . ' (a factor is enrolled: the grace does not matter)' : 'second factor ' . Hearth::Identity::Admin::grace_words($g) . ($g->{over} ? ': a sign-in without one may do nothing but set one up' : ''))) if $g && !$g->{open};
        $self->say('  recovery address: ' . ($rec ? "$rec->{address}, " . ($rec->{confirmed} ? "confirmed $rec->{confirmed_at}" : 'not confirmed') : 'none'));
        $self->say('  trusted browsers: ' . (@browsers ? scalar(@browsers) : 'none'));
        $self->say(map { sprintf('    %s · %s · from %s · trusted %s, last seen %s, until %s', $_->{name} // 'a browser', $_->{id}, $_->{client} // '?', map { s/\.\d+//r =~ s/[+-]\d\d(:\d\d)?$//r } @$_{qw(created_at last_seen_at expires_at)}) } @browsers);
        $self->say(map { my $d = eval { JSON::PP->new->decode($_->{details} // '{}') } // {}; sprintf('  step-up %s via %s%s%s', ($_->{at} =~ s/\.\d+//r =~ s/[+-]\d\d(:\d\d)?$//r), $d->{via} // 'page', ($d->{method} // '') eq 'recovery' ? ' (recovery code)' : ($d->{method} // '') eq 'mail' ? ' (mailed code)' : '', defined $d->{client} ? " from $d->{client}" : '') } @ups);
        return 0;
    }
    if ($action eq 'require') {
        die "identity: the database has no second_factor_required column yet (identity 013): sudo hearth apply\n" unless $store->can('set_second_factor_required') && $store->mf_cols;
        my $on = $opts->{off} ? 0 : 1;
        if ($self->dry_run) { $self->say("identity: would " . ($on ? 'require a second factor of' : 'make a second factor optional for') . " $a->{email}"); return 0 }
        $store->set_second_factor_required($a->{account_id}, $on, via => 'cli');
        my $days = $self->grace_days;
        $self->say("identity: a second factor is " . ($on ? "required of $a->{email} from now on: without one the sign-in lands on the account page's Security block" . ($store->can('grace_cols') && $store->grace_cols ? ($days ? ', and after ' . Hearth::Identity::Admin::days_word($days) . ' of grace a sign-in without one may do nothing but set one up' : ', and a sign-in without one may do nothing but set one up') : '') : "optional for $a->{email} again"));
        $self->say("identity: $a->{email} holds the admin role: the next hearth apply on a login node marks it again while features.login.admin_second_factor is on") if !$on && $self->admin_factor_on && grep { $_ eq 'admin' } $store->roles_of($a->{account_id});
        return 0;
    }
    die "identity: $a->{email} has no second factor to reset\n" unless $f || $mf;
    if ($self->dry_run) { $self->say("identity: would remove the second factor of $a->{email} (" . join(', ', ($f ? 'the authenticator app and its recovery codes' : ()), ($mf ? 'the code by mail' : ())) . ') and its trusted browsers'); return 0 }
    $store->remove_second_factor($a->{account_id}, reset => 1, via => 'cli');
    $store->forget_all_proofs($a->{account_id}) if $store->can('forget_all_proofs');
    $self->say("identity: the second factor of $a->{email} was reset (the trusted browsers too); they enrol again on the account page (Security)");
    my $bd = $self->config->load->{base_domain};
    eval { $self->mailer->send(to => $a->{email}, subject => "Your second factor at $bd was reset",
                               body => "Hello,\n\nAn operator removed the second factor of $a->{email} at $bd -- the authenticator app with its recovery codes, the code by mail, and the trusted browsers. Nothing else about the account changed.\n\nIf you asked for this, set a second factor up again at " . $self->link_base . "/account#security -- an administrator needs one for the admin page.\nIf you did not, tell an administrator now.\n"); 1 }
        or do { my $e = errmsg($@); eval { $store->mail_failed($a->{account_id}, '2fa-reset', $e) }; $self->say_err("identity: could not mail $a->{email} through " . $self->mailer->where . " ($e); tell them yourself") };
    return 0;
}

# hearth account 2fa lifetime [<minutes>|default]: the realm's second-factor lifetime (identity 019), shown or set
sub cmd_2fa_lifetime ($self, @args) {
    die "usage: hearth account 2fa lifetime [<minutes>|default]\n" if @args > 1;
    my $store = $self->store;
    my $st = $store->step_up_setting;
    my $words = sub ($r) { "$r->{minutes} minutes" . ($r->{custom} ? (length($r->{updated_by} // '') ? ", set by $r->{updated_by}" : '') . (defined $r->{updated_at} ? " at $r->{updated_at}" : '') : ' (the default)') };
    unless (@args) {
        if ($self->opt('json')) { $self->json({ %$st, custom => ($st->{custom} ? JSON::PP::true : JSON::PP::false), stored => ($st->{stored} ? JSON::PP::true : JSON::PP::false) }); return 0 }
        $self->say('identity: a step-up holds for ' . $words->($st) . "; bounds $st->{min} to $st->{max}" . ($st->{stored} ? '' : ' (identity 019 is not in the database yet: sudo hearth apply)'));
        return 0;
    }
    my $v = Hearth::Identity::Store::parse_step_up_minutes($args[0]);
    die "identity: the realm's settings are not in the database yet (identity 019): sudo hearth apply\n" unless $store->settings_cols;
    if ($self->dry_run) { $self->say('identity: would set the second factor\'s lifetime to ' . ($v // "the default ($st->{default})") . ' minutes'); return 0 }
    my $r = $store->set_step_up_minutes($v, by => { email => 'an operator (' . ($ENV{SUDO_USER} // 'root') . ')' }, via => 'cli');
    $self->say('identity: a step-up holds for ' . $words->($r) . ' from now on (the admin page and the API\'s admin token); step-ups made before keep their expiry');
    return 0;
}

# hearth account security [--set name=value]... [--default name]... [--json]: the realm's sign-in security settings, shown or
# set (Hearth::Identity::Security); root needs no second factor for it, the page and the API do
sub cmd_security ($self, @args) {
    require Hearth::Identity::Security;
    my $o = $self->getopts(\@args, 'set=s@', 'default=s@');
    die "usage: hearth account security [--set <name>=<value>]... [--default <name>]...   (names: " . join(', ', Hearth::Identity::Security::keys_all()) . ")\n" if @args;
    my $store = $self->store;
    my $cfg = eval { $self->config->load } // {};
    my %given;
    for my $kv (@{ $o->{set} // [] }) {
        my ($k, $v) = $kv =~ /^\s*([a-z_]+)\s*=\s*(.*?)\s*$/ or die "identity: --set takes <name>=<value>, e.g. --set account_failures=100\n";
        $given{$k} = $v;
    }
    $given{$_} = undef for @{ $o->{default} // [] };
    die "identity: session_ids_hashed is turned on by `sudo hearth account sessions hash`, not here\n" if exists $given{session_ids_hashed};
    if (%given) {
        my $to = eval { Hearth::Identity::Security::prepare($store, $cfg, \%given) } or die 'identity: ' . Hearth::Util::errmsg($@) . "\n";
        if ($self->dry_run) { $self->say('identity: would set ' . join(', ', map { "$_ to " . ($to->{$_} // 'the default') } sort keys %$to)); return 0 }
        my $who = $ENV{SUDO_USER} // getpwuid($<) // 'root';
        eval { Hearth::Identity::Security::apply($store, $cfg, $to, by => { email => "$who (hearth account)" }, via => 'cli'); 1 } or die 'identity: ' . Hearth::Util::errmsg($@) . "\n";
    }
    my $v = Hearth::Identity::Security::current($store, $cfg);
    if ($self->opt('json')) { $self->json(Hearth::Identity::Security::json($v)); return 0 }
    $self->say("identity: $_") for Hearth::Identity::Security::lines($v);
    $self->say('  to change them the database needs identity 019: sudo hearth apply on an identity node') unless $v->{stored};
    return 0;
}

sub cmd_sessions ($self, $action = '', @args) {
    $self->getopts(\@args);
    die "usage: hearth account sessions purge|hash\n" unless ($action eq 'purge' || $action eq 'hash') && !@args;
    if ($action eq 'hash') {
        # docs/login.md "Sessions": run once every node of the realm reads hashed ids (this version); a node still on an
        # older one would not find a session made or rewritten after this
        if ($self->dry_run) { $self->say('identity: would store new session ids as hashes and rewrite the live plain ones (nobody is signed out)'); return 0 }
        my $r = $self->store->hash_sessions;
        $self->say("identity: session ids are stored as hashes from now on; $r->{hashed} live session" . ($r->{hashed} == 1 ? '' : 's') . ' rewritten'
            . ($r->{expired} ? ", $r->{expired} expired deleted" : '') . ($r->{left} ? "; $r->{left} could not be rewritten (run it again)" : ''));
        return $r->{left} ? 1 : 0;
    }
    if ($self->dry_run) { $self->say('identity: would delete expired sessions and spent or expired one-time links'); return 0 }
    my $n = $self->store->purge_sessions;
    my $t = $self->store->can('purge_tokens') ? $self->store->purge_tokens : 0;
    $self->say("identity: $n expired session" . ($n == 1 ? '' : 's') . " and $t spent or expired link" . ($t == 1 ? '' : 's') . ' deleted');
    return 0;
}

# ---- invites, standing and the score (docs/invites.md; Hearth::Identity::Standing) ----------------------------------

sub standing ($self) {
    return $self->{standing_obj} //= Hearth::Identity::Standing->new(dbh => $self->dbh, cfg => sub { $self->config->load }, mailer => $self->mailer);
}
sub _standing_ready ($self) {
    my $st = $self->standing;
    die "identity: the invites and standing tables are not in the database yet (identity 015): sudo hearth apply on an identity node\n" unless $st->table_ok;
    return $st;
}
sub _account_or_die ($self, $email) {
    my $a = $self->store->find($email // '') or die "identity: no account $email\n";
    return $a;
}
sub _refusal ($e) { return 'identity: ' . lcfirst(Hearth::Identity::Standing::error_text($e)) =~ s/\.?\s*$//r . "\n" }

sub cmd_invites ($self, @args) {
    my $o = $self->getopts(\@args, 'link', 'set=s', 'days=s', 'default');
    my $st = $self->_standing_ready;
    my $sub = $args[0] // '';
    if (defined $o->{set} || defined $o->{days} || $o->{default}) {
        die "usage: hearth account invites <email> --set <N> [--days <D>] | --days <D> | --default   (N invites in any D days; N 0 = unlimited, D 0 = the realm's)\n"
            unless @args == 1 && ($o->{default} xor (defined $o->{set} || defined $o->{days}));
        my $a = $self->_account_or_die($args[0]);
        my $what = $o->{default} ? "the realm's numbers" : join(', ', (defined $o->{set} ? ($o->{set} =~ /^\s*0+\s*$/ ? 'unlimited' : "$o->{set} per window") : ()), (defined $o->{days} ? ($o->{days} =~ /^\s*0+\s*$/ ? "the realm's window" : "a window of $o->{days} days") : ()));
        if ($self->dry_run) { $self->say("identity: would set the invites of $a->{email} to $what"); return 0 }
        my $who = $ENV{SUDO_USER} // getpwuid($<) // 'root';
        my $by = { email => "$who (hearth account)" };
        my $r = eval { $o->{default} ? $st->set_invite_allowance($a->{account_id}, undef, by => $by, via => 'cli')
                                     : $st->set_invite_limit($a->{account_id}, (defined $o->{set} ? (limit => $o->{set}) : ()), (defined $o->{days} ? (days => $o->{days}) : ()), by => $by, via => 'cli') } or die _refusal($@);
        my $i = $r->{state};
        $self->say("identity: $a->{email}: " . (!defined $r->{to} && !defined $r->{to_days} ? "invites by the realm's numbers again, " : '') . Hearth::Identity::Standing::allowance_words($i)
                   . ($i->{open} ? '' : " -- but now: $i->{reason}"));
        return 0;
    }
    if ($sub eq 'send') {
        my (undef, $email, $address) = @args;
        die "usage: hearth account invites send <email> <address> [--link]\n" unless defined $address && @args == 3;
        my $a = $self->_account_or_die($email);
        if ($self->dry_run) { my $s = $st->invite_state($a->{account_id}); $self->say("identity: would invite $address as $a->{email}" . ($s->{open} ? '' : " -- but: $s->{reason}")); return 0 }
        my $r = eval { $st->send_invite($a->{account_id}, $address, via => 'cli', want_link => $o->{link}) } or die _refusal($@);
        $self->say("identity: $a->{email} invited $r->{address} (#$r->{invite_id}); " . ($r->{mailed} ? 'the mail is out' : "the mail could not go out ($r->{mail_error})") . "; $r->{left} left");
        $self->say("  the link (it works once): $r->{link}") if defined $r->{link};
        return 0;
    }
    if ($sub eq 'revoke') {
        my (undef, $email, $iid) = @args;
        die "usage: hearth account invites revoke <email> <invite_id>\n" unless defined $iid && @args == 3;
        my $a = $self->_account_or_die($email);
        my $n = $self->dry_run ? 0 : $st->revoke_invite($a->{account_id}, $iid, via => 'cli');
        $self->say($n ? "identity: invite #$iid of $a->{email} withdrawn" : "identity: $a->{email} has no invite #$iid out");
        return $n || $self->dry_run ? 0 : 1;
    }
    die "usage: hearth account invites [<email>] | send <email> <address> | revoke <email> <invite_id>\n" if @args > 1;
    my @who = @args ? ($self->_account_or_die($args[0])) : @{ $self->store->list };
    my (@rows, %out);
    for my $a (@who) {
        my $s = $st->invite_state($a->{account_id});
        my $inv = $st->invites_of($a->{account_id});
        $out{ $a->{email} } = { state => $s, invites => $inv };
        next if !@args && !@$inv;
        push @rows, [ $a->{email}, $_->{address}, $_->{status}, substr("$_->{created_at}", 0, 16), $_->{account} // '' ] for @$inv;
        $self->say("$a->{email}: " . _invite_words($s, 'may invite')) if @args;
    }
    if ($self->opt('json')) { $self->json(\%out); return 0 }
    $self->say(@rows ? table([ 'ACCOUNT', 'INVITED', 'STATE', 'SENT', 'BECAME' ], @rows) : 'no invites sent');
    return 0;
}

# "may invite, 3 of 5 left in any 30 days", "Invites open in 8 days, unlimited (a number set by an administrator)"
sub _invite_words ($s, $open) {
    return ($s->{open} ? $open : ($s->{reason} // 'may not invite') =~ s/\.$//r) . ', ' . ($s->{unlimited} ? 'unlimited' : "$s->{left} of $s->{quota} left in any " . ($s->{window_days} // 30) . ' days')
         . (defined $s->{own} || defined $s->{own_window_days} ? ' (' . (defined $s->{own} && defined $s->{own_window_days} ? 'numbers' : 'a number') . ' set by an administrator)' : '');
}

# the realm's numbers: how many invites every account may send in any so many days (identity 018's table over the config)
sub cmd_invite_settings ($self, @args) {
    my $o = $self->getopts(\@args, 'limit=s', 'days=s', 'default');
    die "usage: hearth account invite-settings [--limit <N>] [--days <D>] | --default\n" if @args || ($o->{default} && (defined $o->{limit} || defined $o->{days}));
    my $st = $self->_standing_ready;
    if (defined $o->{limit} || defined $o->{days} || $o->{default}) {
        my %set = $o->{default} ? (quota => undef, window_days => undef) : ((defined $o->{limit} ? (quota => $o->{limit}) : ()), (defined $o->{days} ? (window_days => $o->{days}) : ()));
        if ($self->dry_run) { $self->say('identity: would set the realm\'s invite numbers: ' . join(', ', map { "$_ " . ($set{$_} // 'the config\'s') } sort keys %set)); return 0 }
        my $who = $ENV{SUDO_USER} // getpwuid($<) // 'root';
        eval { $st->set_invite_settings(%set, by => { email => "$who (hearth account)" }, via => 'cli'); 1 } or die _refusal($@);
    }
    my $s = $st->invite_settings;
    if ($self->opt('json')) { $self->json($s); return 0 }
    $self->say("identity: every account may send $s->{quota} invite" . ($s->{quota} == 1 ? '' : 's') . " in any $s->{window_days} days (plus what its score earns), from its $s->{wait_days}th day");
    $self->say('  ' . ($s->{quota_set} ? 'the number set by an administrator' : 'the number from the config') . " (config: $s->{config_quota}); "
               . ($s->{window_days_set} ? 'the window set by an administrator' : 'the window from the config') . " (config: $s->{config_window_days})"
               . ($s->{enabled} ? '' : '; invites are OFF on this realm (features.login.invites.enabled)'));
    $self->say('  to change them here the database needs identity 018: sudo hearth apply on an identity node') unless $s->{settings_ok};
    return 0;
}

# mail out while limited (identity 020; docs/invites.md "Mail out while limited"): the realm's number
sub cmd_send_settings ($self, @args) {
    my $o = $self->getopts(\@args, 'limit=s', 'default');
    die "usage: hearth account send-settings [--limit <N> | --default]   (recipients a day for a limited account; 0 = nothing goes out)\n" if @args || ($o->{default} && defined $o->{limit});
    my $st = $self->_standing_ready;
    if (defined $o->{limit} || $o->{default}) {
        if ($self->dry_run) { $self->say('identity: would set the mail-out number for a limited account to ' . ($o->{default} ? 'the default' : $o->{limit})); return 0 }
        my $who = $ENV{SUDO_USER} // getpwuid($<) // 'root';
        eval { $st->set_send_settings($o->{default} ? undef : $o->{limit}, by => { email => "$who (hearth account)" }, via => 'cli'); 1 } or die _refusal($@);
    }
    my $s = $st->send_settings;
    if ($self->opt('json')) { $self->json({ %$s, custom => ($s->{custom} ? JSON::PP::true : JSON::PP::false), editable => ($s->{editable} ? JSON::PP::true : JSON::PP::false) }); return 0 }
    $self->say('identity: a limited account may send to ' . ($s->{per_day} ? "at most $s->{per_day} recipient" . ($s->{per_day} == 1 ? '' : 's') . ' a day' : 'nobody (nothing goes out but to whathappened)')
               . ($s->{custom} ? (defined $s->{updated_by} ? ", set by $s->{updated_by}" : ', set by an administrator') . (defined $s->{updated_at} ? " at $s->{updated_at}" : '') . " (the default: $s->{default})" : ' (the default)'));
    $self->say('  accounts in good standing have no limit on mail out; an account\'s own number (send-limit) goes first');
    $self->say('  to change it the database needs identity 020: sudo hearth apply on an identity node') unless $s->{editable};
    return 0;
}

# one account's mail out while limited: its own number, the realm's, or no limit even while limited
sub cmd_send_limit ($self, @args) {
    my $o = $self->getopts(\@args, 'set=s', 'unlimited', 'default');
    my $n = grep { $_ } (defined $o->{set}, $o->{unlimited}, $o->{default});
    die "usage: hearth account send-limit <email> [--set <N> | --unlimited | --default]   (recipients a day while limited; 0 = nothing goes out)\n" unless @args == 1 && $n <= 1;
    my $st = $self->_standing_ready;
    my $a = $self->_account_or_die($args[0]);
    if ($n) {
        my $what = $o->{default} ? "the realm's number" : $o->{unlimited} ? 'no limit even while limited' : "$o->{set} recipients a day while limited";
        if ($self->dry_run) { $self->say("identity: would set the mail out of $a->{email} to $what"); return 0 }
        my $who = $ENV{SUDO_USER} // getpwuid($<) // 'root';
        eval { $st->set_send_limit($a->{account_id}, ($o->{default} ? () : $o->{unlimited} ? (unlimited => 1) : (per_day => $o->{set})), by => { email => "$who (hearth account)" }, via => 'cli'); 1 } or die _refusal($@);
    }
    my $v = $st->send_state($a->{account_id});
    if ($self->opt('json')) { $self->json({ %$v, map { $_ => ($v->{$_} ? JSON::PP::true : JSON::PP::false) } qw(unlimited custom applies editable) }); return 0 }
    $self->say("$a->{email}: " . Hearth::Identity::Standing::send_words($v) . ($v->{applies} ? "; $v->{sent_today} counted today" : ''));
    return 0;
}

sub cmd_standing ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth account standing <email>\n" unless @args == 1;
    my $st = $self->_standing_ready;
    my $a = $self->_account_or_die($args[0]);
    my $v = $st->admin_view($a->{account_id});
    if ($self->opt('json')) { $self->json($v); return 0 }
    $self->say("$a->{email}: " . ($v->{standing} eq 'good' ? 'in good standing' : $v->{standing}) . (defined $v->{standing_reason} ? " -- $v->{standing_reason}" : '') . ", score $v->{score}",
               '  invited by ' . ($v->{invited_by} // 'nobody (an operator made it)') . "; it invited $v->{invited}, its tree below holds $v->{tree}",
               "  limited $v->{counts}{limited} times, banned $v->{counts}{banned}, reinstated $v->{counts}{reinstated}",
               '  invites: ' . _invite_words($v->{invites}, 'open'));
    $self->say('', table([ 'WHEN', 'ACTION', 'FROM', 'TO', 'BY', 'WHY' ], map { [ substr("$_->{at}", 0, 16), $_->{action}, $_->{from_standing}, $_->{to_standing}, $_->{by_email}, $_->{reason} ] } @{ $v->{history} })) if @{ $v->{history} };
    my @ch = grep { $_->{kind} ne 'good-day' } @{ $v->{changes} };
    my ($days, $pts) = (0, 0); for (grep { $_->{kind} eq 'good-day' } @{ $v->{changes} }) { $days++; $pts += $_->{points} }
    $self->say('', "good days: $days, worth $pts points");
    $self->say(table([ 'DAY', 'CHANGE', 'POINTS', 'COUNTS NOW' ], map { [ $_->{day}, $_->{words}, $_->{points}, $_->{now} ] } @ch)) if @ch;
    return 0;
}

sub _set_standing ($self, $to, @args) {
    my $o = $self->getopts(\@args, 'reason=s', 'not-abuse');
    my $verb = { limited => 'limit', banned => 'ban', good => 'reinstate' }->{$to};
    die "usage: hearth account $verb <email> --reason <words>" . ($to eq 'good' ? '' : ' [--not-abuse]') . "\n" unless @args == 1 && defined $o->{reason} && length $o->{reason};
    my $st = $self->_standing_ready;
    my $a = $self->_account_or_die($args[0]);
    if ($self->dry_run) { $self->say("identity: would set $a->{email} $to (it is $a->{standing})"); return 0 }
    my $r = eval { $st->set_standing($a->{account_id}, $to, reason => $o->{reason}, abuse => ($o->{'not-abuse'} ? 0 : 1), by => { email => 'cli' }, via => 'cli') } or die _refusal($@);
    $self->say("identity: $a->{email} is " . ($to eq 'good' ? 'in good standing again' : $to) . " (was $r->{from})");
    $self->say('  ' . ($_->{points} ? "#$_->{account_id} (depth $_->{depth}) loses " . (-$_->{points}) . " points: $_->{before} -> $_->{after}" : "#$_->{account_id} (depth $_->{depth}) loses nothing: its 90-day cap is reached")) for @{ $r->{penalties} };
    $self->say("  #$_->{account_id} (depth $_->{depth}) gets $_->{points} points back: now $_->{after}") for @{ $r->{restored} };
    return 0;
}
sub cmd_limit     ($self, @args) { return $self->_set_standing('limited', @args) }
sub cmd_ban       ($self, @args) { return $self->_set_standing('banned', @args) }
sub cmd_reinstate ($self, @args) { return $self->_set_standing('good', @args) }

sub cmd_credit ($self, $action = '', @args) {
    my $o = $self->getopts(\@args, 'day=s');
    my $st = $self->_standing_ready;
    if ($action eq 'run') {
        die "usage: hearth account credit run [--day <YYYY-MM-DD>]\n" if @args || (defined $o->{day} && $o->{day} !~ /^\d{4}-\d\d-\d\d$/);
        if ($self->dry_run) { $self->say('identity: would count the good days, expire the old invites, limit accounts below 0 and ask for reviews'); return 0 }
        my $n = $st->daily(defined $o->{day} ? (day => $o->{day}) : ());
        if ($self->opt('json')) { $self->json($n); return 0 }
        $self->say($n->{skipped} ? "identity: the daily job is running on another node: $n->{skipped}"
            : "identity: $n->{good_days} good day" . ($n->{good_days} == 1 ? '' : 's') . " counted, $n->{expired} invite" . ($n->{expired} == 1 ? '' : 's') . " expired, $n->{limited} account" . ($n->{limited} == 1 ? '' : 's') . " limited by the score, $n->{reinstated} back in good standing, $n->{reviews} review" . ($n->{reviews} == 1 ? '' : 's') . ' asked for');
        return 0;
    }
    if ($action eq 'rules') {
        if (@args == 2) {
            my ($name, $value) = @args;
            die "identity: no constant '$name' (hearth account credit rules lists them)\n" unless exists Hearth::Identity::Credit::defaults()->{$name};
            die "identity: '$value' is not a number\n" unless $value =~ /^-?\d+(?:\.\d+)?$/;
            if ($self->dry_run) { $self->say("identity: would set $name to $value"); return 0 }
            $self->dbh->do('INSERT INTO identity.scs_rules (name, value) VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value', undef, $name, $value);
            $self->store->_audit(undef, 'credit.rule', { name => $name, value => $value + 0 });
            $self->say("identity: $name is $value now; every score is replayed with it");
            return 0;
        }
        die "usage: hearth account credit rules [<name> <value>]\n" if @args;
        my $r = { %{ $st->rules } };
        my %about = map { $_->[0] => $_->[1] } @{ $self->dbh->selectall_arrayref('SELECT name, about FROM identity.scs_rules') };
        # the table's own number; the realm's number over it (identity 020) is send-settings'
        my $site = $r->{limited_daily_sends};
        $r->{limited_daily_sends} = delete $r->{rules_daily_sends};
        $about{limited_daily_sends} = ($about{limited_daily_sends} // '') . " -- the realm's number now: $site (hearth account send-settings)" if $site != $r->{limited_daily_sends} || defined $st->site_send_value;
        if ($self->opt('json')) { $self->json($r); return 0 }
        $self->say(table([ 'NAME', 'VALUE', 'WHAT' ], map { [ $_, $r->{$_}, $about{$_} // '' ] } sort keys %$r));
        return 0;
    }
    die "usage: hearth account credit run [--day <YYYY-MM-DD>] | rules [<name> <value>]\n";
}

sub cmd_check_schema ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth account check-schema\n" if @args;
    my $bad = $self->store->schema_offenders;
    my $walk = $self->store->owned_rows(0);
    if ($self->opt('json')) { $self->json({ offenders => $bad, cascading => $walk }); return @$bad ? 1 : 0 }
    $self->say(sprintf('%d table%s cascade from identity.accounts: %s', scalar @$walk, @$walk == 1 ? '' : 's', join(', ', map { "$_->{schema}.$_->{table} ($_->{on_delete})" } @$walk) || '-'));
    if (@$bad) {
        $self->say("NOT OK -- tables with an account_id that do not cascade from identity.accounts:", map { "  $_->{schema}.$_->{table}" . ($_->{on_delete} ? " (ON DELETE $_->{on_delete})" : ' (no foreign key)') } @$bad);
        return 1;
    }
    $self->say('ok: every table with an account_id cascades (or SET NULLs) from identity.accounts');
    return 0;
}

# ---- devices and notifications (identity 029; docs/notifications.md) ------------------------------------------------------
# BEGIN devices and notifications

sub _devices_ready ($self) {
    require Hearth::Identity::Devices;
    die "identity: the devices are not in the database yet (identity 029): sudo hearth apply on an identity node\n" unless Hearth::Identity::Devices::ready($self->store);
    return 1;
}
sub _short ($t) { return defined $t ? ($t =~ s/\.\d+//r =~ s/[+-]\d\d(:\d\d)?$//r) : '-' }

sub cmd_devices ($self, @args) {
    my $o = $self->getopts(\@args, 'all');
    my $rm = @args && $args[0] eq 'rm' ? shift @args : undef;
    my $email = shift @args;
    die "usage: hearth account devices <email> [--all] | rm <email> <uuid>\n" unless defined $email && (($rm && @args == 1) || (!$rm && !@args));
    $self->_devices_ready;
    my $a = $self->_find($email);
    if ($rm) {
        my $uuid = shift @args;
        if ($self->dry_run) { $self->say("identity: would remove the device $uuid of $a->{email} and revoke its sessions and tokens"); return 0 }
        my $r = Hearth::Identity::Devices::remove($self->store, $a->{account_id}, $uuid, via => 'cli', by => 'root') or die "identity: $a->{email} has no device $uuid\n";
        if ($self->opt('json')) { $self->json({ device => Hearth::Identity::Devices::row_out($r->{device}), sessions => $r->{sessions} + 0, tokens => $r->{tokens} + 0 }); return 0 }
        $self->say("identity: the device $r->{device}{name} ($uuid) of $a->{email} is removed; $r->{sessions} session" . ($r->{sessions} == 1 ? '' : 's') . " ended, $r->{tokens} token" . ($r->{tokens} == 1 ? '' : 's') . ' revoked');
        return 0;
    }
    my @rows = Hearth::Identity::Devices::list($self->store, $a->{account_id}, all => $o->{all});
    if ($self->opt('json')) { $self->json({ email => $a->{email}, devices => [ map { Hearth::Identity::Devices::row_out($_) } @rows ] }); return 0 }
    $self->say("$a->{email}: " . (@rows ? scalar(@rows) . ' device' . (@rows == 1 ? '' : 's') : 'no devices'));
    $self->say(map { sprintf('  %s  %-8s %s · made %s, last seen %s%s%s', $_->{uuid}, $_->{kind}, $_->{name}, _short($_->{created_at}), _short($_->{last_seen_at}),
                             defined $_->{last_seen_addr} ? " from $_->{last_seen_addr}" : '', defined $_->{revoked_at} ? ' · REMOVED ' . _short($_->{revoked_at}) : '') } @rows);
    return 0;
}

sub cmd_notifications ($self, @args) {
    my $o = $self->getopts(\@args, 'kind=s', 'payload=s', 'device=s', 'last=i');
    my $what = shift @args // 'ls';
    require Hearth::Notifications;
    if ($what eq 'kinds') {
        die "usage: hearth account notifications kinds\n" if @args;
        my $k = Hearth::Notifications::Kinds::describe();
        if ($self->opt('json')) { $self->json({ kinds => $k, max_payload => Hearth::Notifications::Kinds::MAX_PAYLOAD(), expire_days => Hearth::Notifications::EXPIRE_DAYS() }); return 0 }
        for my $r (@$k) {
            $self->say(sprintf('%-15s %s%s', $r->{name}, $r->{about}, $r->{ack} ? ' (the device acknowledges it)' : ''));
            $self->say('                fields: ' . join(', ', map { "$_ ($r->{fields}{$_})" } sort keys %{ $r->{fields} }) . (@{ $r->{required} } ? '; required: ' . join(', ', @{ $r->{required} }) : ''));
        }
        return 0;
    }
    $self->_devices_ready;
    if ($what eq 'purge') {
        die "usage: hearth account notifications purge\n" if @args;
        if ($self->dry_run) { $self->say('identity: would delete the expired notifications and the devices removed ' . Hearth::Identity::Devices::REMOVED_DAYS() . ' days ago'); return 0 }
        my $n = Hearth::Notifications::purge($self->store);
        $self->say("identity: $n->{notifications} expired notification" . ($n->{notifications} == 1 ? '' : 's') . " and $n->{devices} removed device" . ($n->{devices} == 1 ? '' : 's') . ' deleted');
        return 0;
    }
    if ($what eq 'send') {
        my $email = shift @args;
        die "usage: hearth account notifications send <email> --kind <kind> [--payload <json>] [--device <uuid>]\n" unless defined $email && !@args && defined $o->{kind};
        my $a = $self->_find($email);
        my $payload = {};
        if (defined $o->{payload} && length $o->{payload}) {
            $payload = eval { JSON::PP->new->decode($o->{payload}) };
            die "identity: --payload is not JSON: " . Hearth::Util::errmsg($@) . "\n" unless defined $payload;
        }
        # the payload is checked before a dry run says anything
        Hearth::Notifications::Kinds::check($o->{kind}, $payload);
        if ($self->dry_run) { $self->say("identity: would send a $o->{kind} notification to " . ($o->{device} ? "the device $o->{device} of " : 'every device of ') . $a->{email}); return 0 }
        my $r = Hearth::Notifications::notify($self->store, $a->{account_id}, kind => $o->{kind}, payload => $payload, device => $o->{device});
        $self->store->audit($a->{account_id}, 'notification.sent', { kind => $o->{kind}, uuid => $r->{uuid}, devices => $r->{devices}, via => 'cli', by => 'root' });
        if ($self->opt('json')) { $self->json({ %$r, email => $a->{email} }); return 0 }
        $self->say("identity: $o->{kind} notification $r->{uuid} for $a->{email}: " . ($r->{devices} ? "$r->{devices} device" . ($r->{devices} == 1 ? '' : 's') : 'no device (the account has none: nothing stored)'));
        return 0;
    }
    die "usage: hearth account notifications ls [<email>] [--device <uuid>] [--last <count>] | kinds | send <email> --kind <kind> [--payload <json>] [--device <uuid>] | purge\n" unless $what eq 'ls' && @args <= 1;
    my $a = @args ? $self->_find($args[0]) : undef;
    my $dev;
    if (defined $o->{device}) {
        die "identity: --device needs the account: hearth account notifications ls <email> --device <uuid>\n" unless $a;
        $dev = Hearth::Identity::Devices::get($self->store, $a->{account_id}, $o->{device}) or die "identity: $a->{email} has no device $o->{device}\n";
    }
    my @rows = Hearth::Notifications::list($self->store, ($a ? (account_id => $a->{account_id}) : ()), ($dev ? (device_id => $dev->{device_id}) : ()), limit => $o->{last} // 50);
    if ($self->opt('json')) { $self->json({ notifications => [ map { { %{ Hearth::Notifications::item_out($_, payload => 1) }, email => $_->{email}, device => $_->{device}, device_name => $_->{device_name} } } @rows ] }); return 0 }
    $self->say(@rows ? () : 'no notifications' . ($a ? " for $a->{email}" : ''));
    $self->say(map { sprintf('%s  %-14s %s #%d %s · %s · %s%s', _short($_->{created_at}), $_->{kind}, $_->{device_name}, $_->{seq}, $_->{email}, Hearth::Notifications::Kinds::summary($_->{kind}, $_->{payload}),
                             defined $_->{acked_at} ? 'acked ' . _short($_->{acked_at}) : defined $_->{delivered_at} ? 'delivered ' . _short($_->{delivered_at}) : 'waiting', '') } @rows);
    return 0;
}

# what hearth fleet requests run does every minute on a node with this feature (Hearth::Fleet::requests_run): the expired
# notifications and the long-removed devices go. Lines for the journal; nothing when there was nothing to do.
sub minutely ($self) {
    require Hearth::Notifications;
    my $n = Hearth::Notifications::purge($self->store);
    return () unless $n->{notifications} || $n->{devices};
    return ("deleted $n->{notifications} expired notification" . ($n->{notifications} == 1 ? '' : 's') . " and $n->{devices} removed device" . ($n->{devices} == 1 ? '' : 's'));
}
# END devices and notifications

# ---- app passwords (identity 031; docs/login.md "App passwords") -------------------------------------------------------------
sub cmd_app_passwords ($self, @args) {
    my $o = $self->getopts(\@args, 'all');
    my $email = shift @args;
    my $what = shift(@args) // 'ls';
    my $usage = "usage: hearth account app-passwords <email> [ls] [--all] | <email> revoke <id>|--all | <email> require on|off\n";
    die $usage unless defined $email && $what =~ /^(?:ls|revoke|require)$/;
    require Hearth::Identity::AppPasswords;
    my $store = $self->store;
    die "identity: app passwords are not in the database yet (identity 031): sudo hearth apply on an identity node\n" unless Hearth::Identity::AppPasswords::ready($store);
    my $a = $self->_find($email);
    if ($what eq 'revoke') {
        die $usage unless ($o->{all} && !@args) || (!$o->{all} && @args == 1);
        if ($self->dry_run) { $self->say("identity: would revoke " . ($o->{all} ? 'every app password' : "the app password $args[0]") . " of $a->{email}"); return 0 }
        if ($o->{all}) {
            my $n = Hearth::Identity::AppPasswords::revoke_all($store, $a->{account_id}, why => 'revoked by an operator', via => 'cli', by => 'root');
            $self->say("identity: $n app password" . ($n == 1 ? '' : 's') . " of $a->{email} revoked");
            return 0;
        }
        my $r = Hearth::Identity::AppPasswords::revoke($store, $a->{account_id}, $args[0], why => 'revoked by an operator', via => 'cli', by => 'root') or die "identity: $a->{email} has no app password $args[0]\n";
        if ($self->opt('json')) { $self->json(Hearth::Identity::AppPasswords::row_out($r)); return 0 }
        $self->say("identity: the app password $r->{id} (\"$r->{name}\") of $a->{email} is revoked");
        return 0;
    }
    if ($what eq 'require') {
        my $v = lc(shift(@args) // '');
        die $usage unless $v =~ /^(?:on|off)$/ && !@args;
        if ($self->dry_run) { $self->say("identity: would turn the account's own app-password requirement $v for $a->{email}"); return 0 }
        my $p = Hearth::Identity::AppPasswords::set_opt_in($store, $a->{account_id}, $v eq 'on', via => 'cli', by => 'root');
        $self->say("identity: $a->{email}: " . Hearth::Identity::AppPasswords::policy_words($p));
        return 0;
    }
    die $usage if @args;
    my @rows = Hearth::Identity::AppPasswords::list($store, $a->{account_id}, all => $o->{all});
    my $p = Hearth::Identity::AppPasswords::policy($store, $a->{account_id});
    if ($self->opt('json')) {
        $self->json({ email => $a->{email}, items => [ map { Hearth::Identity::AppPasswords::row_out($_) } @rows ],
                      policy => { %{ Hearth::Identity::AppPasswords::policy_out($p, opted_in => Hearth::Identity::AppPasswords::opted_in($store, $a->{account_id})) }, words => Hearth::Identity::AppPasswords::policy_words($p) } });
        return 0;
    }
    $self->say("$a->{email}: " . (@rows ? scalar(@rows) . ' app password' . (@rows == 1 ? '' : 's') : 'no app passwords'));
    $self->say(map { sprintf('  %-4s %s · %s · made %s, last used %s%s%s%s', $_->{id}, $_->{name}, join(', ', @{ $_->{scopes} }), _short($_->{created_at}),
                             defined $_->{last_used_at} ? _short($_->{last_used_at}) : 'never', defined $_->{last_used_addr} ? " from $_->{last_used_addr}" : '',
                             defined $_->{device_name} ? " · device $_->{device_name}" : '', defined $_->{revoked_at} ? ' · REVOKED ' . _short($_->{revoked_at}) : '') } @rows);
    $self->say('  ' . Hearth::Identity::AppPasswords::policy_words($p));
    return 0;
}

# ---- the Vault's availability (identity 034; docs/vault.md) -----------------------------------------------------------------
sub cmd_vault ($self, @args) {
    my $o = $self->getopts(\@args, 'for=s', 'note=s', 'all');
    $o->{for} //= $self->opt('for');      # --for is a global option (Hearth::CLI names it so that it is not read as --force)
    my $what = shift(@args) // '';
    my $usage = "usage: hearth account vault list [<email>] | status <email> | grant <email> --for <1y|6mo|30d|90|0> [--note <words>] | revoke <email>\n";
    die $usage unless $what =~ /^(?:list|status|grant|revoke)$/;
    require Hearth::Identity::Vault; require Hearth::Realm;
    my $store = $self->store;
    die "identity: the Vault's availability is not in the database yet (identity 034): sudo hearth apply on an identity node\n" unless Hearth::Identity::Vault::ready($store);
    my $default = Hearth::Realm::vault($self->config->load)->{available_to_all};
    if ($what eq 'list') {
        die $usage if @args > 1;
        my $a = @args ? $self->_find($args[0]) : undef;
        my $r = Hearth::Identity::Vault::list($store, (defined $a ? (account_id => $a->{account_id}) : ()), limit => 500);
        if ($self->opt('json')) { $self->json({ items => [ map { Hearth::Identity::Vault::row_out($_) } @{ $r->{items} } ], total => $r->{total}, realm_default => ($default ? JSON::PP::true : JSON::PP::false) }); return 0 }
        $self->say('the realm makes the Vault available to every account (vault.available_to_all)') if $default;
        $self->say(@{ $r->{items} } ? () : 'no Vault grants' . ($a ? " for $a->{email}" : ''));
        $self->say(map { sprintf('%-4s %-30s %-8s %s -> %s · by %s%s%s', $_->{grant_id}, $_->{email}, $_->{source}, Hearth::Util::iso_time($_->{starts_at}), defined $_->{ends_at} ? Hearth::Util::iso_time($_->{ends_at}) : 'no end',
                                 length($_->{granted_by}) ? $_->{granted_by} : '?', length($_->{note}) ? " · $_->{note}" : '', defined $_->{revoked_at} ? ' · REVOKED ' . Hearth::Util::iso_time($_->{revoked_at}) : $_->{active} ? ' · active' : ' · ended') } @{ $r->{items} });
        return 0;
    }
    die $usage unless @args == 1;
    my $a = $self->_find($args[0]);
    if ($what eq 'status') {
        my $st = Hearth::Identity::Vault::status($store, $a->{account_id}, realm_default => $default);
        if ($self->opt('json')) { $self->json({ email => $a->{email}, %{ Hearth::Identity::Vault::status_out($st) }, source => $st->{source} }); return 0 }
        $self->say("identity: $a->{email}: the Vault is " . Hearth::Identity::Vault::words($st) . '; enrolled: ' . ($st->{enrolled} ? 'yes' : 'no'));
        return 0;
    }
    if ($what eq 'grant') {
        die "identity: say for how long: --for 30d (minutes, or units y mo w d h m; 0 = no end)\n" unless defined $o->{for};
        my $m = eval { Hearth::Identity::Vault::parse_for($o->{for}) }; die 'identity: ' . Hearth::Util::errmsg($@) . "\n" unless defined $m;
        if ($self->dry_run) { $self->say("identity: would make the Vault available to $a->{email} " . ($m ? 'for ' . Hearth::Duration::minutes_words($m) : 'with no end')); return 0 }
        my $row = eval { Hearth::Identity::Vault::grant($store, $a->{account_id}, for => $o->{for}, note => $o->{note}, by => 'operator', via => 'cli') } or die 'identity: ' . Hearth::Util::errmsg($@) . "\n";
        my $st = Hearth::Identity::Vault::status($store, $a->{account_id}, realm_default => $default);
        if ($self->opt('json')) { $self->json({ grant => Hearth::Identity::Vault::row_out($row), email => $a->{email}, %{ Hearth::Identity::Vault::status_out($st) } }); return 0 }
        $self->say("identity: $a->{email}: the Vault is " . Hearth::Identity::Vault::words($st) . ' (grant ' . $row->{grant_id} . ')');
        return 0;
    }
    die $usage if $o->{for};
    if ($self->dry_run) { $self->say("identity: would take the Vault away from $a->{email}"); return 0 }
    my $n = Hearth::Identity::Vault::revoke($store, $a->{account_id}, by => 'operator', via => 'cli', note => $o->{note});
    my $st = Hearth::Identity::Vault::status($store, $a->{account_id}, realm_default => $default);
    if ($self->opt('json')) { $self->json({ email => $a->{email}, revoked => $n + 0, %{ Hearth::Identity::Vault::status_out($st) } }); return 0 }
    $self->say("identity: $a->{email}: " . ($n ? "$n grant" . ($n == 1 ? '' : 's') . ' ended' : 'no grant was running') . '; the Vault is ' . Hearth::Identity::Vault::words($st));
    return 0;
}

sub _find ($self, $email) {
    die "identity: '$email' is not an email address\n" unless _email_ok($email);
    return $self->store->find($email) // die "identity: no account with the email $email\n";
}
# the account whose own domain an address is at (shop@ann.example.com -> ann@example.com), or undef
sub _own_domain_owner ($self, $address) {
    my ($domain) = lc($address // '') =~ /^[^\s@]+@([^\s@]+\.[^\s@]+)$/ or return undef;
    # a dotted local part (ann.smith@example.com owns ann.smith.example.com): try every split
    my @parts = split /\./, $domain;
    for my $i (1 .. $#parts) {
        my $a = $self->store->find(join('.', @parts[0 .. $i - 1]) . '@' . join('.', @parts[$i .. $#parts]));
        return $a if $a && $a->{status} eq 'active';
    }
    return undef;
}
sub _email_ok ($e) { return defined $e && $e =~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/ ? 1 : 0 }

# ---- import: accounts another system made, passwords and all -------------------------------------
#
# One JSON object per line on stdin:
#   {"email":"ann@example.com","name":"Ann","roles":["user"],"status":"active",
#    "password_hash":"$argon2id$v=19$...","aliases":[{"address":"shop@example.com","enabled":false},
#    {"address":"@example.com"},{"address":"old@example.com","forward_to":"ann@elsewhere.example"}]}
# The hash is stored as it is (sha512-crypt, sha256-crypt, bcrypt, yescrypt, argon2*): the login and
# Dovecot check whatever kind it is, so nobody resets a password. An account that exists is left as it
# is (its missing aliases are still added); a bad line is reported and skipped; exit 1 if any was.
# A line without a password_hash key (null is one) is aliases only, for an account that is here already --
# what an exporter writes for the aliases under one domain that belong to an account of another; the
# account missing is a fault of that line.
sub cmd_import ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth account import [--dry-run] < accounts.jsonl\n" if @args;
    my $dry = $self->dry_run;
    my $store = $self->store;
    my %known = map { $_->{role} => 1 } $store->known_roles;
    my %n = (created => 0, existed => 0, aliases => 0, bad => 0);
    my %would;     # --dry-run: the accounts the lines above would have created
    my $line = 0;
    while (my $raw = <STDIN>) {
        $line++;
        next unless $raw =~ /\S/;
        my $r = eval { JSON::PP->new->utf8->decode($raw) };     # stdin is bytes
        my @bad;
        push @bad, 'not a JSON object' unless ref $r eq 'HASH';
        if (ref $r eq 'HASH') {
            push @bad, "email '" . ($r->{email} // '') . "' is not an email address" unless _email_ok($r->{email});
            push @bad, 'password_hash is not a hash this realm can check (sha512-crypt, sha256-crypt, bcrypt, yescrypt, argon2)' if defined $r->{password_hash} && !Hearth::Identity::Password::kind_of($r->{password_hash});
            push @bad, "status '$r->{status}' is not active, disabled or archived" if defined $r->{status} && $r->{status} !~ /^(active|disabled|archived)$/;
            push @bad, 'roles must be a list' if defined $r->{roles} && ref $r->{roles} ne 'ARRAY';
            push @bad, "unknown role '$_' (hearth account roles)" for grep { !$known{$_} } @{ ref $r->{roles} eq 'ARRAY' ? $r->{roles} : [] };
            push @bad, 'aliases must be a list of { address, enabled, forward_to }' if defined $r->{aliases} && ref $r->{aliases} ne 'ARRAY';
            for my $a (@{ ref $r->{aliases} eq 'ARRAY' ? $r->{aliases} : [] }) {
                push @bad, 'an alias is not an object' and next unless ref $a eq 'HASH';
                push @bad, "alias address '" . ($a->{address} // '') . "' is not an address or \@domain" unless defined $a->{address} && ($a->{address} =~ /^\@[^\s@]+\.[^\s@]+$/ || _email_ok($a->{address}));
                push @bad, "forward_to '$a->{forward_to}' is not an email address" if defined $a->{forward_to} && !_email_ok($a->{forward_to});
            }
        }
        if (@bad) { $n{bad}++; $self->say_err("line $line: " . join('; ', @bad)); next }
        my $email = lc $r->{email};
        my $have = $store->find($email);
        my $roles = ref $r->{roles} eq 'ARRAY' ? $r->{roles} : ['user'];
        my $status = $r->{status} // 'active';
        if (!exists $r->{password_hash}) {
            # no password_hash key at all (null is one): an alias-only line -- aliases for an account that is here already
            # (an exporter writes one for what sits under a domain but belongs to an account of another domain)
            if ($have) { $n{existed}++; $self->say("$email: exists (aliases only)") }
            elsif ($dry && $would{$email}) { $n{existed}++; $self->say("$email: would exist by then (created above; aliases only)") }
            else { $n{bad}++; $self->say_err("line $line: $email: no such account here and no password_hash: import the account first (an account without a password takes \"password_hash\": null)"); next }
        }
        elsif ($have) { $n{existed}++; $self->say("$email: exists, left as it is") }
        elsif ($dry) { $would{$email} = 1; $n{created}++; $self->say("$email: would create" . (@$roles ? " (roles @$roles)" : '') . (defined $r->{password_hash} ? ', password kept (' . Hearth::Identity::Password::kind_of($r->{password_hash}) . ')' : ', no password') . ($status ne 'active' ? ", $status" : '')) }
        else {
            my $id = eval { $store->create(email => $email, display_name => (defined $r->{name} && length $r->{name} ? $r->{name} : undef), secret_hash => $r->{password_hash}, roles => $roles, admin_second_factor => $self->admin_factor_on) };
            if (!defined $id) { $n{bad}++; $self->say_err("line $line: $email: " . errmsg($@)); next }
            $store->set_status($id, $status) if $status ne 'active';
            $n{created}++;
            $self->say("$email: created (#$id" . (@$roles ? ", roles @$roles" : '') . (defined $r->{password_hash} ? ', password kept (' . Hearth::Identity::Password::kind_of($r->{password_hash}) . ')' : ', no password') . ($status ne 'active' ? ", $status" : '') . ')');
            $have = { account_id => $id, email => $email };
        }
        for my $a (@{ ref $r->{aliases} eq 'ARRAY' ? $r->{aliases} : [] }) {
            my $addr = lc $a->{address};
            if ($store->find_alias($addr)) { next }
            if (!$dry && $have) {
                my $ok = eval { $store->add_alias($have->{account_id}, $addr, $a->{forward_to}); 1 };
                if (!$ok) { $n{bad}++; $self->say_err("line $line: alias $addr: " . errmsg($@)); next }
                $store->set_alias_enabled($addr, 0) if defined $a->{enabled} && !$a->{enabled};
            }
            $n{aliases}++;
            $self->say("  alias $addr" . (defined $a->{forward_to} ? " -> $a->{forward_to}" : '') . ((defined $a->{enabled} && !$a->{enabled}) ? ' (paused)' : '') . ($dry ? ' would be added' : ''));
        }
    }
    $self->say(($dry ? 'would create ' : 'created ') . "$n{created} account" . ($n{created} == 1 ? '' : 's') . ", $n{existed} existed, $n{aliases} alias" . ($n{aliases} == 1 ? '' : 'es') . ($dry ? ' to add' : ' added') . ($n{bad} ? ", $n{bad} line" . ($n{bad} == 1 ? '' : 's') . ' skipped' : ''));
    return $n{bad} ? 1 : 0;
}

1;
