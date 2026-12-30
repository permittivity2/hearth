package Hearth::Identity::Security;
# The realm's sign-in security settings (docs/login.md "Sign-in security settings"; the security review of 2026-12-30):
# one set of knobs an administrator changes on the admin page's Settings ("Sign-in security"), over the API
# (security-settings / set-security-settings, hearth-cli `admin security show|set`) or as root (`hearth account
# security`). Each lives in identity.settings (identity 019) under its own name and is read before the config file
# (features.login.max_failures / max_failures_account, where there is a config key), else its default:
#
#   client_failures    10    failed sign-ins from one client address in client_minutes before it is refused (3..1000)
#   client_minutes     15    that window, in minutes (3..1440)
#   account_failures   50    failed sign-ins for one account from every client in account_minutes (3..100000, and never
#                            below client_failures: the account's count is the one anyone can trip)
#   account_minutes    15    that window (3..1440)
#   reset_revokes_tokens    on   what a forgot-password reset takes besides every session: personal API tokens,
#   reset_revokes_apps      on   connected apps (their tokens and refresh tokens: the phone apps sign in again),
#   reset_revokes_browsers  on   trusted browsers
#   revoke_all_default off   the account page's "Also disconnect apps ..." box ticked by default (and the API's
#                            change-password revoke_all when the body does not say)
#   weak_check         on    refuse common, derived and keyboard passwords (Hearth::Identity::Password::weak)
#   min_length         10    the shortest password a person or an administrator may choose (8..128)
#   notice_window_hours 6    the security notices (Hearth::Security::Notice): after the first notice mail, further events
#                            within this many hours fold into one follow-up mail sent when it ends (1..48)
#   notice_new_place   on    a notice for a sign-in from a new place (a network and a browser not seen in 30 days)
#   app_passwords_enforce   off   whose MAIN password IMAP, SMTP submission, CalDAV/CardDAV and WebDAV refuse, so that only
#                            app passwords work there (Hearth::Identity::AppPasswords; identity 031/032): off = no account
#                            but those that opt in themselves (the default since identity 032), second_factor = every
#                            account with a second factor, all = every account
#   app_passwords_grace_days 14  the days the main password still works there after the requirement starts (0..90; 0 = none):
#                            each use mails a notice, at most one a day
#
# and, read-only here, session_ids_hashed (`sudo hearth account sessions hash` turns it on). Changing any of them on the
# page or over the API needs a fresh second-factor code (Hearth::Identity::StepUp, purpose settings.security); root's
# verb needs none. Every change is audited settings.changed { name, from, to } on the account that made it.
use v5.36;
use JSON::PP ();
use Hearth::Util ();

use constant PURPOSE => 'settings.security';
use constant FIELDS => [
    { key => 'client_failures',        name => 'signin_client_failures',   kind => 'int',  default => 10, min => 3, max => 1000,   config => 'max_failures' },
    { key => 'client_minutes',         name => 'signin_client_minutes',    kind => 'int',  default => 15, min => 3, max => 1440 },
    { key => 'account_failures',       name => 'signin_account_failures',  kind => 'int',  default => 50, min => 3, max => 100000, config => 'max_failures_account' },
    { key => 'account_minutes',        name => 'signin_account_minutes',   kind => 'int',  default => 15, min => 3, max => 1440 },
    { key => 'reset_revokes_tokens',   name => 'reset_revokes_tokens',     kind => 'bool', default => 1 },
    { key => 'reset_revokes_apps',     name => 'reset_revokes_apps',       kind => 'bool', default => 1 },
    { key => 'reset_revokes_browsers', name => 'reset_revokes_browsers',   kind => 'bool', default => 1 },
    { key => 'revoke_all_default',     name => 'password_change_revoke_all', kind => 'bool', default => 0 },
    { key => 'weak_check',             name => 'password_weak_check',      kind => 'bool', default => 1 },
    { key => 'min_length',             name => 'password_min_length',      kind => 'int',  default => 10, min => 8, max => 128 },
    # the security notices (Hearth::Security::Notice; identity 030)
    { key => 'notice_window_hours',    name => 'security_notice_window_hours', kind => 'int', default => 6, min => 1, max => 48 },
    { key => 'notice_new_place',       name => 'security_notice_new_place', kind => 'bool', default => 1 },
    # app passwords (identity 031): the same names identity.app_password_state() reads
    { key => 'app_passwords_enforce',    name => 'app_passwords_enforce',    kind => 'enum', default => 'off', values => [qw(second_factor all off)] },
    { key => 'app_passwords_grace_days', name => 'app_passwords_grace_days', kind => 'int',  default => 14, min => 0, max => 90 },
];
my %BY_KEY = map { $_->{key} => $_ } @{ +FIELDS };
sub field ($key) { return $BY_KEY{$key} }
sub keys_all () { return map { $_->{key} } @{ +FIELDS } }

# what a field says in words, for the audit's readers and the CLI
use constant WORDS => {
    client_failures => 'failed sign-ins per client address', client_minutes => 'the client window (minutes)',
    account_failures => 'failed sign-ins per account', account_minutes => 'the account window (minutes)',
    reset_revokes_tokens => 'a reset revokes personal API tokens', reset_revokes_apps => 'a reset disconnects apps',
    reset_revokes_browsers => 'a reset forgets trusted browsers', revoke_all_default => 'the password change\'s "also disconnect" box ticked by default',
    weak_check => 'easy passwords refused', min_length => 'the shortest password',
    notice_window_hours => 'the security notices\' window (hours)', notice_new_place => 'a notice for a sign-in from a new place',
    app_passwords_enforce => 'whose main password mail, calendar and file programs refuse (second_factor, all, off)', app_passwords_grace_days => 'the days the main password still works there',
};

sub _login_cfg ($hearth) { my $f = ref $hearth eq 'HASH' && ref $hearth->{features} eq 'HASH' ? $hearth->{features}{login} : undef; return ref $f eq 'HASH' ? $f : {} }
sub _stored ($store) { return ($store && $store->can('settings_cols') && $store->can('dbh') && eval { $store->settings_cols }) ? 1 : 0 }

# a value checked against its field: (value) or dies with the sentence; undef, '', 'default' (and JSON null) = undef (the default again)
sub parse ($key, $v) {
    my $f = field($key) or die "no such setting: $key (one of " . join(', ', keys_all()) . ")\n";
    return undef if !defined $v || (!ref $v && ($v =~ /^\s*$/ || lc($v =~ s/^\s+|\s+$//gr) eq 'default'));
    if ($f->{kind} eq 'bool') {
        return ($v ? 1 : 0) if JSON::PP::is_bool($v);
        die "$key is true or false (or default)\n" if ref $v;
        my $t = lc($v =~ s/^\s+|\s+$//gr);
        return 1 if $t =~ /^(?:1|true|yes|on)$/;
        return 0 if $t =~ /^(?:0|false|no|off)$/;
        die "$key is true or false (or default)\n";
    }
    if ($f->{kind} eq 'enum') {
        my $t = !ref $v ? lc($v =~ s/^\s+|\s+$//gr) =~ tr/-/_/r : '';
        return $t if grep { $_ eq $t } @{ $f->{values} };
        die "$key is one of " . join(', ', @{ $f->{values} }) . " (or default)\n";
    }
    die "$key is a whole number, $f->{min} to $f->{max} (or default)\n" unless !ref $v && "$v" =~ /^\s*(\d{1,7})\s*$/ && $1 >= $f->{min} && $1 <= $f->{max};
    return $1 + 0;
}
# a stored or configured value, quietly: undef when it does not parse
sub _quiet ($key, $v) { my $r = eval { parse($key, $v) }; return $r }

sub _rows ($store) {
    return {} unless _stored($store);
    my @names = map { $_->{name} } @{ +FIELDS };
    my $rows = eval { $store->dbh->selectall_arrayref('SELECT name, value, updated_by, to_char(updated_at AT TIME ZONE \'UTC\', \'YYYY-MM-DD"T"HH24:MI:SS"Z"\') AS updated_at FROM identity.settings WHERE name IN (' . join(', ', ('?') x @names) . ')', { Slice => {} }, @names) } // [];
    return { map { $_->{name} => $_ } @$rows };
}

# The settings as they hold now: { <key> => value (numbers; bools 0/1), from => { <key> => realm|config|default },
# defaults => {..}, bounds => { <key> => { min, max } }, custom (any set here), updated_at, updated_by, stored (identity 019
# is there), session_ids_hashed }. A store that cannot answer (a fake, an older database) gives the config's and the defaults.
sub current ($store, $hearth = {}) {
    my $cfg = _login_cfg($hearth);
    my $rows = _rows($store);
    my (%v, %from, %defaults, %bounds, $at, $by);
    for my $f (@{ +FIELDS }) {
        my $k = $f->{key};
        $defaults{$k} = $f->{default};
        $bounds{$k} = { min => $f->{min}, max => $f->{max} } if $f->{kind} eq 'int';
        my $r = $rows->{ $f->{name} };
        my $rv = $r ? _quiet($k, $r->{value}) : undef;
        my $cv = defined $f->{config} ? _quiet($k, $cfg->{ $f->{config} }) : undef;
        if (defined $rv) { ($v{$k}, $from{$k}) = ($rv, 'realm'); $at = $r->{updated_at} if !defined $at || ($r->{updated_at} // '') gt $at; $by = $r->{updated_by} if length($r->{updated_by} // '') }
        elsif (defined $cv) { ($v{$k}, $from{$k}) = ($cv, 'config') }
        else { ($v{$k}, $from{$k}) = ($f->{default}, 'default') }
    }
    my $hashed = ($store && $store->can('sessions_hashed')) ? (eval { $store->sessions_hashed } // 0) : 0;
    return { %v, from => \%from, defaults => \%defaults, bounds => \%bounds, custom => ((grep { $_ eq 'realm' } values %from) ? 1 : 0),
             updated_at => $at, updated_by => $by, stored => _stored($store), session_ids_hashed => ($hashed ? 1 : 0) };
}

# What a change would be, checked before any code is asked for (a typo must not spend a code): \%given (key => value as
# typed; undef/'default' = back to the config's or the default) -> \%to of the keys given, or dies with the sentence.
# Unknown keys are refused; the account's count may not end up below the client's.
sub prepare ($store, $hearth, $given) {
    die "nothing to set: give one or more of " . join(', ', keys_all()) . "\n" unless ref $given eq 'HASH' && %$given;
    my %to;
    for my $k (sort keys %$given) { die "no such setting: $k (one of " . join(', ', keys_all()) . ")\n" unless field($k); $to{$k} = parse($k, $given->{$k}) }
    my $now = current($store, $hearth);
    my $after = sub ($k) { return exists $to{$k} ? ($to{$k} // _fallback($k, $hearth)) : $now->{$k} };
    die 'failed sign-ins per account (' . $after->('account_failures') . ') may not be below the per-client number (' . $after->('client_failures') . "): the account's count is the one anyone can trip\n"
        if $after->('account_failures') < $after->('client_failures');
    return \%to;
}
# a key's value when the realm's setting goes: the config's, else the default
sub _fallback ($k, $hearth) { my $f = field($k); my $cv = defined $f->{config} ? _quiet($k, _login_cfg($hearth)->{ $f->{config} }) : undef; return $cv // $f->{default} }

# Write a prepared change (prepare's \%to): by => { account_id, email }, via => page|api|cli. Each key whose value changes is
# audited settings.changed { name, from, to, (default: true), via, by } on by's account. Answers current() after it.
sub apply ($store, $hearth, $to, %o) {
    die "the realm's settings are not in the database yet (identity 019): sudo hearth apply on an identity node\n" unless _stored($store);
    my $before = current($store, $hearth);
    my $by = ref $o{by} eq 'HASH' ? $o{by} : {};
    my $who = $by->{email} // $o{via} // '';
    my $dbh = $store->dbh;
    $dbh->begin_work;
    eval {
        for my $k (sort keys %$to) {
            my $f = field($k);
            if (defined $to->{$k}) { $dbh->do('INSERT INTO identity.settings (name, value, updated_at, updated_by) VALUES (?, ?, now(), ?) ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by', undef, $f->{name}, $to->{$k}, $who) }
            else { $dbh->do('DELETE FROM identity.settings WHERE name = ?', undef, $f->{name}) }
        }
        $dbh->commit; 1;
    } or do { my $e = $@; eval { $dbh->rollback }; die Hearth::Util::errmsg($e) . "\n" };
    my $after = current($store, $hearth);
    for my $k (sort keys %$to) {
        next if "$before->{$k}" eq "$after->{$k}" && $before->{from}{$k} eq $after->{from}{$k};
        my $f = field($k);
        my $show = sub ($v) { $f->{kind} eq 'bool' ? ($v ? JSON::PP::true : JSON::PP::false) : $f->{kind} eq 'enum' ? "$v" : $v + 0 };
        eval { $store->audit($by->{account_id}, 'settings.changed', { name => $f->{name}, from => $show->($before->{$k}), to => $show->($after->{$k}),
                                                                       ($after->{from}{$k} ne 'realm' ? (default => JSON::PP::true) : ()),
                                                                       (defined $o{via} ? (via => $o{via}) : ()), (defined $by->{email} ? (by => $by->{email}) : ()) }) };
    }
    return $after;
}

# the JSON the API answers (and `hearth account security --json` prints): the values flat, bools as JSON booleans
sub json ($v) {
    my %out;
    for my $f (@{ +FIELDS }) { $out{ $f->{key} } = $f->{kind} eq 'bool' ? ($v->{ $f->{key} } ? JSON::PP::true : JSON::PP::false) : $f->{kind} eq 'enum' ? "$v->{ $f->{key} }" : $v->{ $f->{key} } + 0 }
    my %defaults = map { $_->{key} => ($_->{kind} eq 'bool' ? ($_->{default} ? JSON::PP::true : JSON::PP::false) : $_->{kind} eq 'enum' ? $_->{default} : $_->{default} + 0) } @{ +FIELDS };
    return { %out, from => { %{ $v->{from} } }, defaults => \%defaults, bounds => { map { $_ => { min => $v->{bounds}{$_}{min} + 0, max => $v->{bounds}{$_}{max} + 0 } } keys %{ $v->{bounds} } },
             custom => ($v->{custom} ? JSON::PP::true : JSON::PP::false), updated_at => $v->{updated_at}, updated_by => (length($v->{updated_by} // '') ? $v->{updated_by} : undef),
             stored => ($v->{stored} ? JSON::PP::true : JSON::PP::false), session_ids_hashed => ($v->{session_ids_hashed} ? JSON::PP::true : JSON::PP::false) };
}

# the settings in a few lines of words (the CLI, the page's summary)
sub lines ($v) {
    my $yes = sub ($b) { $b ? 'yes' : 'no' };
    my $src = sub ($k) { $v->{from}{$k} eq 'realm' ? '' : $v->{from}{$k} eq 'config' ? ' (the config file)' : ' (the default)' };
    return ("sign-in refused after $v->{client_failures} failures from one client address in $v->{client_minutes} minutes" . $src->('client_failures'),
            "  and after $v->{account_failures} failures for one account from every client in $v->{account_minutes} minutes" . $src->('account_failures'),
            'a forgot-password reset also revokes: personal API tokens ' . $yes->($v->{reset_revokes_tokens}) . ', apps ' . $yes->($v->{reset_revokes_apps}) . ', trusted browsers ' . $yes->($v->{reset_revokes_browsers}),
            'the password change\'s "also disconnect apps, tokens, browsers" ticked by default: ' . $yes->($v->{revoke_all_default}),
            "passwords: at least $v->{min_length} characters, easy ones refused: " . $yes->($v->{weak_check}),
            "security notices: further events within $v->{notice_window_hours} hours of a notice fold into one follow-up mail; a notice for a sign-in from a new place: " . $yes->($v->{notice_new_place}),
            'app passwords required on mail, calendars, contacts and files (the main password refused there) for: ' . ({ second_factor => 'every account with a second factor', all => 'every account', off => 'no account but those that opt in' }->{ $v->{app_passwords_enforce} } // $v->{app_passwords_enforce})
              . ($v->{app_passwords_enforce} eq 'off' ? '' : '; the main password still works there for ' . ($v->{app_passwords_grace_days} ? "$v->{app_passwords_grace_days} days" : 'no days') . ' after the requirement starts') . $src->('app_passwords_enforce'),
            'session ids stored hashed: ' . $yes->($v->{session_ids_hashed}) . ($v->{session_ids_hashed} ? '' : ' (sudo hearth account sessions hash, once every node runs 0.132 or later)'),
            ($v->{custom} && $v->{updated_by} ? ("last set by $v->{updated_by}" . ($v->{updated_at} ? " at $v->{updated_at}" : '')) : ()));
}

# what a password door asks (the page, the API, the invitations): { min, weak } -- quietly the defaults when nothing answers
sub password_policy ($store, $hearth = {}) {
    my $v = eval { current($store, $hearth) } // { min_length => field('min_length')->{default}, weak_check => 1 };
    return { min => $v->{min_length}, weak => $v->{weak_check} };
}

1;
