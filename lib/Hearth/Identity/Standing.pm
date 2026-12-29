package Hearth::Identity::Standing;
use v5.36;
use Digest::SHA qw(sha256_hex);
use JSON::PP ();
use POSIX ();
use Hearth::Util ();
use Hearth::Identity::Invites ();
use Hearth::Identity::Credit ();

# Invites, the account's standing and the social credit score in the suite's database (schema identity 015;
# docs/invites.md). One object per database handle, like Hearth::Identity::Store; the login, the API, the apps' page
# header and `hearth account` all go through here, so they never disagree. The rules themselves are plain functions
# (Hearth::Identity::Invites: the similar-address key and the refusals; Hearth::Identity::Credit: the arithmetic).
#
#   new(dbh => $dbh, cfg => \%config | sub { \%config }, mailer => $mailer, now => sub { time })
#   table_ok                                      is schema identity 015 in the database (checked once a minute until it is)
#   invite_state($id)                             { open, left, quota, limit, used, window_days, next_free_in_days, next_free_at, opens_in_days,
#                                                   reason, score, unlimited, own, own_window_days, default_quota, admin, wait_days_left }: may this
#                                                   account invite now -- at most `quota` invites in any trailing `window_days` days (identity 018)
#   set_invite_limit($id, limit => N|''|undef, days => D|0|undef, by => ..., via => ...)   the account's own count per window
#                                                 (0 = unlimited) and window; empty = the suite's; audited; { from, to, from_days, to_days, state }
#   set_invite_allowance($id, $left | undef, days => D, ...)   the same, the older way: $left the count, undef (no days) = both the suite's
#   settings  invite_settings  set_invite_settings(quota => N, window_days => D, by => ...)   the suite's numbers (config, then identity 018's table)
#   invite_bar($id)                               the page header's few facts (undef before the migration)
#   send_invite($id, $address, via => ...)        { invite_id, address, link, mailed, expires_at, left } or dies { status, error }
#   invites_of($id)  revoke_invite($id, $invite_id)  invite_by_token($raw)
#   accept_invite($raw, name => ..., password_hash => ..., display_name => ..., client => ...)   the new account's id, or dies { status, error }
#   set_standing($id, 'limited'|'banned'|'good', reason => ..., by => { account_id, email }, abuse => 1, auto => 0)
#                                                 { event_id, from, to, penalties => [...], restored => [...] }, or dies { status, error }
#   history($id)  counts($id)  summary($id)  admin_view($id)
#   events_of($id)  score_of($id)  rules  perks
#   daily(day => 'YYYY-MM-DD')                    the day's job: good days, expired invites, the score's limits, the reviews
#   write_to_admins($id, $text)                   a banned (or limited) account's words to whathappened@<base_domain>
#
# A refusal dies with a hash { status => 400|403|404|409, error => 'the sentence' }: the page shows the sentence, the
# API answers it with the status, the CLI prints it.

use constant DAY => 86400;
# identity.accounts.invite_quota (identity 016): -1 is unlimited; and what `left` reads for an unlimited account -- a
# number, so a client that only knows `left` (the phone apps) still shows an open box; `unlimited` says the truth
use constant UNLIMITED => -1;
use constant UNLIMITED_LEFT => 999;

sub new ($class, %o) { return bless { dbh => $o{dbh}, cfg => $o{cfg} // {}, mailer => $o{mailer}, now => $o{now} }, $class }
sub dbh ($self) { $self->{dbh} }
sub cfg ($self) { return ref $self->{cfg} eq 'CODE' ? $self->{cfg}->() : $self->{cfg} }
sub bd ($self) { return lc($self->cfg->{base_domain} // 'localhost') }
# the moment a score is read at: a minute ahead of this clock, so a row the database stamped a moment ago (its clock, its
# fractions of a second) always counts
sub now ($self) { return $self->{now} ? $self->{now}->() : time + 60 }
sub login_base ($self) { return 'https://login.' . $self->bd }
sub account_url ($self) { return 'https://account.' . $self->bd . '/' }
sub mailer ($self) { return $self->{mailer} //= do { require Hearth::Mailer; Hearth::Mailer->for_suite($self->cfg) } }

sub refuse ($status, $error) { die { status => $status, error => $error } }
# the sentence of a refusal (or of any error) for a page or a terminal
sub error_text ($e) { return ref $e eq 'HASH' ? ($e->{error} // 'refused') : Hearth::Util::errmsg($e) }

sub table_ok ($self) {
    return 1 if $self->{table_ok};
    return 0 if defined $self->{table_checked} && time - $self->{table_checked} < 60;
    $self->{table_checked} = time;
    my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT to_regclass('identity.scs_rules') IS NOT NULL") };
    return $self->{table_ok} = $ok ? 1 : 0;
}

# ---- reading ------------------------------------------------------------------------------------------------------

sub account ($self, $id) {
    return undef unless defined $id && $id =~ /^\d+$/;
    return $self->{dbh}->selectrow_hashref(<<'SQL', undef, $id);
SELECT account_id, email, display_name, status, standing, standing_reason, recovery_email, invited_by,
       extract(epoch FROM standing_at)::float8 AS standing_epoch, extract(epoch FROM created_at)::float8 AS created_epoch, created_at, standing_at
  FROM identity.accounts WHERE account_id = ?
SQL
}
sub account_by_email ($self, $email) {
    my ($id) = $self->{dbh}->selectrow_array('SELECT account_id FROM identity.accounts WHERE lower(email) = lower(?)', undef, $email // '');
    return defined $id ? $self->account($id) : undef;
}
# the constants (identity.scs_rules over Credit's defaults), with limited_daily_sends the suite's number an administrator
# set (identity 020, identity.settings) when there is one -- what the mails and pages say to everyone; rules_daily_sends
# keeps the table's own number (the default "Back to the default" goes back to)
sub rules ($self) {
    my %t = map { $_->[0] => $_->[1] } @{ $self->{dbh}->selectall_arrayref('SELECT name, value::float8 FROM identity.scs_rules') };
    my $r = Hearth::Identity::Credit::rules(\%t);
    $r->{rules_daily_sends} = $r->{limited_daily_sends};
    my $site = $self->site_send_value;
    $r->{limited_daily_sends} = $site if defined $site;
    return $r;
}
# the same for one account: limited_daily_sends its own number when an administrator set one, sends_unlimited when its
# clamp is lifted -- what its own page, its mails and the admin page's buttons say about it
sub rules_for ($self, $id) {
    my $r = $self->rules;
    my $own = $self->send_override($id);
    if (defined $own) { if ($own == UNLIMITED) { $r->{sends_unlimited} = 1 } else { $r->{limited_daily_sends} = $own } }
    return $r;
}
sub perks ($self) { return $self->{dbh}->selectall_arrayref('SELECT min_score::float8 AS min_score, extra_invites, storage_gb, arrears, about FROM identity.perks ORDER BY min_score', { Slice => {} }) }
sub events_of ($self, $id) {
    return $self->{dbh}->selectall_arrayref(<<'SQL', { Slice => {} }, $id);
SELECT event_id, kind, extract(epoch FROM at)::float8 AS at, day::text AS day, points::float8 AS points, streak, depth, cause, cause_account, undoes, note
  FROM identity.scs_events WHERE account_id = ? ORDER BY at, event_id
SQL
}
sub score_of ($self, $id, $r = undef) { return Hearth::Identity::Credit::score($self->events_of($id), $self->now, $r // $self->rules) }

sub history ($self, $id) {
    return $self->{dbh}->selectall_arrayref(<<'SQL', { Slice => {} }, $id);
SELECT e.event_id, e.action, e.from_standing, e.to_standing, e.reason, e.abuse, e.by_email, e.at, extract(epoch FROM e.at)::float8 AS at_epoch
  FROM identity.standing_events e WHERE e.account_id = ? ORDER BY e.at DESC, e.event_id DESC
SQL
}
sub counts ($self, $id) {
    my ($l, $b, $r) = $self->{dbh}->selectrow_array(<<'SQL', undef, $id);
SELECT count(*) FILTER (WHERE action IN ('limit', 'auto-limit')), count(*) FILTER (WHERE action = 'ban'), count(*) FILTER (WHERE action = 'reinstate')
  FROM identity.standing_events WHERE account_id = ?
SQL
    return { limited => $l + 0, banned => $b + 0, reinstated => $r + 0 };
}

# ---- invites ------------------------------------------------------------------------------------------------------

sub taken ($self, $key) {
    my ($n) = $self->{dbh}->selectrow_array("SELECT count(*) FROM identity.invites WHERE address_key = ? AND (status = 'accepted' OR (status = 'sent' AND expires_at > now()))", undef, $key);
    return $n ? 1 : 0;
}
sub expire_invites ($self) {
    my $n = $self->{dbh}->do("UPDATE identity.invites SET status = 'expired' WHERE status = 'sent' AND expires_at <= now()");
    return $n eq '0E0' ? 0 : $n + 0;
}
# the domains no invite may go to: the base domain, the mail domains, the zones of the config and the zones the suite's
# DNS serves (PowerDNS's table in the suite's database, when it is there and readable)
sub managed ($self) {
    my @zones = eval { map { $_->[0] } @{ $self->{dbh}->selectall_arrayref("SELECT lower(name) FROM pdns.domains") } };
    return Hearth::Identity::Invites::managed_domains($self->cfg, @zones);
}
# every invite the account has out or accepted, ever (an invite that ran out unused or was withdrawn gives its place back)
sub used ($self, $id) {
    my ($n) = $self->{dbh}->selectrow_array("SELECT count(*) FROM identity.invites WHERE account_id = ? AND (status = 'accepted' OR (status = 'sent' AND expires_at > now()))", undef, $id);
    return $n + 0;
}
# the invites that count in a window of $days (identity 018): out or accepted, SENT in the last $days days -- for each,
# the seconds until it leaves the window, oldest first
sub window_frees ($self, $id, $days) {
    return map { $_->[0] + 0 } @{ $self->{dbh}->selectall_arrayref(<<'SQL', undef, $days, $id, $days) };
SELECT extract(epoch FROM i.created_at + make_interval(days => ?) - now())::float8
  FROM identity.invites i
 WHERE i.account_id = ? AND (i.status = 'accepted' OR (i.status = 'sent' AND i.expires_at > now())) AND i.created_at > now() - make_interval(days => ?)
 ORDER BY i.created_at, i.invite_id
SQL
}
# when the account may invite again after a limit or a ban was lifted (unix seconds), or 0
sub invite_block_until ($self, $id, $r) {
    my ($at) = $self->{dbh}->selectrow_array("SELECT extract(epoch FROM max(at))::float8 FROM identity.standing_events WHERE account_id = ? AND to_standing = 'good' AND from_standing IN ('limited', 'banned')", undef, $id);
    return defined $at ? $at + $r->{invite_block_days} * DAY : 0;
}

# a column or a table of a later migration, looked for once a minute until it is there
sub _has ($self, $key, $sql) {
    return 1 if $self->{"has_$key"};
    return 0 if defined $self->{"has_${key}_checked"} && time - $self->{"has_${key}_checked"} < 60;
    $self->{"has_${key}_checked"} = time;
    my ($ok) = eval { $self->{dbh}->selectrow_array($sql) };
    return $self->{"has_$key"} = $ok ? 1 : 0;
}
# the administrator's own number for the account (identity 016): undef = the suite's, -1 = unlimited, N = its count per window
sub quota_column_ok ($self) { return $self->_has(quota_col => "SELECT 1 FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'accounts' AND column_name = 'invite_quota'") }
# its own window (identity 018): undef = the suite's, D = days
sub window_column_ok ($self) { return $self->_has(window_col => "SELECT 1 FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'accounts' AND column_name = 'invite_window_days'") }
# the suite's numbers an administrator set (identity 018)
sub settings_table_ok ($self) { return $self->_has(settings_tab => "SELECT to_regclass('identity.invite_settings') IS NOT NULL") }
sub invite_override ($self, $id) {
    return undef unless defined $id && $id =~ /^\d+$/ && $self->quota_column_ok;
    my ($q) = $self->{dbh}->selectrow_array('SELECT invite_quota FROM identity.accounts WHERE account_id = ?', undef, $id);
    return defined $q ? $q + 0 : undef;
}
sub invite_window_override ($self, $id) {
    return undef unless defined $id && $id =~ /^\d+$/ && $self->window_column_ok;
    my ($d) = $self->{dbh}->selectrow_array('SELECT invite_window_days FROM identity.accounts WHERE account_id = ?', undef, $id);
    return defined $d ? $d + 0 : undef;
}

# ---- mail out while limited (identity 020; docs/invites.md "Mail out while limited") ------------------------------
# An account in good standing has no limit on mail out: none of this applies to it. A limited account may send to at
# most N recipients a day: its own number (identity.accounts.send_limit: -1 = no limit even while limited), else the
# suite's (identity.settings 'limited_daily_sends'), else the rules' (identity.scs_rules, 20). identity.send_check, which
# Postfix asks at RCPT, reads the same three in the same order.
use constant SENDS_MAX => 100000;
sub send_column_ok ($self) { return $self->_has(send_col => "SELECT 1 FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'accounts' AND column_name = 'send_limit'") }
sub suite_settings_ok ($self) { return $self->_has(suite_settings => "SELECT to_regclass('identity.settings') IS NOT NULL") }
# the suite's number as an administrator set it, or undef
sub site_send_value ($self) {
    return undef unless $self->suite_settings_ok;
    my ($v) = eval { $self->{dbh}->selectrow_array("SELECT value FROM identity.settings WHERE name = 'limited_daily_sends'") };
    return (defined $v && $v =~ /^\d{1,6}$/) ? $v + 0 : undef;
}
# the account's own number: undef = the suite's, -1 = no limit even while limited, N
sub send_override ($self, $id) {
    return undef unless defined $id && $id =~ /^\d+$/ && $self->send_column_ok;
    my ($v) = eval { $self->{dbh}->selectrow_array('SELECT send_limit FROM identity.accounts WHERE account_id = ?', undef, $id) };
    return defined $v ? $v + 0 : undef;
}
# the suite's number for the page, the API and the CLI: { per_day, default (the rules' number), min, max, custom,
# updated_at, updated_by, editable }
sub send_settings ($self) {
    my $r = $self->rules;
    my $custom = defined $self->site_send_value ? 1 : 0;
    my $row = $custom ? eval { $self->{dbh}->selectrow_hashref(q{SELECT updated_by, to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS updated_at FROM identity.settings WHERE name = 'limited_daily_sends'}) } : undef;
    return { per_day => $r->{limited_daily_sends} + 0, default => $r->{rules_daily_sends} + 0, min => 0, max => SENDS_MAX, custom => $custom,
             updated_at => ($row ? $row->{updated_at} : undef), updated_by => ($row && length($row->{updated_by} // '') ? $row->{updated_by} : undef),
             editable => (($self->suite_settings_ok && $self->send_column_ok) ? 1 : 0) };
}
# a number of recipients as typed: 0 to 100000; undef, '' or 'default' = back to the default; dies { status, error }
sub _send_number ($v) {
    $v = '' unless defined $v; $v =~ s/^\s+|\s+$//g;
    return undef if !length $v || lc $v eq 'default';
    refuse(400, 'The number is a whole number of recipients a day, 0 to ' . SENDS_MAX . ' (0 = nothing goes out).') unless $v =~ /^\d{1,6}$/ && $v <= SENDS_MAX;
    return $v + 0;
}
# Set the suite's number (undef, '' or 'default' = back to the rules' number). Audited settings.changed on the administrator.
sub set_send_settings ($self, $per_day, %o) {
    refuse(503, 'The mail-out number is not in the database yet (identity 020): sudo hearth apply on an identity node.') unless $self->suite_settings_ok && $self->send_column_ok;
    my $to = _send_number($per_day);
    my $before = $self->send_settings;
    my $by = ref $o{by} eq 'HASH' ? $o{by} : {};
    if (defined $to) { $self->{dbh}->do(q{INSERT INTO identity.settings (name, value, updated_at, updated_by) VALUES ('limited_daily_sends', ?, now(), ?) ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by}, undef, $to, $by->{email} // $o{via} // '') }
    else { $self->{dbh}->do(q{DELETE FROM identity.settings WHERE name = 'limited_daily_sends'}) }
    my $after = $self->send_settings;
    $self->_audit($by->{account_id}, 'settings.changed', { name => 'limited_daily_sends', from => $before->{per_day}, to => $after->{per_day}, (defined $to ? () : (default => JSON::PP::true)),
                                                           (defined $by->{email} ? (by => $by->{email}) : ()), ($o{via} ? (via => $o{via}) : ()) });
    return $after;
}
# one account's mail out: { standing, own (undef|-1|N), unlimited (no limit even while limited), per_day (what holds for
# it while limited; undef when unlimited), suite (the suite's number), custom, applies (limited now and a number
# holds), sent_today, editable }
sub send_state ($self, $id, $a = undef) {
    $a //= $self->account($id) or return undef;
    my $s = $self->send_settings;
    my $own = $self->send_override($id);
    my $unl = (defined $own && $own == UNLIMITED) ? 1 : 0;
    my $per = $unl ? undef : $own // $s->{per_day};
    my ($sent) = eval { $self->{dbh}->selectrow_array('SELECT sent FROM identity.send_counts WHERE account_id = ? AND day = current_date', undef, $id) };
    return { standing => $a->{standing}, own => $own, unlimited => $unl, per_day => $per, suite => $s->{per_day}, custom => (defined $own ? 1 : 0),
             applies => (($a->{standing} // '') eq 'limited' && !$unl) ? 1 : 0, sent_today => ($sent // 0) + 0, editable => $s->{editable} };
}
# the account's mail out in a few words: "no limit now (good standing); at most 20 recipients a day while limited (the
# suite's number)"
sub send_words ($v) {
    my $while = $v->{unlimited} ? 'no limit even while limited (set by an administrator)'
              : ((!$v->{per_day} ? 'nothing goes out while limited' : "at most $v->{per_day} recipient" . ($v->{per_day} == 1 ? '' : 's') . ' a day while limited')
                 . ($v->{custom} ? ' (its own number)' : " (the suite's number)"));
    my $now = $v->{standing} eq 'limited' ? 'limited now' : $v->{standing} eq 'banned' ? 'banned now: nothing goes out' : 'no limit now (good standing)';
    return "$now; $while";
}
# An administrator sets the account's own number: per_day => N (0..100000), unlimited => 1 (no limit even while
# limited), or neither / per_day '' = the suite's again. Audited on the account (send.limit), not mailed. { from, to, state }
sub set_send_limit ($self, $id, %o) {
    my $a = $self->account($id) or refuse(404, 'No such account.');
    refuse(503, 'The mail-out number is not in the database yet (identity 020): sudo hearth apply on an identity node.') unless $self->send_column_ok;
    my $to = $o{unlimited} ? UNLIMITED : _send_number($o{per_day});
    my $from = $self->send_override($id);
    $self->{dbh}->do('UPDATE identity.accounts SET send_limit = ? WHERE account_id = ?', undef, $to, $id);
    my $words = sub ($q) { !defined $q ? 'default' : $q == UNLIMITED ? 'unlimited' : $q + 0 };
    my $by = ref $o{by} eq 'HASH' ? $o{by} : {};
    $self->_audit($id, 'send.limit', { from => $words->($from), to => $words->($to), (defined $by->{email} ? (by => $by->{email}) : ()), ($o{via} ? (via => $o{via}) : ()) });
    return { from => $from, to => $to, state => $self->send_state($id, $a) };
}
# the sentence after a change of the suite's number (the admin page, the API)
sub sends_said ($r) {
    my $n = $r->{per_day};
    return 'A limited account now ' . ($n ? "may send to at most $n recipient" . ($n == 1 ? '' : 's') . ' a day' : 'sends nothing out (but to whathappened)')
         . ($r->{custom} ? '' : ' (the default)') . '. Accounts in good standing have no limit; an account\'s own number stays.';
}
# what a limited account may send, in a sentence's words ($r from rules or rules_for): "at most 20 recipients a day go
# out", "no mail goes out", "mail goes out as usual"
sub out_words ($r) {
    return 'mail goes out as usual' if $r->{sends_unlimited};
    my $n = ($r->{limited_daily_sends} // 0) + 0;
    return 'no mail goes out' unless $n > 0;
    return $n == 1 ? 'at most 1 recipient a day goes out' : "at most $n recipients a day go out";
}

# the suite's invite numbers: features.login.invites with its defaults (Hearth::Identity::Invites::settings), the
# administrator's quota and window_days from identity.invite_settings over them; config_quota/config_window_days say
# what the config alone gives, quota_set/window_days_set whether an administrator's number holds
sub settings ($self) {
    my $s = Hearth::Identity::Invites::settings($self->cfg);
    my %db = $self->settings_table_ok ? (map { $_->[0] => $_->[1] + 0 } @{ scalar(eval { $self->{dbh}->selectall_arrayref(q{SELECT name, value FROM identity.invite_settings}) }) // [] }) : ();
    $s->{config_quota} = $s->{quota}; $s->{config_window_days} = $s->{window_days};
    for my $k (qw(quota window_days)) { $s->{"${k}_set"} = defined $db{$k} ? 1 : 0; $s->{$k} = $db{$k} if defined $db{$k} }
    return $s;
}
sub invite_settings ($self) { my $s = $self->settings; return { %$s, settings_ok => $self->settings_table_ok } }

# Set the suite's numbers (the admin page's Invite, `hearth account invite-settings`, the API's set-invite-settings):
# quota => N (1..100000) and/or window_days => D (1..3650); '' or undef for either = back to the config's (or its
# default). A key left out is not touched. Audited (invite.settings) on the administrator's account when known.
sub set_invite_settings ($self, %o) {
    refuse(503, 'The suite\'s invite numbers are not in the database yet (identity 018): sudo hearth apply on an identity node.') unless $self->settings_table_ok;
    my %max = (quota => 100000, window_days => 3650);
    my %what = (quota => 'The number of invites per window', window_days => 'The window');
    my %to;
    for my $k (qw(quota window_days)) {
        next unless exists $o{$k};
        my $v = $o{$k}; $v = '' unless defined $v; $v =~ s/^\s+|\s+$//g;
        if (!length $v) { $to{$k} = undef; next }
        refuse(400, "$what{$k} is a whole number of " . ($k eq 'quota' ? 'invites' : 'days') . ", 1 to $max{$k} (empty for the config's).") unless $v =~ /^\d{1,6}$/ && $v >= 1 && $v <= $max{$k};
        $to{$k} = $v + 0;
    }
    refuse(400, 'Give the number of invites, the window in days, or both.') unless %to;
    my $before = $self->settings;
    my $by = ref $o{by} eq 'HASH' ? $o{by} : {};
    for my $k (sort keys %to) {
        if (defined $to{$k}) { $self->{dbh}->do('INSERT INTO identity.invite_settings (name, value, set_by) VALUES (?, ?, ?) ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value, set_by = EXCLUDED.set_by, set_at = now()', undef, $k, $to{$k}, $by->{email}) }
        else { $self->{dbh}->do('DELETE FROM identity.invite_settings WHERE name = ?', undef, $k) }
    }
    $self->_audit($by->{account_id}, 'invite.settings', { (map { ($_ => (defined $to{$_} ? $to{$_} : 'config'), "from_$_" => $before->{$_}) } sort keys %to),
                                                          (defined $by->{email} ? (by => $by->{email}) : ()), ($o{via} ? (via => $o{via}) : ()) });
    return $self->invite_settings;
}

# whole days to go, at least 1 (a minute and a half of slack: the database's stamps carry fractions of a second)
sub _days_left ($secs) { my $d = POSIX::ceil($secs / DAY - 0.001); return $d < 1 ? 1 : $d }
sub _days_words ($d) { return "$d day" . ($d == 1 ? '' : 's') }
# the numbers in a few words, for a notice or a terminal: "3 invites left (5 per 30 days)", "unlimited invites"
sub allowance_words ($i) {
    return 'unlimited invites' if $i->{unlimited};
    my $n = ($i->{left} // 0) + 0;
    return "$n invite" . ($n == 1 ? '' : 's') . " left ($i->{quota} per " . _days_words($i->{window_days} // 30) . ')';
}
# An account may send at most `quota` invites within any trailing `window_days` days: `used` counts the invites out or
# accepted that were SENT in the window, `left` what remains, and when none does `next_free_in_days` says when the
# oldest of them leaves the window (next_free_at, unix seconds). `quota` (= `limit`) is the account's own number
# (identity 016; -1 unlimited) or the suite's plus the score's extra invites; `window_days` the account's own window
# (identity 018) or the suite's.
sub invite_state ($self, $id, $a = undef) {
    $a //= $self->account($id) or return { open => 0, left => 0, reason => 'No such account.' };
    my $s = $self->settings;
    my $r = $self->rules;
    my $now = $self->now;
    my $score = $self->score_of($id, $r);
    my $default = $s->{quota} + Hearth::Identity::Credit::extra_invites($self->perks, $score);
    my $own = $self->invite_override($id);
    my $own_days = $self->invite_window_override($id);
    my $window = $own_days // $s->{window_days};
    my $unlimited = (defined $own && $own == UNLIMITED) ? 1 : 0;
    my @frees = $self->window_frees($id, $window);
    my $used = scalar @frees;
    my $limit = $unlimited ? undef : defined $own ? $own : $default;
    my $quota = $unlimited ? $used + UNLIMITED_LEFT : $limit;
    my $left = $quota - $used; $left = 0 if $left < 0;
    my ($next_in, $next_at);
    if (!$unlimited && $left == 0 && $quota > 0 && $used >= $quota) { my $secs = $frees[$used - $quota]; $next_in = _days_left($secs); $next_at = int(time + $secs) }
    # an administrator never waits: the wait is for new people
    my ($is_admin) = $self->{dbh}->selectrow_array("SELECT 1 FROM identity.account_roles WHERE account_id = ? AND role = 'admin'", undef, $id);
    my $opens = $is_admin ? 0 : ($a->{created_epoch} // 0) + $s->{wait_days} * DAY;
    my $wait_left = $now < $opens ? _days_left($opens - $now) : 0;
    my %st = (open => 0, left => $left, quota => $quota, limit => $limit, used => $used, score => $score, opens_in_days => undef, standing => $a->{standing},
              unlimited => $unlimited, own => $own, own_window_days => $own_days, window_days => $window, default_window_days => $s->{window_days},
              next_free_in_days => $next_in, next_free_at => $next_at,
              default_quota => $default, suite_quota => $s->{quota}, admin => ($is_admin ? 1 : 0), wait_days => $s->{wait_days}, wait_days_left => $wait_left);
    return { %st, reason => 'Invites are off on this suite.' } unless $s->{enabled};
    return { %st, reason => 'Your account is banned: it cannot invite anyone.' } if $a->{standing} eq 'banned';
    return { %st, reason => 'Your account is limited: no invites while it lasts.' } if $a->{standing} eq 'limited';
    return { %st, reason => 'Your account is not active.' } unless ($a->{status} // '') eq 'active';
    if ($wait_left) { my $d = $wait_left; return { %st, opens_in_days => $d, reason => 'Invites open in ' . _days_words($d) . '.' } }
    my $until = $self->invite_block_until($id, $r);
    if ($now < $until) { my $d = _days_left($until - $now); return { %st, opens_in_days => $d, reason => 'Invites open again in ' . _days_words($d) . ' (after your account was limited).' } }
    return { %st, reason => 'You have no invites left.' . (defined $next_in ? ' Next invite in ' . _days_words($next_in) . '.' : '') } unless $left > 0;
    return { %st, open => 1, reason => undef };
}
# the header's facts, cheap enough for every page: undef before the migration (the header then shows nothing)
sub invite_bar ($self, $id) {
    return undef unless defined $id && $self->table_ok;
    my $st = eval { $self->invite_state($id) } or return undef;
    return { open => $st->{open} ? 1 : 0, left => $st->{left} + 0, opens_in_days => $st->{opens_in_days}, reason => $st->{reason}, standing => $st->{standing}, ($st->{unlimited} ? (unlimited => 1) : ()),
             (defined $st->{next_free_in_days} && !$st->{open} ? (next_free_in_days => $st->{next_free_in_days}) : ()) };
}

# An administrator sets the account's own numbers: limit => N invites per window (0 = unlimited; '' or undef = the
# suite's), days => D its own window in days (1..3650; 0, '' or undef = the suite's). A key left out is not touched.
# Audited on the account (invite.allowance, with who did it); the account is not mailed. { from, to, from_days,
# to_days, state } or dies { status, error }.
sub set_invite_limit ($self, $id, %o) {
    my $a = $self->account($id) or refuse(404, 'No such account.');
    refuse(503, 'The invite numbers are not in the database yet (identity 016): sudo hearth apply on an identity node.') unless $self->quota_column_ok;
    refuse(400, 'Give the number of invites, the window in days, or both.') unless exists $o{limit} || exists $o{days};
    my @given = ($o{limit}, $o{days});   # copies: a map over $o{...} itself could make the keys
    my ($limit, $days) = map { my $v = $_ // q{}; $v =~ s/^\s+|\s+$//g; $v } @given;
    if (exists $o{limit} && length $limit) {
        refuse(400, 'The number of invites is a whole number: 0 for unlimited.') unless $limit =~ /^\d{1,6}$/;
        refuse(400, 'At most 100000 invites; 0 is unlimited.') if $limit > 100000;
    }
    if (exists $o{days} && length $days) {
        refuse(400, 'The window is a whole number of days, 1 to 3650 (0 for the suite\'s).') unless $days =~ /^\d{1,6}$/ && $days <= 3650;
        refuse(503, 'The invite window is not in the database yet (identity 018): sudo hearth apply on an identity node.') unless $self->window_column_ok;
    }
    my $from = $self->invite_override($id);
    my $from_days = $self->invite_window_override($id);
    my ($to, $to_days) = ($from, $from_days);
    if (exists $o{limit}) { $to = !length $limit ? undef : $limit == 0 ? UNLIMITED : $limit + 0; $self->{dbh}->do('UPDATE identity.accounts SET invite_quota = ? WHERE account_id = ?', undef, $to, $id) }
    if (exists $o{days} && $self->window_column_ok) { $to_days = (!length $days || $days == 0) ? undef : $days + 0; $self->{dbh}->do('UPDATE identity.accounts SET invite_window_days = ? WHERE account_id = ?', undef, $to_days, $id) }
    my $words = sub ($q) { !defined $q ? 'default' : $q == UNLIMITED ? 'unlimited' : $q + 0 };
    my $by = ref $o{by} eq 'HASH' ? $o{by} : {};
    my $state = $self->invite_state($id);
    $self->_audit($id, 'invite.allowance', { from => $words->($from), to => $words->($to), left => $words->($to), used => $state->{used},
                                             (exists $o{days} ? (days => $to_days // 'default', from_days => $from_days // 'default') : ()),
                                             (defined $by->{email} ? (by => $by->{email}) : ()), ($o{via} ? (via => $o{via}) : ()) });
    return { from => $from, to => $to, from_days => $from_days, to_days => $to_days, state => $state };
}
# the older call (the admin page's form, the API's set-invite-allowance, `hearth account invites --set`): $left = N
# invites per window (0 = unlimited), days => D beside it when given; undef with no days = both back to the suite's
sub set_invite_allowance ($self, $id, $left, %o) {
    my %set = (!defined $left && !exists $o{days}) ? (limit => undef, days => undef) : ((defined $left ? (limit => $left) : ()), (exists $o{days} ? (days => $o{days}) : ()));
    # a suite before identity 018: "back to the default" touches the count alone
    delete $set{days} if exists $set{days} && !(defined $set{days} && length $set{days} && $set{days} ne '0') && !$self->window_column_ok;
    return $self->set_invite_limit($id, %set, by => $o{by}, via => $o{via});
}

sub own_keys ($self, $a) { return [ map { Hearth::Identity::Invites::canonical($_) } grep { defined && length } ($a->{email}, $a->{recovery_email}) ] }

sub send_invite ($self, $id, $address, %o) {
    my $a = $self->account($id) or refuse(404, 'No such account.');
    my $st = $self->invite_state($id, $a);
    refuse(403, $st->{reason}) unless $st->{open};
    $self->expire_invites;
    $address = lc(($address // '') =~ s/^\s+|\s+$//gr);
    my $why = Hearth::Identity::Invites::refusal(address => $address, managed => $self->managed, own_keys => $self->own_keys($a), taken => sub ($k) { $self->taken($k) });
    refuse($why =~ /has invited/ ? 409 : 400, $why) if defined $why;
    my $key = Hearth::Identity::Invites::canonical($address);
    my $days = $self->settings->{days};
    my $raw = Hearth::Util::random_token(40, 'alnum');
    my $row = eval { $self->{dbh}->selectrow_hashref(<<'SQL', undef, $id, $address, $key, sha256_hex($raw), $days) };
INSERT INTO identity.invites (account_id, address, address_key, token_hash, expires_at) VALUES (?, ?, ?, ?, now() + make_interval(days => ?))
RETURNING invite_id, expires_at
SQL
    refuse(409, "Someone has invited $address (or an address like it) already.") if !$row && ($@ // '') =~ /invites_live_key|duplicate key/;
    die $@ unless $row;
    my $link = $self->login_base . "/invite/$raw";
    my ($mailed, $mail_error) = (0, undef);
    eval { $self->mailer->send(to => $address, invite_mail($self->bd, $a, $link, $days, $self->login_base)); $mailed = 1 }
        or do { $mail_error = Hearth::Util::errmsg($@); $self->_audit($id, 'mail.failed', { what => 'invite', error => $mail_error }) };
    $self->_audit($id, 'invite.sent', { address => $address, invite_id => $row->{invite_id} + 0, ($o{via} ? (via => $o{via}) : ()), mailed => ($mailed ? JSON::PP::true : JSON::PP::false) });
    return { invite_id => $row->{invite_id} + 0, address => $address, expires_at => $row->{expires_at}, mailed => $mailed, (defined $mail_error ? (mail_error => $mail_error, link => $link) : ()),
             left => ($st->{unlimited} ? $st->{left} : $st->{left} - 1 < 0 ? 0 : $st->{left} - 1), ($st->{unlimited} ? (unlimited => 1) : ()), ($o{want_link} ? (link => $link) : ()) };
}

sub invites_of ($self, $id) {
    return $self->{dbh}->selectall_arrayref(<<'SQL', { Slice => {} }, $id);
SELECT i.invite_id, i.address, CASE WHEN i.status = 'sent' AND i.expires_at <= now() THEN 'expired' ELSE i.status END AS status,
       i.created_at, i.expires_at, i.accepted_at, a.email AS account
  FROM identity.invites i LEFT JOIN identity.accounts a ON a.account_id = i.accepted_account_id
 WHERE i.account_id = ? ORDER BY i.created_at DESC, i.invite_id DESC
SQL
}
sub revoke_invite ($self, $id, $invite_id, %o) {
    return 0 unless defined $invite_id && $invite_id =~ /^\d+$/;
    my $n = $self->{dbh}->do("UPDATE identity.invites SET status = 'revoked' WHERE account_id = ? AND invite_id = ? AND status = 'sent' AND expires_at > now()", undef, $id, $invite_id);
    $n = $n eq '0E0' ? 0 : $n + 0;
    $self->_audit($id, 'invite.revoked', { invite_id => $invite_id + 0, ($o{via} ? (via => $o{via}) : ()) }) if $n;
    return $n;
}
sub invite_by_token ($self, $raw) {
    return undef unless defined $raw && $raw =~ /^[A-Za-z0-9]{32,128}$/;
    return $self->{dbh}->selectrow_hashref(<<'SQL', undef, sha256_hex($raw));
SELECT i.invite_id, i.account_id, i.address, i.address_key, i.expires_at, a.email AS inviter_email, a.display_name AS inviter_name, a.status AS inviter_status, a.standing AS inviter_standing
  FROM identity.invites i JOIN identity.accounts a ON a.account_id = i.account_id
 WHERE i.token_hash = ? AND i.status = 'sent' AND i.expires_at > now()
SQL
}

# the invite's page: a name and a password make the account <name>@<base_domain>, invited by the sender, its recovery
# address the invited one (confirmed: the link came there). The invite is spent in the same transaction.
sub accept_invite ($self, $raw, %o) {
    my $inv = $self->invite_by_token($raw) or refuse(404, 'This invite link is not valid any more: it was used, withdrawn, or is too old.');
    refuse(410, 'This invite was withdrawn.') unless ($inv->{inviter_status} // '') eq 'active' && ($inv->{inviter_standing} // '') ne 'banned';
    my $bd = $self->bd;
    my $name = lc(($o{name} // '') =~ s/^\s+|\s+$//gr);
    if (defined(my $why = Hearth::Identity::Invites::name_refusal($name, $bd))) { refuse(400, $why) }
    my $email = "$name\@$bd";
    my $dbh = $self->{dbh};
    my ($exists) = $dbh->selectrow_array('SELECT 1 FROM identity.accounts WHERE lower(email) = lower(?) UNION SELECT 1 FROM identity.aliases WHERE lower(address) = lower(?)', undef, $email, $email);
    refuse(409, "$email is taken; choose another name.") if $exists;
    refuse(400, 'No password given.') unless defined $o{password_hash} && length $o{password_hash};
    my $name_txt = defined $o{display_name} && length $o{display_name} ? substr($o{display_name}, 0, 100) : undef;
    my ($mf) = $dbh->selectrow_array("SELECT 1 FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'accounts' AND column_name = 'recovery_email_confirmed_at'");
    $dbh->begin_work;
    my $id = eval {
        my $n = $dbh->do("UPDATE identity.invites SET status = 'accepted', accepted_at = now() WHERE invite_id = ? AND status = 'sent'", undef, $inv->{invite_id});
        die "the invite was used a moment ago\n" if $n eq '0E0';
        my ($id) = $dbh->selectrow_array('INSERT INTO identity.accounts (email, display_name, invited_by, recovery_email' . ($mf ? ', recovery_email_confirmed_at' : '') . ') VALUES (?, ?, ?, ?' . ($mf ? ', now()' : '') . ') RETURNING account_id',
            undef, $email, $name_txt, $inv->{account_id}, $inv->{address});
        $dbh->do("INSERT INTO identity.credentials (account_id, kind, secret_hash) VALUES (?, 'password', ?)", undef, $id, $o{password_hash});
        $dbh->do("INSERT INTO identity.account_roles (account_id, role) VALUES (?, 'user')", undef, $id);
        $dbh->do('UPDATE identity.invites SET accepted_account_id = ? WHERE invite_id = ?', undef, $id, $inv->{invite_id});
        $self->_audit($id, 'account.created', { email => $email, roles => ['user'], via => 'invite', invited_by => $inv->{inviter_email}, (defined $o{client} ? (client => $o{client}) : ()) });
        $self->_audit($inv->{account_id}, 'invite.accepted', { invite_id => $inv->{invite_id} + 0, address => $inv->{address} });
        $dbh->commit;
        $id;
    };
    if (!defined $id) { my $e = $@; eval { $dbh->rollback }; refuse(409, 'This invite was used a moment ago.') if "$e" =~ /used a moment ago/; refuse(409, "$email is taken; choose another name.") if "$e" =~ /accounts_email_key|duplicate key/; die $e }
    return $id;
}

# ---- standing -----------------------------------------------------------------------------------------------------

my %ACTION = (limited => 'limit', banned => 'ban', good => 'reinstate');
sub set_standing ($self, $id, $to, %o) {
    my $action = $ACTION{ $to // '' } or refuse(400, 'standing must be limited, banned or good');
    $action = 'auto-limit' if $action eq 'limit' && $o{auto};
    my $a = $self->account($id) or refuse(404, 'No such account.');
    my $from = $a->{standing};
    my $reason = ($o{reason} // '') =~ s/^\s+|\s+$//gr;
    refuse(400, 'Give a reason: it is kept in the history and told to the account.') unless length $reason;
    refuse(400, "$a->{email} is " . ($to eq 'good' ? 'in good standing' : $to) . ' already.') if $from eq $to;
    my $abuse = ($action eq 'limit' || $action eq 'ban') ? (exists $o{abuse} ? ($o{abuse} ? 1 : 0) : 1) : 0;
    my $by = ref $o{by} eq 'HASH' ? $o{by} : {};
    my $dbh = $self->{dbh};
    $dbh->begin_work;
    my $eid = eval {
        my ($eid) = $dbh->selectrow_array(<<'SQL', undef, $id, $action, $from, $to, $reason, ($abuse ? 1 : 0), $by->{account_id}, $by->{email} // ($o{auto} ? 'the daily job' : ''));
INSERT INTO identity.standing_events (account_id, action, from_standing, to_standing, reason, abuse, by_account, by_email) VALUES (?, ?, ?, ?, ?, ?::boolean, ?, ?) RETURNING event_id
SQL
        $dbh->do('UPDATE identity.accounts SET standing = ?, standing_at = now(), standing_reason = ?, updated_at = now() WHERE account_id = ?', undef, $to, ($to eq 'good' ? undef : $reason), $id);
        $self->_audit($id, "standing.$to", { reason => $reason, action => $action, (defined $by->{email} ? (by => $by->{email}) : ()), ($o{via} ? (via => $o{via}) : ()) });
        $dbh->commit;
        $eid;
    };
    if (!defined $eid) { my $e = $@; eval { $dbh->rollback }; die $e }
    my $r = $self->rules;
    my $out = { event_id => $eid + 0, email => $a->{email}, from => $from, to => $to, action => $action, penalties => [], restored => [] };
    # the account hears of it (a banned account's mailbox refuses mail: its recovery address, if any, hears instead)
    $self->notify_account($a, $action, $reason, $r);
    if ($abuse) { $out->{penalties} = $self->_penalise($a, $action, $eid, $r) }
    if ($action eq 'reinstate') { $out->{restored} = $self->_restore($a, $eid, $r) }
    return $out;
}

# every account above this one in the invite tree: [ [ $ancestor_id, $depth ], ... ], depth 1 the one who invited it
sub ancestors ($self, $id) {
    my (@up, %seen);
    my $cur = $id; $seen{$cur} = 1;
    for my $depth (1 .. 64) {
        my ($p) = $self->{dbh}->selectrow_array('SELECT invited_by FROM identity.accounts WHERE account_id = ?', undef, $cur);
        last unless defined $p && !$seen{$p}++;
        push @up, [ $p, $depth ];
        $cur = $p;
    }
    return @up;
}
sub descendants_count ($self, $id) {
    my ($n) = $self->{dbh}->selectrow_array(<<'SQL', undef, $id);
WITH RECURSIVE t(id, depth) AS (SELECT account_id, 1 FROM identity.accounts WHERE invited_by = ?
  UNION ALL SELECT a.account_id, t.depth + 1 FROM identity.accounts a JOIN t ON a.invited_by = t.id WHERE t.depth < 64)
SELECT count(*) FROM t
SQL
    return $n + 0;
}

sub _penalise ($self, $a, $action, $eid, $r) {
    my $cause = $action eq 'ban' ? 'ban' : 'limit';
    my @done;
    for my $up ($self->ancestors($a->{account_id})) {
        my ($anc, $depth) = @$up;
        my $now = $self->now;
        my $events = $self->events_of($anc);
        my $before = Hearth::Identity::Credit::score($events, $now, $r);
        my $base = Hearth::Identity::Credit::penalty_base($cause, $depth, $r);
        if ($cause eq 'ban') {     # a ban after a limit: the limit's penalty is counted in, not taken twice
            my %undone = map { ($_->{undoes} // '') => 1 } grep { $_->{kind} eq 'restore' } @$events;
            my $prior = 0; $prior += -$_->{points} for grep { $_->{kind} eq 'penalty' && ($_->{cause_account} // 0) == $a->{account_id} && !$undone{ $_->{event_id} } } @$events;
            $base -= $prior; $base = 0 if $base < 0;
        }
        my $applied = Hearth::Identity::Credit::capped($base, Hearth::Identity::Credit::recent_loss($events, $now, $r), $r);
        $applied = Hearth::Identity::Credit::round2($applied);
        $self->{dbh}->do(<<'SQL', undef, $anc, -$applied, $depth, $cause, $a->{account_id}, $eid, ($applied < $base ? 'capped' : ''));
INSERT INTO identity.scs_events (account_id, kind, points, depth, cause, cause_account, cause_event, note) VALUES (?, 'penalty', ?, ?, ?, ?, ?, ?)
SQL
        my $after = $self->score_of($anc, $r);
        push @done, { account_id => $anc + 0, depth => $depth, points => -$applied, base => $base, before => $before, after => $after };
        my $who = $self->account($anc) or next;
        $self->_send($who->{email}, drop_mail($self->bd, $depth, $cause, $applied, $before, $after, $r, $self->account_url), $anc, 'standing') if $applied > 0 && $who->{standing} ne 'banned';
        # below 0: the account itself is limited -- never banned by the tree alone, never while an administrator's reinstatement holds
        if ($after < 0 && $who->{standing} eq 'good' && !$self->in_grace($anc, $r)) {
            eval { $self->set_standing($anc, 'limited', auto => 1, abuse => 0, reason => 'The score fell below 0 after someone in the invite tree was ' . ($cause eq 'ban' ? 'banned' : 'limited') . '.') };
        }
    }
    return \@done;
}

sub _restore ($self, $a, $eid, $r) {
    my $rows = $self->{dbh}->selectall_arrayref(<<'SQL', { Slice => {} }, $a->{account_id});
SELECT p.event_id, p.account_id, extract(epoch FROM p.at)::float8 AS at, p.points::float8 AS points, p.depth, p.kind
  FROM identity.scs_events p
 WHERE p.kind = 'penalty' AND p.cause_account = ? AND p.points < 0
   AND NOT EXISTS (SELECT 1 FROM identity.scs_events x WHERE x.kind = 'restore' AND x.undoes = p.event_id)
 ORDER BY p.account_id, p.event_id
SQL
    my %by;
    my $now = $self->now;
    for my $p (@$rows) {
        my $back = Hearth::Identity::Credit::round2(-Hearth::Identity::Credit::value($p, $now, $r));
        $self->{dbh}->do(<<'SQL', undef, $p->{account_id}, $back, $p->{depth}, $a->{account_id}, $eid, $p->{event_id});
INSERT INTO identity.scs_events (account_id, kind, points, depth, cause, cause_account, cause_event, undoes) VALUES (?, 'restore', ?, ?, 'reinstate', ?, ?, ?)
SQL
        my $b = $by{ $p->{account_id} } //= { account_id => $p->{account_id} + 0, depth => $p->{depth}, points => 0 };
        $b->{points} += $back; $b->{depth} = $p->{depth} if $p->{depth} < $b->{depth};
    }
    for my $b (values %by) {
        my $who = $self->account($b->{account_id}) or next;
        $b->{after} = $self->score_of($b->{account_id}, $r);
        $self->_send($who->{email}, restore_mail($self->bd, $b->{depth}, $b->{points}, $b->{after}, $self->account_url), $b->{account_id}, 'standing') if $who->{standing} ne 'banned';
        # limited by the score alone, and the score is back: reinstated by itself
        if ($who->{standing} eq 'limited' && $b->{after} >= 0) {
            my ($last) = $self->{dbh}->selectrow_array("SELECT action FROM identity.standing_events WHERE account_id = ? AND action <> 'review' ORDER BY at DESC, event_id DESC LIMIT 1", undef, $b->{account_id});
            eval { $self->set_standing($b->{account_id}, 'good', auto => 1, reason => 'The score is back at 0 or above.') } if ($last // '') eq 'auto-limit';
        }
    }
    return [ sort { $a->{account_id} <=> $b->{account_id} } values %by ];
}

# an administrator reinstated this account lately: a low score does not limit it again for reinstate_grace_days
sub in_grace ($self, $id, $r) {
    my ($n) = $self->{dbh}->selectrow_array("SELECT count(*) FROM identity.standing_events WHERE account_id = ? AND action = 'reinstate' AND by_account IS NOT NULL AND at > now() - make_interval(days => ?)", undef, $id, int $r->{reinstate_grace_days});
    return $n ? 1 : 0;
}

sub notify_account ($self, $a, $action, $reason, $r) {
    $r = $self->rules_for($a->{account_id}) if $a->{account_id};   # its own mail-out number
    my $to = $a->{email};
    if ($action eq 'ban') { $to = $a->{recovery_email}; return unless defined $to && length $to }
    $self->_send($to, notice_mail($self->bd, $a, $action, $reason, $r, $self->login_base, $self->account_url), $a->{account_id}, 'standing');
}

# what the account page and the API show: the score, its changes, the bands, the invites, the standing
sub summary ($self, $id) {
    my $a = $self->account($id) or return undef;
    my $r = $self->rules_for($id);
    my $events = $self->events_of($id);
    my $now = $self->now;
    my $st = $self->invite_state($id, $a);
    my $changes = Hearth::Identity::Credit::changes($events, $now, $r);
    return { score => Hearth::Identity::Credit::score($events, $now, $r), standing => $a->{standing}, standing_reason => $a->{standing_reason}, standing_at => $a->{standing_at},
             changes => $changes, bands => Hearth::Identity::Credit::bands($self->perks, $self->settings->{quota}, $r), invites => $st,
             rules => { map { $_ => $r->{$_} } qw(day_step streak_cap heal_days loss_cap loss_cap_days limited_daily_sends invite_block_days) }, sends => $self->send_state($id, $a), out_words => out_words($r),
             whathappened => Hearth::Identity::Invites::whathappened($self->bd) };
}
sub admin_view ($self, $id) {
    my $s = $self->summary($id) or return undef;
    my $a = $self->account($id);
    my ($inviter) = defined $a->{invited_by} ? $self->{dbh}->selectrow_array('SELECT email FROM identity.accounts WHERE account_id = ?', undef, $a->{invited_by}) : ();
    my ($invited) = $self->{dbh}->selectrow_array('SELECT count(*) FROM identity.accounts WHERE invited_by = ?', undef, $id);
    return { %$s, history => $self->history($id), counts => $self->counts($id), invited_by => $inviter, invited => $invited + 0, tree => $self->descendants_count($id), window_ok => $self->window_column_ok };
}

# ---- the daily job ------------------------------------------------------------------------------------------------

# Once a day on every identity node (hearth-identity-standing.timer): the first to take the database lock does the day,
# the others find it done -- a good day is one row per account per day, so a second run adds nothing. Catches up to
# seven days a node missed.
sub daily ($self, %o) {
    my $dbh = $self->{dbh};
    my ($got) = $dbh->selectrow_array("SELECT pg_try_advisory_lock(hashtext('hearth.identity.standing'))");
    return { skipped => 'another node is running it' } unless $got;
    my %n = (good_days => 0, expired => 0, limited => 0, reinstated => 0, reviews => 0);
    my $ok = eval {
        $n{expired} = $self->expire_invites;
        my $r = $self->rules;
        my $last = $o{day} // ($dbh->selectrow_array("SELECT (current_date - 1)::text"))[0];
        my $rows = $dbh->selectall_arrayref(<<'SQL', { Slice => {} }, $last);
SELECT a.account_id, a.created_at::date::text AS created_day, a.standing_at::date::text AS standing_day,
       (SELECT max(day)::text FROM identity.scs_events e WHERE e.account_id = a.account_id AND e.kind = 'good-day') AS last_good,
       (SELECT streak FROM identity.scs_events e WHERE e.account_id = a.account_id AND e.kind = 'good-day' ORDER BY day DESC LIMIT 1) AS last_streak,
       ?::date::text AS until
  FROM identity.accounts a WHERE a.status = 'active' AND a.standing = 'good'
SQL
        for my $row (@$rows) {
            my @days = @{ $dbh->selectcol_arrayref(<<'SQL', undef, $row->{until}, $row->{created_day}, $row->{last_good}, $row->{standing_day}, $row->{until}) };
SELECT d::date::text FROM generate_series(greatest(?::date - 6, ?::date, coalesce(?::date + 1, '-infinity'::date), coalesce(?::date + 1, '-infinity'::date)), ?::date, interval '1 day') d
SQL
            # (the generate_series bounds: at most seven days back, not before the account was made, after the last good day, after the last change of standing)
            my ($prev_day, $streak) = ($row->{last_good}, $row->{last_streak} // 0);
            for my $d (@days) {
                my ($yesterday) = $dbh->selectrow_array('SELECT (?::date - 1)::text', undef, $d);
                $streak = (defined $prev_day && $prev_day eq $yesterday) ? $streak + 1 : 1;
                my $pts = Hearth::Identity::Credit::day_points($streak, $r);
                my $n = $dbh->do("INSERT INTO identity.scs_events (account_id, kind, day, at, points, streak) VALUES (?, 'good-day', ?::date, least(now(), ?::date + interval '12 hours'), ?, ?) ON CONFLICT DO NOTHING",
                    undef, $row->{account_id}, $d, $d, $pts, $streak);
                $n{good_days}++ if $n ne '0E0';
                $prev_day = $d;
            }
        }
        # the score below 0 limits the account; an administrator is asked to look at the ones far below, or long below
        my $now = $self->now;
        for my $a (@{ $dbh->selectall_arrayref("SELECT account_id, standing FROM identity.accounts WHERE status = 'active' AND standing IN ('good', 'limited')", { Slice => {} }) }) {
            my $score = $self->score_of($a->{account_id}, $r);
            if ($a->{standing} eq 'good') {
                next unless $score < 0 && !$self->in_grace($a->{account_id}, $r);
                eval { $self->set_standing($a->{account_id}, 'limited', auto => 1, abuse => 0, reason => 'The score is below 0.'); $n{limited}++ };
                next;
            }
            my $lim = $dbh->selectrow_hashref("SELECT event_id, action, extract(epoch FROM at)::float8 AS at FROM identity.standing_events WHERE account_id = ? AND to_standing = 'limited' AND action <> 'review' ORDER BY at DESC, event_id DESC LIMIT 1", undef, $a->{account_id}) or next;
            # limited by the score alone and the score has healed back to 0: good standing again by itself
            if ($lim->{action} eq 'auto-limit' && $score >= 0) {
                eval { $self->set_standing($a->{account_id}, 'good', auto => 1, reason => 'The score is back at 0 or above.'); $n{reinstated}++ };
                next;
            }
            next unless $score <= $r->{review_score} || ($score < 0 && $now - $lim->{at} >= $r->{review_days} * DAY);
            my ($seen) = $dbh->selectrow_array("SELECT 1 FROM identity.standing_events WHERE account_id = ? AND action = 'review' AND event_id > ?", undef, $a->{account_id}, $lim->{event_id});
            next if $seen;
            my $acc = $self->account($a->{account_id});
            my $why = $score <= $r->{review_score} ? "its score is $score (at or under $r->{review_score})" : "its score has been below 0 for $r->{review_days} days or more ($score)";
            $dbh->do("INSERT INTO identity.standing_events (account_id, action, from_standing, to_standing, reason, abuse, by_email) VALUES (?, 'review', 'limited', 'limited', ?, false, 'the daily job')", undef, $a->{account_id}, "An administrator should look at this account: $why.");
            $self->_send(Hearth::Identity::Invites::whathappened($self->bd), review_mail($self->bd, $acc, $why, $self->login_base), undef, 'review');
            $n{reviews}++;
        }
        1;
    };
    my $err = $@;
    $dbh->selectrow_array("SELECT pg_advisory_unlock(hashtext('hearth.identity.standing'))");
    die $err unless $ok;
    return \%n;
}

# a banned (or limited) account's words to the administrators: whathappened@<base_domain>, from the suite's sender, with
# the account's recovery address to answer; three a day
sub write_to_admins ($self, $id, $text) {
    my $a = $self->account($id) or refuse(404, 'No such account.');
    $text = ($text // '') =~ s/^\s+|\s+$//gr;
    refuse(400, 'Write a few words first.') unless length $text;
    refuse(400, 'That is too long: 5000 characters at most.') if length $text > 5000;
    my ($n) = $self->{dbh}->selectrow_array("SELECT count(*) FROM identity.audit WHERE account_id = ? AND event = 'standing.wrote' AND at > now() - interval '1 day'", undef, $id);
    refuse(429, 'You have written three times today; an administrator will answer.') if $n >= 3;
    my $to = Hearth::Identity::Invites::whathappened($self->bd);
    $self->mailer->send(to => $to, (defined $a->{recovery_email} ? (reply_to => $a->{recovery_email}) : ()),
        subject => "From $a->{email} ($a->{standing})",
        body => "$a->{email} wrote from the page a " . ($a->{standing} eq 'banned' ? 'banned' : 'limited') . " account sees:\n\n$text\n\n"
              . 'Its standing: ' . $a->{standing} . (defined $a->{standing_reason} ? " -- $a->{standing_reason}" : '') . "\n"
              . (defined $a->{recovery_email} ? "Reply to this mail to answer at its recovery address ($a->{recovery_email}).\n" : "It has no recovery address: its own mailbox refuses mail while it is banned.\n")
              . 'The account on the admin page: ' . $self->login_base . '/admin/accounts/show?email=' . $a->{email} . "\n");
    $self->_audit($id, 'standing.wrote', { to => $to });
    return 1;
}

# one mail: _send($to, subject => ..., body => ..., $account_id, $what) -- a failure is an audit row (mail.failed), never an error
sub _send ($self, $to, @rest) {
    my $what = pop @rest; my $id = pop @rest;
    my %m = @rest;
    return 0 unless defined $to && length $to;
    my $ok = eval { $self->mailer->send(to => $to, %m); 1 };
    $self->_audit($id, 'mail.failed', { what => $what, error => Hearth::Util::errmsg($@) }) unless $ok;
    return $ok ? 1 : 0;
}

sub _audit ($self, $id, $event, $details) {
    eval { $self->{dbh}->do('INSERT INTO identity.audit (account_id, event, details) VALUES (?, ?, ?::jsonb)', undef, $id, $event, JSON::PP->new->canonical->encode($details)); 1 };
}

# ---- the mails: plain words, privacy-safe (nobody below a direct invite is named) ---------------------------------

sub _fmt ($x) { my $s = sprintf('%.2f', $x); $s =~ s/\.?0+$//; return $s }
sub _name ($a) { return (defined $a->{display_name} && length $a->{display_name}) ? "$a->{display_name} ($a->{email})" : $a->{email} }

sub invite_mail ($bd, $a, $link, $days, $login_base) {
    my $who = _name($a);
    return (subject => "$who invited you to $bd",
            body => "Hello,\n\n$who invited you to $bd: mail, files, notes and a calendar of your own, at an address you choose there.\n\n"
                  . "Take the invite here; the link works once, for $days days:\n\n  $link\n\n"
                  . "If you do not know $a->{email}, ignore this mail: nothing happens, and nobody learns more than this address.\n");
}
sub below_zero_words ($r) {
    return "If your score goes below 0 your account becomes limited: mail still comes in, but " . out_words($r) . ", "
         . "the links you shared from the drive and the notes are paused, and you cannot invite anyone. An administrator looks at an account that stays below 0. "
         . "Nothing changes while it stays at 0 or above.";
}
sub drop_mail ($bd, $depth, $cause, $points, $before, $after, $r, $account_url) {
    my $who = Hearth::Identity::Credit::who_words($depth);
    return (subject => "Your score at $bd went down by " . _fmt($points),
            body => "Hello,\n\n" . ucfirst($who) . ' was ' . ($cause eq 'ban' ? 'banned' : 'limited') . " for abuse, so your score went down by " . _fmt($points)
                  . ' (from ' . _fmt($before) . ' to ' . _fmt($after) . ").\n\n"
                  . "Points lost this way come back by themselves over $r->{heal_days} days, and all at once if an administrator reinstates that account.\n\n"
                  . below_zero_words($r) . "\n\nYour score and every change to it: $account_url#standing\n");
}
sub restore_mail ($bd, $depth, $points, $after, $account_url) {
    my $who = Hearth::Identity::Credit::who_words($depth);
    return (subject => "Your score at $bd went up by " . _fmt($points),
            body => "Hello,\n\n" . ucfirst($who) . ' was reinstated by an administrator, so the points their limit or ban took from your score are back: '
                  . _fmt($points) . ' (your score is ' . _fmt($after) . " now).\n\nYour score and every change to it: $account_url#standing\n");
}
sub notice_mail ($bd, $a, $action, $reason, $r, $login_base, $account_url) {
    my $wh = Hearth::Identity::Invites::whathappened($bd);
    if ($action eq 'ban') {
        return (subject => "Your account $a->{email} at $bd is banned",
                body => "Hello,\n\nThe account $a->{email} at $bd is banned.\n\nWhy: $reason\n\n"
                      . "No mail reaches it and none goes out, its shared links are off, and signing in shows a page that says why.\n"
                      . "To ask about it, sign in at $login_base/login and write from that page, or mail $wh.\n");
    }
    if ($action eq 'limit' || $action eq 'auto-limit') {
        return (subject => "Your account at $bd is limited",
                body => "Hello,\n\nYour account $a->{email} at $bd is limited.\n\nWhy: $reason\n\n"
                      . "Mail still comes in. " . ucfirst(out_words($r)) . ", the links you shared from the drive and the notes are paused, "
                      . "and you cannot invite anyone while it lasts (and for $r->{invite_block_days} days after).\n"
                      . ($action eq 'auto-limit' ? "Your score is below 0: it climbs back a little every day in good standing, and an administrator looks at accounts that stay low.\n" : '')
                      . "To ask about it, write to $wh.\n\nYour account: $account_url#standing\n");
    }
    return (subject => "Your account at $bd is in good standing again",
            body => "Hello,\n\nYour account $a->{email} at $bd is in good standing again.\n\nWhy: $reason\n\n"
                  . "Mail goes out as usual and your shared links work again. Invites open again $r->{invite_block_days} days from now.\n\nYour account: $account_url#standing\n");
}
sub review_mail ($bd, $a, $why, $login_base) {
    return (subject => "Review: $a->{email} at $bd",
            body => "Hello,\n\nThe account $a->{email} is limited and $why.\nThe score never bans anyone by itself: decide on the admin page whether to reinstate it, ban it, or leave it limited.\n\n"
                  . "  $login_base/admin/accounts/show?email=$a->{email}\n");
}

1;
