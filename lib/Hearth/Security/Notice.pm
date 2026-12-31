package Hearth::Security::Notice;
use v5.36;
use JSON::PP ();
use POSIX ();
use Scalar::Util ();
use List::Util ();
use Digest::SHA qw(sha256_hex);
use Hearth::Util ();

# Security notices (docs/login.md "Security notices"): a mail to the account -- and to its recovery address once that is
# confirmed -- when something happens that its owner should know of, with a "Lock my account" link in it for the case
# where it was not them. Identity 030's tables: identity.security_events (the queue), identity.security_mails (what was
# sent), identity.signin_places (where the account signed in from).
#
# How an event gets in:
#   event($store, $account_id, $kind, %info)  queues one; $store is a Hearth::Identity::Store or a DBI handle. Called by
#                                             the store itself for every audit row that is a notice (from_audit below,
#                                             from Store::_audit -- so every door is covered: the page, the API, the
#                                             admin page, root's `hearth account`), and by anyone else for a kind of
#                                             their own: new_device($store, $account_id, %info) is the devices' one.
#   from_audit($store, $id, $event, $details) the map from audit events to kinds, and the new-place check on login.ok
#   $CONTEXT                                  { client, ua, via, actor } of the request being served: the daemons set it
#                                             with `local` around every action (Hearth::Login::App, Hearth::API::App),
#                                             so a store verb deep down still says from where; root's verbs set none
#
# How it goes out: run(dbh => , cfg => , mailer => ) -- once a minute from `hearth fleet requests run` on every login node
# (Hearth::Login::every_minute), under an advisory lock so a pool sends once. The rules, because people tire of mail fast:
#   - the first event goes at once (within the minute); further events within the realm's window (notice_window_hours, 6
#     by default: Hearth::Identity::Security) fold into ONE follow-up mail "N more things happened", sent when the window
#     ends; the same event again and again is one line with a count
#   - at most MAILS_PER_DAY notice mails per account in any 24 hours; the rest wait for the next day's digest
#   - a lock and an unlock (urgent) go at once whatever the window and the count say
#   - what changes the account itself (at_once: a new password, a reset done, the recovery address, a second factor on
#     or off, new recovery codes, an app password, a personal token, an app allowed in, a new device) goes at once too,
#     and whatever waited rides along; such mails never count toward MAILS_PER_DAY -- a flood of them (AT_ONCE_PER_DAY
#     in 24 hours) falls back to the window and the cap. So nobody can delay the mail that says "your password was
#     changed" by sending cheap ones first (the review of 2026-12-31, S3)
#   - a reset link asked for (passive: anyone who knows the address can cause one, signed in or not) opens no window
#     and spends nothing of the cap: it rides along with the next mail, or, when nothing else is pending and no window
#     is open, goes as a mail of its own at most once in 24 hours
#   - one mail per address per event: the account's own address (while its mailbox takes mail), its recovery address
#     once confirmed (a new-place sign-in goes to the account's own address only), and -- when the recovery address
#     changed -- the old one if it was confirmed
# Every mail says what happened, when, from where (the client address and the browser), and carries its own Lock link:
# a one-time token (identity.tokens kind lock, 7 days, not tied to any session) that locks the account in one click
# (Hearth::Identity::Lock).

our $CONTEXT;      # { client, ua, via, actor } of the request being served (local in the daemons)

use constant WINDOW_HOURS   => 6;
use constant MAILS_PER_DAY  => 4;
use constant AT_ONCE_PER_DAY => 20;    # at_once mails in 24 hours before they fall back to the window and the cap
use constant LOCK_LINK_HOURS => 168;
use constant PLACE_DAYS     => 30;
use constant LOCK_NAME      => 'hearth.security.notices';
use constant GIVE_UP_HOURS  => 24;     # a notice no mail could carry for this long is dropped (audited), not tried for ever

# the kinds: words => what happened, as a sentence's start (the info adds to it); main_only => the account's own address
# alone (not the recovery address); urgent => at once, outside the window and the cap; at_once => at once as well, not
# counted toward the cap (AT_ONCE_PER_DAY a day at most that way); passive => opens no window, spends nothing: rides along,
# or goes alone once a day
my %KIND = (
    reset_requested  => { words => 'A password reset link was asked for', passive => 1 },
    reset_completed  => { words => 'The password was reset with a reset link', at_once => 1 },
    password_changed => { words => 'The password was changed', at_once => 1 },
    recovery_changed => { words => 'The recovery address changed', at_once => 1 },
    twofa_enrolled   => { words => 'A second factor was turned on', at_once => 1 },
    twofa_removed    => { words => 'A second factor was turned off', at_once => 1 },
    recovery_codes   => { words => 'New recovery codes were made for the authenticator app', at_once => 1 },
    app_connected    => { words => 'An app was allowed into the account', at_once => 1 },
    token_created    => { words => 'A personal API token was made', at_once => 1 },
    new_place        => { words => 'A sign-in from a new place', main_only => 1 },
    new_device       => { words => 'A new device was added', at_once => 1 },
    locked           => { words => 'The account was locked', urgent => 1 },
    unlocked         => { words => 'The account was unlocked', urgent => 1 },
    unlock_denied    => { words => 'A request to unlock the account was turned down by an administrator' },
    suspended        => { words => 'The account was suspended by an administrator' },
    # app passwords (identity 031; Hearth::Identity::AppPasswords)
    app_password_created => { words => 'An app password was made', at_once => 1 },
    app_password_revoked => { words => 'An app password was revoked' },
    app_password_needed  => { words => 'The main password was used by a mail, calendar or file program' },
    unsuspended      => { words => 'The account is active again' },
    # the chat identity KEY replaced (Hearth::Chat::App::identity_set): a device set chat up again -- or a stolen token did
    chat_identity_changed => { words => 'The chat identity was replaced: a device set chat up again with a new identity key', urgent => 1 },
);
sub kinds () { return sort keys %KIND }
sub known ($kind) { return exists $KIND{ $kind // '' } ? 1 : 0 }
sub urgent ($kind) { return $KIND{ $kind // '' }{urgent} ? 1 : 0 }
sub at_once ($kind) { return $KIND{ $kind // '' }{at_once} ? 1 : 0 }
sub passive ($kind) { return $KIND{ $kind // '' }{passive} ? 1 : 0 }
# the kinds a mail record may carry: identity 033 widened security_mails.kind to at_once and passive; a node whose database
# is not there yet records such a mail as the nearest of the old three (urgent: counted like one; digest: no window opened)
my %NARROW = (at_once => 'urgent', passive => 'digest');
sub mail_kinds_wide ($dbh) {
    my ($def) = eval { $dbh->selectrow_array("SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'security_mails_kind_check' AND conrelid = 'identity.security_mails'::regclass") };
    return (defined $def && $def =~ /at_once/) ? 1 : 0;
}

my $JSON = JSON::PP->new->canonical->utf8(0);
sub _dbh ($h) { return undef unless $h; return (Scalar::Util::blessed($h) && !$h->isa('DBI::db') && $h->can('dbh')) ? $h->dbh : $h }

# identity 030 there? Asked once per handle (a store keeps the answer on itself, a bare handle in the cache below)
my %READY;
sub ready ($h) {
    # a store answers from its own column check (identity 030 brings the lock's column and these tables together)
    return $h->lock_cols ? 1 : 0 if Scalar::Util::blessed($h) && !$h->isa('DBI::db') && $h->can('lock_cols');
    my $dbh = _dbh($h) or return 0;
    return 0 unless Scalar::Util::blessed($dbh) && $dbh->can('selectrow_array');
    my $k = Scalar::Util::refaddr($dbh);
    return $READY{$k} if defined $READY{$k} && $READY{$k};
    my ($ok) = eval { $dbh->selectrow_array("SELECT to_regclass('identity.security_events') IS NOT NULL") };
    return $READY{$k} = $ok ? 1 : 0;
}

# the request's context, as plain values
sub context () {
    my $c = $CONTEXT;
    return {} unless ref $c eq 'HASH';
    my %o;
    for my $k (qw(client ua via)) { $o{$k} = $c->{$k} if defined $c->{$k} && length $c->{$k} }
    my $actor = ref $c->{actor} eq 'CODE' ? eval { $c->{actor}->() } : $c->{actor};
    $o{actor} = $actor if defined $actor && length $actor;
    $o{ua} = substr($o{ua}, 0, 200) if defined $o{ua};
    return \%o;
}

# Queue one event: 1, or 0 when it could not be (no table yet, an unknown kind, no account). Never dies.
sub event ($store, $account_id, $kind, %info) {
    return 0 unless defined $account_id && $account_id =~ /^\d+$/ && known($kind);
    my $dbh = _dbh($store) or return 0;
    return 0 unless ready($dbh);
    my $ctx = context();
    my %i = (%$ctx, map { defined $info{$_} ? ($_ => $info{$_}) : () } keys %info);
    # who did it, when it was not the account itself (an administrator, a session of another account): `by`
    if (defined(my $actor = delete $i{actor})) {
        my ($own) = eval { $dbh->selectrow_array('SELECT lower(email) FROM identity.accounts WHERE account_id = ?', undef, $account_id) };
        $i{by} //= $actor if !defined $own || lc $actor ne $own;
    }
    if (defined $i{ua} && !defined $i{browser}) { require Hearth::Identity::Store; $i{browser} = Hearth::Identity::Store::browser_name($i{ua}) }
    delete $i{ua};          # the browser's family is what a mail says; the raw string stays in the audit row where there is one
    my $ok = eval { $dbh->do('INSERT INTO identity.security_events (account_id, kind, info) VALUES (?, ?, ?::jsonb)', undef, $account_id, $kind, $JSON->encode(\%i)); 1 };
    return $ok ? 1 : 0;
}
# the devices' kind (the devices table is another module's: this is the door it calls once a device is added)
sub new_device ($store, $account_id, %info) { return event($store, $account_id, 'new_device', %info) }

# The audit events that are notices, and what they become. Called by Hearth::Identity::Store::_audit after the audit row;
# answers the kind queued, or undef.
sub from_audit ($store, $id, $event, $d) {
    return undef unless defined $id && defined $event;
    $d = {} unless ref $d eq 'HASH';
    my @by = defined $d->{by} && !ref $d->{by} ? (by => $d->{by}) : ();
    my @via = defined $d->{via} ? (via => $d->{via}) : ();
    my ($kind, %info);
    if    ($event eq 'token.reset')             { $kind = 'reset_requested' }
    elsif ($event eq 'password.set')            { return undef if ($d->{link} // '') eq 'invite';
                                                  $kind = ($d->{link} // '') eq 'reset' ? 'reset_completed' : 'password_changed'; %info = (@via) }
    elsif ($event =~ /^recovery\.(set|cleared)$/) { $kind = 'recovery_changed'; %info = (map { defined $d->{$_} ? ($_ => $d->{$_}) : () } qw(address old old_confirmed)) }
    elsif ($event eq 'second_factor.enrolled')  { $kind = 'twofa_enrolled'; %info = (factor => $d->{kind}, (defined $d->{address} ? (address => $d->{address}) : ())) }
    elsif ($event =~ /^second_factor\.(removed|reset)$/) { $kind = 'twofa_removed'; %info = ((defined $d->{kind} ? (factor => $d->{kind}) : ()), ($1 eq 'reset' ? (reset => 1) : ()), (defined $d->{reason} ? (reason => $d->{reason}) : ())) }
    elsif ($event eq 'recovery_codes.renewed')  { $kind = 'recovery_codes' }
    elsif ($event eq 'app.connected')           { $kind = 'app_connected'; %info = (name => $d->{name} // $d->{client}, (defined $d->{scope} ? (scope => $d->{scope}) : ())) }
    elsif ($event eq 'token.created')           { $kind = 'token_created'; %info = (name => $d->{name}, scope => $d->{scope}, (defined $d->{days} ? (days => $d->{days}) : ())) }
    elsif ($event eq 'app_password.created')    { $kind = 'app_password_created'; %info = (name => $d->{name}, (ref $d->{scopes} eq 'ARRAY' ? (scope => join(', ', @{ $d->{scopes} })) : ()), (defined $d->{device} ? (device => $d->{device}) : ())) }
    elsif ($event eq 'app_password.revoked')    { $kind = 'app_password_revoked'; %info = (name => $d->{name}, (defined $d->{why} && $d->{why} ne 'revoked' ? (why => $d->{why}) : ())) }
    elsif ($event eq 'account.disabled')        { $kind = 'suspended' }
    elsif ($event eq 'account.active')          { $kind = 'unsuspended' }
    elsif ($event eq 'account.locked')          { $kind = 'locked'; %info = (map { defined $d->{$_} ? ($_ => $d->{$_}) : () } qw(how why)) }
    elsif ($event eq 'account.unlocked')        { $kind = 'unlocked'; %info = (map { defined $d->{$_} ? ($_ => $d->{$_}) : () } qw(how)) }
    elsif ($event eq 'unlock.answered')         { return undef unless ($d->{answer} // '') eq 'deny'; $kind = 'unlock_denied' }
    elsif ($event eq 'login.ok')                { return new_place($store, $id, client => $d->{client}, via => $d->{via}) ? 'new_place' : undef }
    elsif ($event eq 'chat.identity.set')       { return undef unless $d->{key_changed}; $kind = 'chat_identity_changed'; %info = (@via, (defined $d->{confirmed} ? (how => $d->{confirmed}) : ())) }
    else { return undef }
    %info = (%info, @by, (defined $d->{client} ? (client => $d->{client}) : ()));
    return event($store, $id, $kind, %info) ? $kind : undef;
}

# ---- where the account signs in from --------------------------------------------------------------------------------
# the network of a client address: an IPv4 address's /24 ("192.0.2.0/24"), an IPv6 address's /64 ("2001:db8:1:2::/64"),
# an IPv4-mapped one as IPv4; undef for anything else
sub place_of ($client) {
    return undef unless defined $client && length $client;
    my $a = $client =~ s/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)//ir;
    return "$1.$2.$3.0/24" if $a =~ /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/;
    return undef unless $a =~ /:/ && $a =~ /^[0-9a-f:]+$/i;
    my ($head, $tail) = split /::/, lc $a, 2;
    my @h = grep { length } split /:/, $head // '';
    my @t = defined $tail ? (grep { length } split /:/, $tail) : ();
    my @all = (@h, (defined $tail ? ('0') x (8 - @h - @t) : ()), @t);
    return undef unless @all == 8;
    return join(':', map { s/^0+(?=.)//r } @all[0 .. 3]) . '::/64';
}
# the realm's switch for this one notice (Hearth::Identity::Security notice_new_place; on unless an administrator turned it off)
sub new_place_on ($store) {
    my $v = (Scalar::Util::blessed($store) && $store->can('setting')) ? eval { $store->setting('security_notice_new_place') } : undef;
    return (defined $v && $v =~ /^(?:0|false|off|no)$/i) ? 0 : 1;
}
# A sign-in: the pair (network, browser) recorded; 1 when it is a new place worth a notice -- not seen in PLACE_DAYS days,
# and the account has signed in from somewhere before (an account's very first sign-in, or the first after this release,
# only starts the record: an upgrade must not mail everyone). Queues new_place itself.
sub new_place ($store, $id, %o) {
    my $dbh = _dbh($store) or return 0;
    return 0 unless ready($dbh);
    my $ctx = context();
    my $client = $o{client} // $ctx->{client};
    my $place = place_of($client) // return 0;
    require Hearth::Identity::Store;
    my $ua = $o{ua} // $ctx->{ua};
    my $browser = defined $ua && length $ua ? Hearth::Identity::Store::browser_name($ua) : '';
    my ($any, $recent) = $dbh->selectrow_array(<<'SQL', undef, PLACE_DAYS, $place, $browser, $id);
SELECT count(*), count(*) FILTER (WHERE last_seen > now() - make_interval(days => ?) AND place = ? AND browser = ?) FROM identity.signin_places WHERE account_id = ?
SQL
    $dbh->do(<<'SQL', undef, $id, $place, $browser);
INSERT INTO identity.signin_places (account_id, place, browser) VALUES (?, ?, ?)
ON CONFLICT (account_id, place, browser) DO UPDATE SET last_seen = now()
SQL
    return 0 if !$any || $recent;
    return 0 unless new_place_on($store);
    return event($dbh, $id, 'new_place', client => $client, (length $browser ? (browser => $browser) : ()), (defined $o{via} ? (via => $o{via}) : ()));
}

# ---- the words ----------------------------------------------------------------------------------------------------------
sub when_utc ($epoch) { return POSIX::strftime('%Y-%m-%d %H:%M UTC', gmtime($epoch // time)) }
# one event in a sentence: what happened, then by whom and from where
sub words ($e) {
    my $i = ref $e->{info} eq 'HASH' ? $e->{info} : {};
    my $k = $e->{kind};
    my $w = $KIND{$k} ? $KIND{$k}{words} : "Something happened ($k)";
    if ($k eq 'recovery_changed') {
        $w = defined $i->{address} && defined $i->{old} ? "The recovery address changed from $i->{old} to $i->{address}"
           : defined $i->{address} ? "The recovery address was set to $i->{address}"
           : defined $i->{old} ? "The recovery address was cleared (it was $i->{old})" : 'The recovery address was cleared';
    }
    elsif ($k =~ /^twofa_(enrolled|removed)$/) {
        my $f = ($i->{factor} // '') eq 'mail' ? 'the code by mail' . (defined $i->{address} ? " to $i->{address}" : '') : ($i->{factor} // '') eq 'totp' ? 'the authenticator app' : '';
        $w .= ": $f" if length $f;
        $w = 'Every second factor was reset by an operator' if $i->{reset};
        $w .= " ($i->{reason})" if defined $i->{reason};
    }
    elsif ($k eq 'app_connected' && defined $i->{name}) { $w .= ": $i->{name}" . (defined $i->{scope} ? " ($i->{scope})" : '') }
    elsif ($k eq 'token_created' && defined $i->{name}) { $w .= ": \"$i->{name}\"" . (defined $i->{scope} ? ", $i->{scope}" : '') . (defined $i->{days} ? ", good for $i->{days} days" : '') }
    elsif ($k eq 'new_device' && defined $i->{name}) { $w .= ": $i->{name}" }
    elsif ($k =~ /^app_password_(created|revoked)$/ && defined $i->{name}) { $w .= ": \"$i->{name}\"" . (defined $i->{scope} ? " ($i->{scope})" : '') . (defined $i->{device} ? ", for the device $i->{device}" : '') . (defined $i->{why} ? " ($i->{why})" : '') }
    elsif ($k eq 'app_password_needed') {
        my $svc = { mail => 'mail (IMAP or sending)', calendar => 'calendars or contacts', files => 'files (WebDAV)' }->{ $i->{service} // '' };
        $w .= " for $svc" if $svc;
        $w .= " from $i->{client}" if defined $i->{client} && length $i->{client};
        my $until = defined $i->{until} ? substr($i->{until}, 0, 10) : undef;
        return $w . '. Make an app password for each such program on the account page (App passwords)' . (defined $until ? ": your main password stops working there on $until" : '') . ' (this notice comes at most once a day)';
    }
    elsif ($k eq 'password_changed' && ($i->{via} // '') eq 'webmail') { $w .= ' in the webmail\'s settings' }
    elsif ($k eq 'locked') { $w .= { link => ' from the link in a notice mail', page => ' from the account page', api => ' over the API', admin => ' by an administrator', cli => ' by an operator' }->{ $i->{how} // '' } // ''; $w .= " ($i->{why})" if defined $i->{why} && length $i->{why} }
    elsif ($k eq 'unlocked') { $w .= { code => ' with a code mailed to the recovery address', admin => ' by an administrator', request => ' by an administrator, at your request', cli => ' by an operator' }->{ $i->{how} // '' } // '' }
    elsif ($k eq 'chat_identity_changed') {
        $w .= defined $i->{how} ? ' (confirmed with ' . ({ totp => 'the authenticator app', mail => 'a mailed code', recovery => 'a recovery code' }->{ $i->{how} } // 'a code') . ')'
                                : '. The people you chat with will see your safety number change. If this was not you, lock the account with the link below';
    }
    $w .= " (by $i->{by})" if defined $i->{by} && length $i->{by};
    $w .= ' (by an operator on the server)' if !defined $i->{by} && !defined $i->{client} && ($i->{via} // '') eq 'cli' && $k !~ /^(?:locked|unlocked)$/;
    my @from = grep { defined && length } $i->{client}, $i->{browser};
    $w .= ', from ' . join(', ', @from) if @from;
    return $w;
}
# a group of the same event: one line, with a count when it happened more than once
sub group_key ($e) { my $i = $e->{info} // {}; return join "\0", $e->{kind}, map { $i->{$_} // '' } qw(client browser name address old by factor how service) }
sub lines (@events) {
    my (%seen, @order);
    for my $e (@events) { my $k = group_key($e); push @order, $k unless $seen{$k}; push @{ $seen{$k} }, $e }
    my @l;
    for my $k (@order) {
        my @g = @{ $seen{$k} };
        my $last = $g[-1];
        push @l, '  - ' . when_utc($g[0]{at}) . ': ' . words($last) . (@g > 1 ? ' -- ' . scalar(@g) . ' times, the last at ' . when_utc($last->{at}) : '') . '.';
    }
    return @l;
}

# ---- the sender ---------------------------------------------------------------------------------------------------------
sub _window_hours ($store, $cfg) {
    require Hearth::Identity::Security;
    my $v = eval { Hearth::Identity::Security::current($store, $cfg) } // {};
    my $h = $v->{notice_window_hours};
    return (defined $h && $h =~ /^\d+$/ && $h >= 1) ? $h + 0 : WINDOW_HOURS;
}

# One pass: every account with events not mailed yet, each decided by the rules above. Options: dbh, cfg (base_domain,
# features.login.controller, the window), mailer (->send), link_base ('https://login.<bd>' by default), now (tests).
# Answers the lines it did (for the journal). Takes the advisory lock and answers () when another node holds it.
sub run (%o) {
    my $dbh = $o{dbh} or return ();
    return () unless ready($dbh);
    my ($got) = $dbh->selectrow_array('SELECT pg_try_advisory_lock(hashtext(?))', undef, LOCK_NAME);
    return () unless $got;
    my @l = eval { _run(%o) };
    my $e = $@;
    $dbh->selectrow_array('SELECT pg_advisory_unlock(hashtext(?))', undef, LOCK_NAME);
    return $e ? ('notices: ' . Hearth::Util::errmsg($e)) : @l;
}
sub _run (%o) {
    my $dbh = $o{dbh};
    require Hearth::Identity::Store; require Hearth::Identity::Lock;
    my $store = Hearth::Identity::Store->new(dbh => $dbh);
    my $cfg = $o{cfg} // {};
    my ($now) = $o{now} // $dbh->selectrow_array('SELECT extract(epoch FROM now())::bigint');
    my $window = _window_hours($store, $cfg) * 3600;
    my $wide = mail_kinds_wide($dbh);
    my @l;
    my $ids = $dbh->selectcol_arrayref('SELECT DISTINCT account_id FROM identity.security_events WHERE mailed_at IS NULL ORDER BY account_id');
    for my $id (@$ids) {
        my $events = [ map { +{ id => $_->{id}, kind => $_->{kind}, at => $_->{at} + 0, info => (eval { $JSON->decode($_->{info}) } // {}) } }
                       @{ $dbh->selectall_arrayref('SELECT id, kind, info::text AS info, extract(epoch FROM at)::bigint AS at FROM identity.security_events WHERE account_id = ? AND mailed_at IS NULL ORDER BY at, id', { Slice => {} }, $id) } ];
        next unless @$events;
        my $a = $store->find_by_id($id);
        unless ($a && $a->{status} ne 'deleted') { _mark($dbh, $events, undef); next }
        my $urgent  = (grep { urgent($_->{kind}) } @$events) ? 1 : 0;
        my $at_once = (grep { at_once($_->{kind}) } @$events) ? 1 : 0;
        my $passive_only = (grep { !passive($_->{kind}) } @$events) ? 0 : 1;
        # the folded mails of the day (the cap), the at_once ones (their own, higher cap), the passive ones (one a day)
        my ($n24, $n_once, $n_passive) = $dbh->selectrow_array(<<'SQL', undef, $id, $now);
SELECT count(*) FILTER (WHERE kind IN ('first', 'digest')), count(*) FILTER (WHERE kind IN ('at_once', 'urgent')), count(*) FILTER (WHERE kind = 'passive')
  FROM identity.security_mails WHERE account_id = ? AND sent_at > to_timestamp(?) - interval '24 hours'
SQL
        my ($first) = $dbh->selectrow_array("SELECT max(extract(epoch FROM sent_at))::bigint FROM identity.security_mails WHERE account_id = ? AND kind = 'first'", undef, $id);
        my $open = defined $first && $now - $first < $window ? 1 : 0;           # a window is open: folded events wait for its end
        my $kind;
        if ($urgent) { $kind = 'urgent' }
        elsif ($at_once && $n_once < AT_ONCE_PER_DAY) { $kind = 'at_once' }       # what changes the account goes now, the rest rides along
        elsif ($passive_only) {
            next if $open || $n_passive >= 1;                                     # rides in the window's digest, or one such mail a day
            $kind = 'passive';
        }
        elsif ($n24 >= MAILS_PER_DAY) { next }                                    # the day's mails are out: the next day's digest takes these
        elsif (!$open) {
            # the window after the last first mail is over: what waited in it is the follow-up, anything newer starts afresh
            $kind = (defined $first && grep { $_->{at} < $first + $window } @$events) ? 'digest' : 'first';
        }
        else { next }                                                             # within the window: they wait for its end
        push @l, _send($store, $cfg, $a, $events, $kind, %o, now => $now, wide => $wide);
    }
    # housekeeping: what was mailed long ago, the places not seen for a year, dead tombstones and codes, old revoked app passwords
    $dbh->do("DELETE FROM identity.security_events WHERE mailed_at IS NOT NULL AND mailed_at < now() - interval '90 days'");
    $dbh->do("DELETE FROM identity.security_mails WHERE sent_at < now() - interval '90 days'");
    $dbh->do("DELETE FROM identity.signin_places WHERE last_seen < now() - interval '400 days'");
    $dbh->do('DELETE FROM identity.lock_tombstones WHERE expires_at < now()');
    $dbh->do('DELETE FROM identity.unlock_codes WHERE expires_at < now()');
    eval { require Hearth::Identity::AppPasswords; Hearth::Identity::AppPasswords::purge($dbh) };      # app passwords revoked 90 days ago (identity 031)
    return @l;
}
sub _mark ($dbh, $events, $mail_id) {
    my @ids = map { $_->{id} } @$events;
    return unless @ids;
    $dbh->do('UPDATE identity.security_events SET mailed_at = now(), digest_id = ? WHERE id IN (' . join(',', ('?') x @ids) . ')', undef, $mail_id, @ids);
}

# who gets what: [ { to, role => own|recovery|old, events => [...] } ]
sub recipients ($store, $a, $events) {
    my @r;
    my %seen;
    my $add = sub ($to, $role, @ev) { return unless defined $to && length $to && @ev; return if $seen{ lc $to }++; push @r, { to => $to, role => $role, events => \@ev } };
    # the account's own mailbox: while it takes mail (a suspended or archived account's refuses it; a locked one's still takes it)
    $add->($a->{email}, 'own', @$events) if ($a->{status} // '') eq 'active';
    my $rec = eval { $store->recovery_address($a->{account_id}) };
    $add->($rec->{address}, 'recovery', grep { !$KIND{ $_->{kind} }{main_only} } @$events) if $rec && $rec->{confirmed};
    for my $e (grep { $_->{kind} eq 'recovery_changed' && $_->{info}{old_confirmed} && defined $_->{info}{old} } @$events) {
        $add->($e->{info}{old}, 'old', grep { $_->{kind} eq 'recovery_changed' && lc($_->{info}{old} // '') eq lc $e->{info}{old} } @$events);
    }
    return @r;
}

sub _send ($store, $cfg, $a, $events, $kind, %o) {
    my $dbh = $store->dbh;
    my @to = recipients($store, $a, $events);
    my $bd = $cfg->{base_domain} // 'example.com';
    my $base = $o{link_base} // "https://login.$bd";
    unless (@to) {
        _mark($dbh, $events, undef);
        my $n = devices($store, $a, $events, $kind, base => $base);
        return "notices: $a->{email}: " . scalar(@$events) . ' event(s), no address takes mail now: dropped' . ($n ? "; $n device(s) told" : '');
    }
    # written down first (the events marked in the same transaction), sent after: a crash between the two loses a notice
    # rather than sending one twice; a send that fails everywhere puts the events back for the next minute
    $dbh->begin_work;
    my $stored = ($o{wide} // mail_kinds_wide($dbh)) ? $kind : ($NARROW{$kind} // $kind);
    my ($mail_id) = eval {
        my ($m) = $dbh->selectrow_array('INSERT INTO identity.security_mails (account_id, kind, events, sent_to) VALUES (?, ?, ?, ?) RETURNING mail_id', undef, $a->{account_id}, $stored, scalar(@$events), join(', ', map { $_->{to} } @to));
        _mark($dbh, $events, $m);
        $dbh->commit; ($m);
    };
    unless ($mail_id) { my $e = $@; eval { $dbh->rollback }; die $e }
    my ($sent, @failed) = (0);
    for my $r (@to) {
        my %m = eval { compose($store, $cfg, $a, $r, $kind, base => $base) };
        if (!%m) { push @failed, "$r->{to}: " . Hearth::Util::errmsg($@); next }
        if (eval { $o{mailer}->send(to => $r->{to}, %m); 1 }) { $sent++ }
        else { push @failed, "$r->{to}: " . Hearth::Util::errmsg($@) }
    }
    if (!$sent) {
        my $oldest = List::Util::min(map { $_->{at} } @$events);
        if (($o{now} // time) - $oldest < GIVE_UP_HOURS * 3600) {
            # nothing went: back in the queue for the next minute
            $dbh->do('UPDATE identity.security_events SET mailed_at = NULL, digest_id = NULL WHERE digest_id = ?', undef, $mail_id);
            $dbh->do('DELETE FROM identity.security_mails WHERE mail_id = ?', undef, $mail_id);
            return "notices: $a->{email}: could not send (" . join('; ', @failed) . '): tried again next minute';
        }
    }
    eval { $store->audit($a->{account_id}, 'mail.failed', { what => 'security notice', error => join('; ', @failed) }) } if @failed;
    my $told = devices($store, $a, $events, $kind, base => $base);
    return "notices: $a->{email}: $kind mail with " . scalar(@$events) . ' event(s) to ' . join(', ', map { $_->{to} } @to) . (@failed ? ' (failed: ' . join('; ', @failed) . ')' : '')
         . ($told ? "; $told device(s) told" : '');
}

# The same notice to the account's devices (identity 029; docs/notifications.md): ONE notification of kind security, a copy
# per live device, once the mail is written down (a mail put back in the queue tells nobody yet). A short title, the event
# lines, a link to the account page's Lock block (to the unlock page when the account is locked) -- never a one-click lock
# token: a notification is readable by every device of the account. Answers how many devices got it; never dies.
use constant DEVICE_BODY_MAX => 1000;
sub devices ($store, $a, $events, $kind, %o) {
    my $n = eval {
        require Hearth::Notifications;
        return 0 unless Hearth::Notifications::ready($store);
        my $base = $o{base} // 'https://login.example.com';
        my @ev = @$events;
        my $only = @ev == 1 ? $ev[0] : undef;
        my $locked = Hearth::Identity::Lock::is_locked($store, $a->{account_id});
        my $title = ($kind eq 'urgent' && grep { $_->{kind} eq 'locked' } @ev) ? 'Your account was locked'
                  : ($kind eq 'urgent' && grep { $_->{kind} eq 'unlocked' } @ev) ? 'Your account is unlocked'
                  : $only ? ($KIND{ $only->{kind} } // { words => 'Something happened' })->{words}
                  : scalar(@ev) . ' things happened on your account';
        my $body = join "\n", map { s/^\s+-\s+//r } lines(@ev);
        $body = substr($body, 0, DEVICE_BODY_MAX - 3) . '...' if length $body > DEVICE_BODY_MAX;
        my $last = $ev[-1];
        my %p = (event => ($only ? $only->{kind} : 'several'), title => $title, body => $body, at => Hearth::Util::iso_time($last->{at}),
                 link => ($locked ? "$base/unlock" : "$base/account#lock"));
        $p{client} = $only->{info}{client} if $only && defined $only->{info}{client} && !ref $only->{info}{client};
        $p{device} = $only->{info}{name} if $only && $only->{kind} eq 'new_device' && defined $only->{info}{name} && !ref $only->{info}{name};
        my $r = Hearth::Notifications::notify($store, $a->{account_id}, kind => 'security', payload => \%p);
        $r->{devices};
    };
    return $n // 0;
}

# the mail for one recipient: (subject => , body => ). A lock link of its own in it (a fresh token), unless the account is
# locked already: then how to unlock it and, for the lock's own mail, the link that asks the administrators.
sub compose ($store, $cfg, $a, $r, $kind, %o) {
    my $bd = $cfg->{base_domain} // 'example.com';
    my $base = $o{base} // "https://login.$bd";
    my @ev = @{ $r->{events} };
    my $email = $a->{email};
    my $locked = Hearth::Identity::Lock::is_locked($store, $a->{account_id});
    my $n = scalar(my @lines = lines(@ev));
    my $only = $n == 1 ? $ev[0] : undef;
    my $subject = ($kind eq 'urgent' && (grep { $_->{kind} eq 'locked' } @ev)) ? "Your account $email was locked"
                : ($kind eq 'urgent' && (grep { $_->{kind} eq 'unlocked' } @ev)) ? "Your account $email is unlocked"
                : $kind eq 'digest' ? "$n more thing" . ($n == 1 ? '' : 's') . " happened on $email"
                : $only ? "Security notice for $email: " . lcfirst(($KIND{ $only->{kind} } // { words => 'something happened' })->{words})
                : "Security notice for $email: $n things happened";
    my $why = $r->{role} eq 'recovery' ? "You get this because this address is the recovery address of $email.\n\n"
            : $r->{role} eq 'old' ? "You get this because this address was the recovery address of $email until this change.\n\n" : '';
    my $intro = $kind eq 'digest' ? "Since the last notice, more happened on the account $email at $bd:" : "This is a security notice from $bd about the account $email:";
    my $body = "Hello,\n\n$intro\n\n" . join("\n", @lines) . "\n\n$why";
    if ($locked) {
        $body .= "The account is locked now: nothing can sign in to it and nothing is sent from it; programs already connected to the mailbox are disconnected within a minute; mail to it still arrives.\n\n" . Hearth::Identity::Lock::unlock_how($store, $cfg, $a, base => $base) . "\n";
        if (grep { $_->{kind} eq 'locked' } @ev) {
            my $raw = Hearth::Identity::Lock::make_token($store, $a->{account_id}, 'unlockreq');
            $body .= "\nTo ask the administrators to unlock it, without typing anything else:\n\n  $base/unlock/request/$raw\n\nThat link works once, for 7 days.\n";
        }
    }
    elsif (grep { $_->{kind} eq 'unlocked' } @ev) {
        $body .= "If you did not ask for this, lock it again at once and tell the administrators:\n\n  $base/lock/" . Hearth::Identity::Lock::make_token($store, $a->{account_id}, 'lock') . "\n\nThe link works once, for 7 days, and needs no sign-in.\n";
    }
    else {
        my $raw = Hearth::Identity::Lock::make_token($store, $a->{account_id}, 'lock');
        $body .= "If this was you, there is nothing else to do.\n\n"
               . "If it was not you, lock the account now -- one click, no sign-in needed (the page asks you to confirm):\n\n  $base/lock/$raw\n\n"
               . "The link works once, for 7 days. A locked account cannot sign in anywhere (the sign-in page, the apps, mail programs) and sends nothing; "
               . "programs already connected to the mailbox are disconnected within a minute; mail to it still arrives. "
               . Hearth::Identity::Lock::unlock_how($store, $cfg, $a, base => $base) . "\n";
    }
    return (subject => $subject, body => $body);
}

1;
