# Security notices (docs/login.md "Security notices"; Hearth::Security::Notice, identity 030) on a throwaway PostgreSQL: the
# audit rows that are notices queue an event (every door: the store's own verbs), the request's context says from where, a
# sign-in from a new place (and only after the account has a history), the sender's rules -- the first mail at once, the rest
# folded into one follow-up when the window ends, repeats collapsed to a count, four mails a day, urgent ones (a lock) at once,
# one mail per address, the recovery address only once confirmed and never for a new place, the old recovery address told of
# a change -- a Lock link of its own in each mail, an advisory lock so one node sends, a failed send put back, Roundcube's
# password change queued by the SQL function itself, the devices' new_device door.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use JSON::PP ();

require Pg; no warnings 'once';
my $pg = Pg::start();
plan skip_all => $Pg::why unless $pg;
my $dbh = $pg->{dbh};
require Hearth::Identity::Store; require Hearth::Identity::Password; require Hearth::Security::Notice; require Hearth::Identity::Lock; require Hearth::Mailer;

my $store = Hearth::Identity::Store->new(dbh => $dbh, key => 'k' x 32);
my $pw = 'a long test password';
my $mk = sub ($name, @roles) { return $store->create(email => "$name\@example.com", display_name => ucfirst $name, secret_hash => Hearth::Identity::Password::hash($pw), roles => ['user', @roles]) };
my $ann = $mk->('ann'); my $bob = $mk->('bob'); my $root = $mk->('root', 'admin');
$dbh->do("INSERT INTO identity.oauth_clients (client_id, name, secret_hash, redirect_uri) VALUES ('hearth-api', 'API', 'x', 'https://api.example.com/') ON CONFLICT DO NOTHING");
my $n = sub ($sql, @b) { my ($v) = $dbh->selectrow_array($sql, undef, @b); return $v // 0 };
my $events = sub ($id) { return $dbh->selectall_arrayref('SELECT kind, info::text AS info FROM identity.security_events WHERE account_id = ? AND mailed_at IS NULL ORDER BY id', { Slice => {} }, $id) };
my $kinds = sub ($id) { return [ map { $_->{kind} } @{ $events->($id) } ] };
my $clear = sub { $dbh->do('DELETE FROM identity.security_events'); $dbh->do('DELETE FROM identity.security_mails') };
my @sent;
my $mailer = Hearth::Mailer->new(from => 'noreply@example.com', transport => sub ($from, $rcpt, $msg) { push @sent, { to => $rcpt, text => $msg =~ s/\r\n/\n/gr }; 1 });
my $cfg = { base_domain => 'example.com', features => { login => {} } };
my $run = sub (%o) { @sent = (); return Hearth::Security::Notice::run(dbh => $dbh, cfg => $cfg, mailer => $o{mailer} // $mailer, %o) };
my $to = sub ($m) { return $m->{to} };

ok Hearth::Security::Notice::ready($store), 'identity 030: ready'; ok $store->lock_cols, 'the lock column';
is_deeply [ Hearth::Security::Notice::kinds() ], [ sort qw(reset_requested reset_completed password_changed recovery_changed twofa_enrolled twofa_removed recovery_codes app_connected token_created new_place new_device locked unlocked unlock_denied suspended unsuspended app_password_created app_password_revoked app_password_needed chat_identity_changed) ], 'the kinds';
# the chat identity's replacement (Hearth::Chat::App::identity_set audits chat.identity.set) is a notice -- urgent, with its own words -- only when the key changed
{
    my ($cid) = $dbh->selectrow_array('INSERT INTO identity.accounts (email) VALUES (?) RETURNING account_id', undef, 'chatty@example.com');
    is Hearth::Security::Notice::from_audit($store, $cid, 'chat.identity.set', { key_changed => 0, first => 1, device => 'd1' }), undef, 'the first identity, or a new list under the same key: no notice';
    is Hearth::Security::Notice::from_audit($store, $cid, 'chat.identity.set', { key_changed => 1, first => 0, device => 'd1', client => '203.0.113.9', via => 'chat' }), 'chat_identity_changed', 'a replaced key: the notice';
    is Hearth::Security::Notice::from_audit($store, $cid, 'chat.identity.set', { key_changed => 1, confirmed => 'totp', via => 'chat' }), 'chat_identity_changed', '...confirmed with a code too (so the owner has the record)';
    ok Hearth::Security::Notice::urgent('chat_identity_changed'), 'it goes at once';
    my $ev = $dbh->selectall_arrayref(q{SELECT info::text FROM identity.security_events WHERE account_id = ? ORDER BY id}, undef, $cid);
    is scalar @$ev, 2, 'two events queued';
    like Hearth::Security::Notice::words({ kind => 'chat_identity_changed', info => JSON::PP::decode_json($ev->[0][0]) }), qr/^The chat identity was replaced: a device set chat up again with a new identity key\. The people you chat with will see your safety number change\. If this was not you, lock the account with the link below, from 203\.0\.113\.9$/, 'the words, with where from';
    like Hearth::Security::Notice::words({ kind => 'chat_identity_changed', info => JSON::PP::decode_json($ev->[1][0]) }), qr/\(confirmed with the authenticator app\)$/, '...and how it was confirmed';
}

# ---- the places ----------------------------------------------------------------------------------------------------------
is Hearth::Security::Notice::place_of('192.0.2.77'), '192.0.2.0/24', 'IPv4: the /24';
is Hearth::Security::Notice::place_of('::ffff:198.51.100.9'), '198.51.100.0/24', 'IPv4-mapped: as IPv4';
is Hearth::Security::Notice::place_of('2001:db8:0:12::5'), '2001:db8:0:12::/64', 'IPv6: the /64';
is Hearth::Security::Notice::place_of('2001:db8::1'), '2001:db8:0:0::/64', 'IPv6 with ::';
is Hearth::Security::Notice::place_of('nonsense'), undef, 'anything else: none';

# ---- the audit rows that are notices -------------------------------------------------------------------------------------
{
    local $Hearth::Security::Notice::CONTEXT = { client => '192.0.2.7', ua => 'Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0', via => 'page', actor => 'ann@example.com' };
    $store->set_password($ann, Hearth::Identity::Password::hash('another long password'));
    $store->create_token($ann, 'reset', 2);
    $store->set_password($ann, Hearth::Identity::Password::hash($pw), link => 'reset');
    $store->create_personal_token($ann, name => 'laptop', scope => 'read', days => 30);
    $store->create_token($ann, 'invite', 2);                                   # not a notice
    $store->set_password($ann, Hearth::Identity::Password::hash($pw), link => 'invite');   # an invitation's first password: not one either
}
is_deeply $kinds->($ann), [qw(password_changed reset_requested reset_completed token_created)], 'a change, a reset asked and done, a token: each queued, the invitation not';
my $e = JSON::PP->new->decode($events->($ann)->[0]{info});
is $e->{client}, '192.0.2.7', 'from where'; is $e->{browser}, 'Firefox on Linux', 'the browser by its family'; ok !exists $e->{ua}, 'not the raw user agent';
ok !exists $e->{by}, 'by herself: no "by"';
{
    local $Hearth::Security::Notice::CONTEXT = { client => '192.0.2.9', via => 'page', actor => 'root@example.com' };
    $store->set_password($bob, Hearth::Identity::Password::hash('another long password'), via => 'admin');
    $store->set_status($bob, 'disabled'); $store->set_status($bob, 'active');
}
my @b = @{ $events->($bob) };
is_deeply [ map { $_->{kind} } @b ], [qw(password_changed suspended unsuspended)], 'an administrator\'s change, a suspension and its end';
is JSON::PP->new->decode($b[0]{info})->{by}, 'root@example.com', 'by whom, when not the account itself';
$store->set_password($bob, Hearth::Identity::Password::hash($pw));
is JSON::PP->new->decode($events->($bob)->[-1]{info})->{via}, undef, 'root\'s verb with no context: no client, no by';
# Roundcube's change goes through the SQL function: it queues the notice itself
$dbh->selectrow_array('SELECT identity.set_password(?, ?)', undef, 'bob@example.com', Hearth::Identity::Password::hash('webmail chose this one'));
is_deeply JSON::PP->new->decode($events->($bob)->[-1]{info}), { via => 'webmail' }, 'identity.set_password(): password_changed via webmail';
is Hearth::Security::Notice::words({ kind => 'password_changed', info => { via => 'webmail' } }), 'The password was changed in the webmail\'s settings', 'and its words';
# the devices' door
ok Hearth::Security::Notice::new_device($store, $bob, name => 'Pixel 9'), 'new_device queues one';
is $events->($bob)->[-1]{kind}, 'new_device';
ok !Hearth::Security::Notice::event($store, $bob, 'no_such_kind'), 'an unknown kind: nothing';
$clear->();

# ---- the recovery address: set, confirmed, changed -------------------------------------------------------------------------
$store->set_recovery_email($ann, 'ann.home@example.net');
my $r = $events->($ann)->[-1];
is $r->{kind}, 'recovery_changed'; is JSON::PP->new->decode($r->{info})->{address}, 'ann.home@example.net', 'set: the new address';
$store->confirm_recovery_email($ann);
$store->set_recovery_email($ann, 'ann.other@example.net');
my $ri = JSON::PP->new->decode($events->($ann)->[-1]{info});
is_deeply { map { $_ => $ri->{$_} } qw(address old old_confirmed) }, { address => 'ann.other@example.net', old => 'ann.home@example.net', old_confirmed => 1 }, 'changed: the old one and that it was confirmed';
like Hearth::Security::Notice::words({ kind => 'recovery_changed', info => $ri }), qr/^The recovery address changed from ann\.home\@example\.net to ann\.other\@example\.net$/, 'in words';

# ---- the first mail ------------------------------------------------------------------------------------------------------
my @l = $run->();
is scalar(@sent), 2, 'one mail to the account, one to the old confirmed recovery address (the new one is not confirmed yet)';
my %by = map { $to->($_) => $_ } @sent;
ok $by{'ann@example.com'} && $by{'ann.home@example.net'}, 'to whom' or diag explain [ keys %by ];
my $mailtext = sub ($m) { return $m->{text} // '' };
like $mailtext->($by{'ann@example.com'}), qr/Security notice for ann\@example\.com: 2 things happened/, 'the subject: how many';
like $mailtext->($by{'ann@example.com'}), qr/The recovery address was set to ann\.home\@example\.net/, 'every event of hers';
like $mailtext->($by{'ann@example.com'}), qr{https://login\.example\.com/lock/([A-Za-z0-9]{48})}, 'a Lock link';
my ($lt) = $mailtext->($by{'ann@example.com'}) =~ m{/lock/([A-Za-z0-9]{48})};
ok Hearth::Identity::Lock::token($store, $lt, 'lock'), 'the link\'s token is a live lock token';
like $mailtext->($by{'ann@example.com'}), qr{To unlock it, ask the administrators: https://login\.example\.com/unlock}, 'and how to unlock (her recovery address is not confirmed: the administrators)';
like $mailtext->($by{'ann.home@example.net'}), qr/was the recovery address of ann\@example\.com until this change/, 'the old address is told why it hears of it';
unlike $mailtext->($by{'ann.home@example.net'}), qr/was set to/, 'and only of the change that concerns it';
is $n->('SELECT count(*) FROM identity.security_events WHERE account_id = ? AND mailed_at IS NULL', $ann), 0, 'nothing of hers is waiting';
is $n->("SELECT count(*) FROM identity.security_mails WHERE account_id = ? AND kind = 'at_once'", $ann), 1, 'one mail recorded, at once (the recovery address changed: the account itself; the review of 2026-12-31, S3)';
like "@l", qr/ann\@example\.com: at_once mail with 2 event/, 'the journal line';

# ---- reset links asked for (passive): anyone who knows the address causes them -- no window, nothing of the cap, one a day ------
$store->confirm_recovery_email($ann);
$store->create_token($ann, 'reset', 2) for 1 .. 3;
$run->();
is scalar(@sent), 2, 'reset links asked for, nothing else pending, no window open: one mail of their own';
%by = map { $to->($_) => $_ } @sent;
like $mailtext->($by{'ann@example.com'}), qr/A password reset link was asked for -- 3 times, the last at /, 'three of the same: one line with a count';
like $mailtext->($by{'ann.other@example.net'}), qr/this address is the recovery address of ann\@example\.com/, 'the recovery address is told why';
is $n->("SELECT count(*) FROM identity.security_mails WHERE account_id = ? AND kind = 'passive'", $ann), 1, 'recorded as passive';
is $n->("SELECT count(*) FROM identity.security_mails WHERE account_id = ? AND kind IN ('first', 'digest')", $ann), 0, 'no window opened, nothing of the cap spent';
$store->create_token($ann, 'reset', 2);
$run->();
is scalar(@sent), 0, 'another ask the same day: it waits (one such mail a day)';
# ...and what changes the account is not held up by it: at once, the waiting ask riding along
$store->create_personal_token($ann, name => 'phone', scope => 'write');
$run->();
is scalar(@sent), 2, 'a personal token made: at once, whatever the reset asks did';
like $mailtext->($by{'ann@example.com'} = (grep { $to->($_) eq 'ann@example.com' } @sent)[0]), qr/A personal API token was made/, 'the token';
like $mailtext->($by{'ann@example.com'}), qr/A password reset link was asked for/, 'and the waiting ask rides along';

# ---- the window: folded kinds (a new place, the main password used by a program) -- the first goes, the rest wait for one digest --
my $fold = sub ($id, $client) { Hearth::Security::Notice::event($store, $id, 'app_password_needed', service => 'mail', client => $client) };
$fold->($ann, '192.0.2.70');
$run->();
is scalar(@sent), 2, 'a folded kind, no window open: the first mail';
is $n->("SELECT count(*) FROM identity.security_mails WHERE account_id = ? AND kind = 'first'", $ann), 1, 'recorded as a first';
$fold->($ann, '192.0.2.70') for 1 .. 3;
$run->();
is scalar(@sent), 0, 'within the window: nothing is sent';
$dbh->do("UPDATE identity.security_mails SET sent_at = sent_at - interval '7 hours' WHERE account_id = ?", undef, $ann);
$dbh->do("UPDATE identity.security_events SET at = at - interval '7 hours' WHERE account_id = ?", undef, $ann);
$run->();
is scalar(@sent), 2, 'the window is over: the follow-up, to the account and its recovery address';
%by = map { $to->($_) => $_ } @sent;
like $mailtext->($by{'ann@example.com'}), qr/1 more thing happened on ann\@example\.com/, 'the follow-up\'s subject';
like $mailtext->($by{'ann@example.com'}), qr/-- 3 times, the last at /, 'three of the same: one line with a count';
is $n->("SELECT count(*) FROM identity.security_mails WHERE account_id = ? AND kind = 'digest'", $ann), 1, 'recorded as the digest';
# a password change inside a window that a folded kind opened: at once (S3's test)
$fold->($ann, '192.0.2.71');
$run->();
is $n->("SELECT count(*) FROM identity.security_mails WHERE account_id = ? AND kind = 'first' AND sent_at > now() - interval '1 hour'", $ann), 1, 'a new first opens a window';
$store->set_password($ann, Hearth::Identity::Password::hash('another long password'), via => 'page');
$run->();
is scalar(@sent), 2, 'the password changed within the window: a mail at once';
like $mailtext->($sent[0]), qr/The password was changed/, 'saying so';

# ---- new place: recorded, told once there is a history, off by the realm's switch ---------------------------------------------
{
    local $Hearth::Security::Notice::CONTEXT = { client => '192.0.2.40', ua => 'Mozilla/5.0 (Macintosh; Mac OS X 14_0) Safari/605.1', via => 'page' };
    $store->create_session(session_id => 'a' x 48, account_id => $bob, days => 1, client => '192.0.2.40');
}
is_deeply $kinds->($bob), [], 'bob\'s first sign-in: recorded, no notice (no history yet)';
is $n->('SELECT count(*) FROM identity.signin_places WHERE account_id = ?', $bob), 1, 'the place recorded';
{
    local $Hearth::Security::Notice::CONTEXT = { client => '192.0.2.41', ua => 'Mozilla/5.0 (Macintosh; Mac OS X 14_0) Safari/605.1', via => 'page' };
    $store->create_session(session_id => 'b' x 48, account_id => $bob, days => 1, client => '192.0.2.41');
}
is_deeply $kinds->($bob), [], 'the same /24 and browser: nothing';
{
    local $Hearth::Security::Notice::CONTEXT = { client => '203.0.113.5', ua => 'curl/8.5', via => 'api' };
    $store->create_session(session_id => 'c' x 48, account_id => $bob, days => 1, client => '203.0.113.5', via => 'api', user_agent => 'curl/8.5');
}
is_deeply $kinds->($bob), ['new_place'], 'another network: a new place';
like Hearth::Security::Notice::words({ kind => 'new_place', info => JSON::PP->new->decode($events->($bob)->[0]{info}) }), qr/^A sign-in from a new place, from 203\.0\.113\.5, curl$/, 'in words';
$dbh->do("INSERT INTO identity.settings (name, value) VALUES ('security_notice_new_place', '0')");
{
    local $Hearth::Security::Notice::CONTEXT = { client => '198.51.100.5', via => 'page' };
    $store->create_session(session_id => 'd' x 48, account_id => $bob, days => 1, client => '198.51.100.5');
}
is_deeply $kinds->($bob), ['new_place'], 'switched off: no further one';
$dbh->do("DELETE FROM identity.settings WHERE name = 'security_notice_new_place'");
# a new place goes to the account's own address alone
$store->set_recovery_email($bob, 'bob.home@example.net'); $store->confirm_recovery_email($bob);
$dbh->do("DELETE FROM identity.security_events WHERE account_id = ? AND kind = 'recovery_changed'", undef, $bob);
$run->();
is_deeply [ sort map { $to->($_) } @sent ], ['bob@example.com'], 'a new place: the account\'s own address, never the recovery address';

# ---- the cap, and urgent ones past it -------------------------------------------------------------------------------------
$clear->();
$dbh->do("INSERT INTO identity.security_mails (account_id, kind, sent_at) VALUES (?, 'first', now() - interval '23 hours'), (?, 'digest', now() - interval '17 hours'), (?, 'first', now() - interval '9 hours'), (?, 'digest', now() - interval '3 hours')", undef, ($bob) x 4);
$fold->($bob, '192.0.2.80');
$run->();
is scalar(@sent), 0, 'four mails in 24 hours: the next folded one waits';
$store->create_personal_token($bob, name => 'x', scope => 'read');
$run->();
ok scalar(@sent), 'what changes the account goes past the cap (at_once; the review of 2026-12-31, S3)';
like $mailtext->((grep { $to->($_) eq 'bob@example.com' } @sent)[0]), qr/(?=.*personal API token was made)(?=.*main password was used)/s, 'the waiting one rides along';
is $n->("SELECT count(*) FROM identity.security_mails WHERE account_id = ? AND kind IN ('first', 'digest')", $bob), 4, 'and the cap\'s count is what it was';
$fold->($bob, '192.0.2.81');
Hearth::Identity::Lock::lock($store, $bob, how => 'admin', by => 'root@example.com');
$run->();
ok scalar(@sent), 'a lock is urgent: it goes past the cap';
my ($bm) = grep { $to->($_) eq 'bob@example.com' } @sent;
like $mailtext->($bm), qr/Your account bob\@example\.com was locked/, 'its subject';
like $mailtext->($bm), qr/The account was locked by an administrator \(by root\@example\.com\)/, 'what and by whom';
like $mailtext->($bm), qr{/unlock/request/([A-Za-z0-9]{48})}, 'the link that asks the administrators';
unlike $mailtext->($bm), qr{/lock/}, 'no Lock link for a locked account';
my ($rq) = $mailtext->($bm) =~ m{/unlock/request/([A-Za-z0-9]{48})};
ok Hearth::Identity::Lock::token($store, $rq, 'unlockreq'), 'a live request token';
like $mailtext->($bm), qr/main password was used/, 'what waited goes with it';
Hearth::Identity::Lock::unlock($store, $bob, how => 'admin', by => 'root@example.com');
$run->();
my ($um) = grep { $to->($_) eq 'bob@example.com' } @sent;
like $mailtext->($um), qr/Your account bob\@example\.com is unlocked/, 'the unlock: at once too';
like $mailtext->($um), qr{lock it again at once.*\n\n  https://login\.example\.com/lock/[A-Za-z0-9]{48}}s, 'with a Lock link in case it was not them';

# ---- one node sends: the advisory lock --------------------------------------------------------------------------------------
$clear->();
$store->create_personal_token($ann, name => 'y', scope => 'read');
my $other = $pg->{connect}->();
$other->selectrow_array('SELECT pg_advisory_lock(hashtext(?))', undef, Hearth::Security::Notice::LOCK_NAME());
is_deeply [ $run->() ], [], 'another node holds the lock: nothing done here';
is scalar(@sent), 0, 'nothing sent';
$other->selectrow_array('SELECT pg_advisory_unlock(hashtext(?))', undef, Hearth::Security::Notice::LOCK_NAME());

# ---- a send that fails everywhere is put back ----------------------------------------------------------------------------
my $broken = Hearth::Mailer->new(from => 'noreply@example.com', transport => sub (@) { die "connection refused\n" });
my @bl = $run->(mailer => $broken);
like "@bl", qr/could not send .*tried again next minute/, 'said';
is $n->('SELECT count(*) FROM identity.security_events WHERE account_id = ? AND mailed_at IS NULL', $ann), 1, 'the event is waiting again';
is $n->('SELECT count(*) FROM identity.security_mails WHERE account_id = ?', $ann), 0, 'no mail recorded';
$run->();
ok scalar(@sent), 'the next minute it goes';

# ---- a suspended account: its own mailbox takes nothing, the recovery address hears ------------------------------------------
$clear->();
$store->set_status($ann, 'disabled');
$run->();
is_deeply [ map { $to->($_) } @sent ], ['ann.other@example.net'], 'suspended: the recovery address only';
$store->set_status($ann, 'active');

# ---- the settings: the window --------------------------------------------------------------------------------------------
require Hearth::Identity::Security;
my $sv = Hearth::Identity::Security::current($store, $cfg);
is $sv->{notice_window_hours}, 6, 'the window: 6 hours by default'; is $sv->{notice_new_place}, 1, 'new place: on';
like exception(sub { Hearth::Identity::Security::parse('notice_window_hours', 0) }), qr/notice_window_hours is a whole number, 1 to 48/, 'bounds';

sub exception ($code) { return eval { $code->(); 1 } ? undef : $@ }

$pg->{stop}->();
done_testing;
