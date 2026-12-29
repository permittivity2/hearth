# Mail out while limited (docs/invites.md "Mail out while limited"; schema identity 020). THE HARD RULE FIRST: an
# account in good standing has no limit on mail out -- identity.send_check never counts it and never refuses it, whatever
# the realm's number or its own number says; Hearth's Postfix carries no rate limit on sending either. Then: the
# migration (idempotent, its check), a limited account counted and refused past the realm's number (the rules' 20 by
# default, an administrator's number over it, 0 = nothing goes out), an account's own number over the realm's, "no limit
# even while limited", a banned account refused, a change of the realm's number applying at once; the store's words and
# audit rows; the admin page's Limits (the mail-out number and the invite numbers moved there; Invite points to it;
# Settings keeps the second factor only) and the account page's block; the account's own pages and mails reading its
# number; the API (send-limit-settings, set-send-limit-settings, send-limit, set-send-limit; the person's standing),
# `hearth account send-settings` / `send-limit` and their MCP tools -- on a throwaway PostgreSQL, skipped where none can
# be made.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use JSON::PP ();
use Hearth::Util qw(slurp spew_atomic);

plan skip_all => 'Mojolicious is not installed' unless eval { require Test::Mojo; 1 };
require Pg; no warnings "once";
my $pg = Pg::start();
plan skip_all => $Pg::why unless $pg;
$ENV{MOJO_REVERSE_PROXY} = 1;
my $dbh = $pg->{dbh};
require Hearth::Identity::Store; require Hearth::Identity::Standing; require Hearth::Identity::Password; require Hearth::Identity::Admin;
my $store = Hearth::Identity::Store->new(dbh => $dbh);
my @mails;
{ package FakeMailer82; sub new ($c) { bless {}, $c } sub send ($self, %m) { push @mails, { %m }; return 1 } sub where { 'test' } sub from { 'noreply@example.com' } }
my $cfg = { base_domain => 'example.com', features => { login => { admin_second_factor => JSON::PP::false }, mail => { domains => [] } } };
my $pw = 'a long test password';
my $mk = sub ($name, %o) {
    my $id = $store->create(email => "$name\@example.com", display_name => ucfirst $name, secret_hash => Hearth::Identity::Password::hash($pw), roles => [ 'user', ($o{admin} ? 'admin' : ()) ]);
    $dbh->do("UPDATE identity.accounts SET created_at = now() - interval '400 days', recovery_email = ? WHERE account_id = ?", undef, "$name\@outside.example.org", $id);
    return $id;
};
my $file = "$FindBin::Bin/../schema/identity/020_send_limit.sql";

# ---- the migration --------------------------------------------------------------------------------------------------
my ($col) = $dbh->selectrow_array("SELECT data_type FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'accounts' AND column_name = 'send_limit'");
is $col, 'integer', 'identity 020: identity.accounts.send_limit, an integer';
$dbh->do("CREATE ROLE mail LOGIN PASSWORD 'mailpw'");
$dbh->do('GRANT USAGE ON SCHEMA identity TO mail');
ok eval { $dbh->do(slurp($file)); $dbh->do(slurp($file)); 1 }, 'the migration runs again, twice, without an error (several identity nodes apply it; the mail role exists now)' or diag $@;
my ($rec) = $dbh->selectrow_array("SELECT count(*) FROM schema_migrations WHERE module = 'identity' AND version = 20");
is $rec, 1, 'recorded once';
my ($secdef, $conf) = $dbh->selectrow_array("SELECT prosecdef, array_to_string(proconfig, ',') FROM pg_proc WHERE oid = 'identity.send_check(text)'::regprocedure");
ok $secdef, 'send_check is still SECURITY DEFINER'; is $conf, 'search_path=identity, pg_temp', 'with its search path';
my ($pub) = $dbh->selectrow_array("SELECT has_function_privilege('public', 'identity.send_check(text)', 'EXECUTE')");
ok !$pub, 'PUBLIC may not run it';
my ($mailx) = $dbh->selectrow_array("SELECT has_function_privilege('mail', 'identity.send_check(text)', 'EXECUTE')");
ok $mailx, 'the mail role may';
my $good = $mk->('good'); my $lim = $mk->('lim'); my $own = $mk->('own'); my $free = $mk->('free'); my $zero = $mk->('zero'); my $ban = $mk->('ban'); my $boss = $mk->('boss', admin => 1);
ok !eval { $dbh->do('UPDATE identity.accounts SET send_limit = -2 WHERE account_id = ?', undef, $good); 1 }, '-2 is refused by the check';
ok !eval { $dbh->do('UPDATE identity.accounts SET send_limit = 100001 WHERE account_id = ?', undef, $good); 1 }, 'so is 100001';

# ---- send_check, as the mail role runs it -----------------------------------------------------------------------------
my $st = Hearth::Identity::Standing->new(dbh => $dbh, cfg => $cfg, mailer => FakeMailer82->new, now => sub { time });
my $by = { account_id => $boss, email => 'boss@example.com' };
my $mdbh = $pg->{connect}->(user => 'mail', password => 'mailpw');
my $chk = sub ($login) { my ($x) = $mdbh->selectrow_array('SELECT identity.send_check(?)', undef, $login); $x };
my $counted = sub ($id) { my ($n) = $dbh->selectrow_array('SELECT sum(sent) FROM identity.send_counts WHERE account_id = ?', undef, $id); $n };
my $run = sub ($login, $n) { my %a; $a{ $chk->($login) =~ s/ .*//r }++ for 1 .. $n; return \%a };

# THE HARD RULE: good standing is never counted or refused -- by default, with the realm's number at 0, with its own
# number at 0, at any count
is_deeply $run->('good@example.com', 500), { DUNNO => 500 }, 'good standing: 500 recipients, every one DUNNO';
ok !defined $counted->($good), 'good standing: never counted';
$st->set_send_settings(0, by => $by, via => 'test');
$dbh->do('UPDATE identity.accounts SET send_limit = 0 WHERE account_id = ?', undef, $good);
is_deeply $run->('GOOD@example.com', 300), { DUNNO => 300 }, 'good standing with the realm\'s number at 0 AND its own at 0: still DUNNO every time';
ok !defined $counted->($good), 'and still never counted';
$dbh->do('UPDATE identity.accounts SET send_limit = NULL WHERE account_id = ?', undef, $good);
$st->set_send_settings(undef, by => $by, via => 'test');
is $chk->('nobody@example.com'), 'DUNNO', 'an unknown login: DUNNO (Postfix decides as ever)';

# limited, the default: the rules' 20
$st->set_standing($lim, 'limited', reason => 'Test.', abuse => 0, by => $by);
is_deeply $run->('lim@example.com', 20), { DUNNO => 20 }, 'limited: twenty recipients go';
like $chk->('lim@example.com'), qr/^REJECT 5\.7\.1 This account is limited to 20 recipients a day; try again tomorrow$/, 'the 21st is refused';
is $counted->($lim), 20, 'counted up to the number, a refused one not counted';
# the realm's number, set by an administrator, applies at once
$st->set_send_settings(25, by => $by, via => 'test');
is_deeply $run->('lim@example.com', 5), { DUNNO => 5 }, 'the realm\'s number raised to 25: five more go';
like $chk->('lim@example.com'), qr/limited to 25 recipients a day/, 'the 26th is refused, naming 25';
$st->set_send_settings(3, by => $by, via => 'test');
like $chk->('lim@example.com'), qr/limited to 3 recipients a day/, 'lowered to 3: refused at once';
# the realm's number over the rules' table; the table alone once the setting goes
$dbh->do("UPDATE identity.scs_rules SET value = 40 WHERE name = 'limited_daily_sends'");
like $chk->('lim@example.com'), qr/limited to 3 /, 'the realm\'s number goes before the rules\' table';
$st->set_send_settings(undef, by => $by, via => 'test');
is_deeply $run->('lim@example.com', 15), { DUNNO => 15 }, 'back to the default: the table\'s 40 holds (25 counted, 15 more go)';
like $chk->('lim@example.com'), qr/limited to 40 /, 'and the 41st is refused';
$dbh->do("UPDATE identity.scs_rules SET value = 20 WHERE name = 'limited_daily_sends'");
# an account's own number goes before the realm's
$st->set_send_settings(3, by => $by, via => 'test');
$st->set_standing($own, 'limited', reason => 'Test.', abuse => 0, by => $by);
$st->set_send_limit($own, per_day => 5, by => $by, via => 'test');
is_deeply $run->('own@example.com', 5), { DUNNO => 5 }, 'its own 5 over the realm\'s 3: five go';
like $chk->('own@example.com'), qr/limited to 5 recipients a day/, 'the 6th is refused, naming 5';
# no limit even while limited
$st->set_standing($free, 'limited', reason => 'Test.', abuse => 0, by => $by);
$st->set_send_limit($free, unlimited => 1, by => $by, via => 'test');
is_deeply $run->('free@example.com', 200), { DUNNO => 200 }, 'limited with no limit even while limited: 200 go';
ok !defined $counted->($free), '...and none is counted';
# 0: nothing goes out
$st->set_standing($zero, 'limited', reason => 'Test.', abuse => 0, by => $by);
$st->set_send_limit($zero, per_day => 0, by => $by, via => 'test');
like $chk->('zero@example.com'), qr/^REJECT 5\.7\.1 This account is limited: no mail goes out from it while the limit lasts$/, 'its own 0: the first is refused';
$st->set_send_limit($zero, by => $by, via => 'test');
$st->set_send_settings(0, by => $by, via => 'test');
like $chk->('zero@example.com'), qr/no mail goes out/, 'the realm\'s 0, no number of its own: refused too';
is_deeply $run->('free@example.com', 3), { DUNNO => 3 }, '...while the account with no limit even while limited still sends';
$st->set_send_settings(undef, by => $by, via => 'test');
# banned: refused, its own "no limit" or not
$st->set_send_limit($ban, unlimited => 1, by => $by, via => 'test');
$st->set_standing($ban, 'banned', reason => 'Test.', abuse => 0, by => $by);
like $chk->('ban@example.com'), qr/^REJECT 5\.7\.1 This account is banned/, 'banned: refused, even with no limit while limited';
# reinstated: good standing again, no limit
$st->set_standing($lim, 'good', reason => 'Fine.', by => $by);
is_deeply $run->('lim@example.com', 50), { DUNNO => 50 }, 'reinstated: no limit again, past the day\'s count';

# ---- Hearth's Postfix: no rate limit on sending ------------------------------------------------------------------------
{
    require Hearth::Config; require Hearth::Mail;
    my $m = Hearth::Mail->new(name => 'mail', config => Hearth::Config->new(conf_path => do { my $p = "$pg->{dir}/hearth.conf"; spew_atomic($p, "base_domain: example.com\n"); $p }), fcfg => { enabled => 1 });
    $m->{dbh} = $dbh;
    my $ps = $m->postfix_settings;
    my @rate = grep { /rate_limit|message_rate|recipient_rate|_recipient_limit|destination_rate|anvil/ && $_ ne 'smtpd_client_auth_rate_limit' } sort keys %$ps;
    is_deeply \@rate, [], 'main.cf carries no limit on sending (only the AUTH attempts are throttled)' or diag explain { map { $_ => $ps->{$_} } @rate };
    my %svc = $m->submission_params;
    is_deeply [ grep { /rate|limit/ } sort keys %svc ], [], 'nor do the submission services';
}

# ---- the store --------------------------------------------------------------------------------------------------------
my $s = $st->send_settings;
is_deeply { map { $_ => $s->{$_} } qw(per_day default min max custom editable) }, { per_day => 20, default => 20, min => 0, max => 100000, custom => 0, editable => 1 }, 'send_settings: 20, the default';
my $e = eval { $st->set_send_settings(100001, by => $by); 1 } ? '' : Hearth::Identity::Standing::error_text($@);
like $e, qr/whole number of recipients a day, 0 to 100000/, '100001 is refused with the sentence';
$e = eval { $st->set_send_settings('x', by => $by); 1 } ? '' : Hearth::Identity::Standing::error_text($@);
like $e, qr/whole number/, 'a word is refused';
$e = eval { $st->set_send_limit($own, per_day => -1, by => $by); 1 } ? '' : Hearth::Identity::Standing::error_text($@);
like $e, qr/whole number/, '-1 as a number is refused (no limit is its own switch)';
my $v = $st->send_state($own);
is_deeply { map { $_ => $v->{$_} } qw(standing own unlimited per_day suite custom applies) }, { standing => 'limited', own => 5, unlimited => 0, per_day => 5, suite => 20, custom => 1, applies => 1 }, 'send_state of an account with its own number';
is Hearth::Identity::Standing::send_words($v), 'limited now; at most 5 recipients a day while limited (its own number)', 'in words';
is Hearth::Identity::Standing::send_words($st->send_state($good)), 'no limit now (good standing); at most 20 recipients a day while limited (the realm\'s number)', 'good standing in words';
is Hearth::Identity::Standing::send_words($st->send_state($free)), 'limited now; no limit even while limited (set by an administrator)', 'no limit even while limited in words';
my $aud = $dbh->selectall_arrayref("SELECT details FROM identity.audit WHERE event = 'settings.changed' ORDER BY audit_id", { Slice => {} });
my @d = grep { $_->{name} eq 'limited_daily_sends' } map { JSON::PP->new->decode($_->{details}) } @$aud;
is_deeply [ map { "$_->{from}>$_->{to}" } @d[0 .. 2] ], [ '20>0', '0>20', '20>25' ], 'every change of the realm\'s number audited, from and to';
is Hearth::Identity::Admin::event_words('settings.changed', $d[2]), 'a limited account\'s mail out set to 25 recipients a day (was 20) (by boss@example.com)', 'the activity words';
my @a = map { JSON::PP->new->decode($_->[0]) } @{ $dbh->selectall_arrayref("SELECT details FROM identity.audit WHERE account_id = ? AND event = 'send.limit' ORDER BY audit_id", undef, $zero) };
is_deeply [ map { "$_->{from}>$_->{to}" } @a ], [ 'default>0', '0>default' ], 'an account\'s own number audited on it';
is Hearth::Identity::Admin::event_words('send.limit', { to => 'unlimited', from => 'default', by => 'boss@example.com' }), 'mail out while limited set by an administrator: no limit even while limited (was default) (by boss@example.com)', 'in words';
# the words the account and the mails read: its own number
my $r = $st->rules_for($own);
is $r->{limited_daily_sends}, 5, 'rules_for: its own number'; is Hearth::Identity::Standing::out_words($r), 'at most 5 recipients a day go out', 'out_words';
is Hearth::Identity::Standing::out_words($st->rules_for($free)), 'mail goes out as usual', 'no limit even while limited';
is Hearth::Identity::Standing::out_words($st->rules_for($zero)), 'at most 20 recipients a day go out', 'back on the realm\'s 20';
$st->set_send_settings(7, by => $by, via => 'test');
like Hearth::Identity::Standing::below_zero_words($st->rules), qr/mail still comes in, but at most 7 recipients a day go out/, 'the mails to inviters say the realm\'s number';
@mails = ();
$st->set_standing($zero, 'good', reason => 'x', by => $by); $st->set_send_limit($zero, per_day => 2, by => $by, via => 'test');
$st->set_standing($zero, 'limited', reason => 'Again.', abuse => 0, by => $by);
my ($notice) = grep { ($_->{subject} // '') =~ /is limited/ } @mails;
like $notice->{body} // '', qr/Mail still comes in\. At most 2 recipients a day go out, the links/, 'the limit\'s mail says the account\'s own number';

# ---- the admin page: Limits, Invite, Settings, the account's block ----------------------------------------------------
require Hearth::Login::App;
my $H = {};
sub all_like ($tm, $sel, $re, $name) { my $el = $tm->tx->res->dom->at($sel); like($el ? $el->all_text : '', $re, $name); return $tm }
my $app = sub { my $t = Test::Mojo->new('Hearth::Login::App'); $t->app->hearth($cfg); $t->app->store($store); $t->app->mailer(FakeMailer82->new); $t->ua->max_redirects(0); $t };
my $sign_in = sub ($tm, $email) { $tm->ua->cookie_jar->empty; $tm->post_ok('/login' => $H => form => { email => $email, password => $pw, next => '/account' })->status_is(302) };
my $ta = $app->(); $sign_in->($ta, 'boss@example.com');
my %post = (%$H, Origin => 'https://login.example.com');
$st->set_send_settings(undef, by => $by, via => 'test');
$ta->get_ok('/admin' => $H)->status_is(200)->element_exists('nav.sidenav--page a[href="/admin/limits"]', 'the menu has Limits');
$ta->get_ok('/admin/limits' => $H)->status_is(200)->text_like('nav.sidenav--page a.sidenav__item.is-active' => qr/^Limits\s*$/, 'Limits is the active item')
  ->element_exists('section#sends form[action="/admin/limits/sends"] input[name=per_day][type=number][min=0][max=100000][value=20]', 'the field, with the bounds and the value')
  ->element_exists('section#sends form button[type=submit]', 'Save')->element_exists_not('section#sends input[name=default]', 'no Back to the default while the default holds')
  ->element_exists('section#invites form[action="/admin/invites/settings"]', 'the invite numbers are here too');
all_like($ta, 'p.lead', qr/An account in good standing has no limit on mail out\. The numbers here are for limited accounts and for invites\./, 'the intro says it plainly');
all_like($ta, 'section#sends', qr/0 means a limited account sends nothing out/, 'says what 0 means');
all_like($ta, 'section#sends', qr/Now: 20 recipients a day \(the default\)/, 'says the default');
$ta->post_ok('/admin/limits/sends' => \%post => form => { per_day => 50 })->status_is(302)->header_is(Location => '/admin/limits#sends');
is $st->send_settings->{per_day}, 50, 'saved: 50';
$ta->get_ok('/admin/limits' => $H)->text_like('.banner--ok' => qr/^A limited account now may send to at most 50 recipients a day\. Accounts in good standing have no limit/, 'the notice')
  ->element_exists('section#sends input[name=per_day][value=50]')->element_exists('section#sends input[name=default][value=1]', 'Back to the default is offered');
all_like($ta, 'section#sends', qr/set by boss\@example\.com/, 'who set it');
$ta->post_ok('/admin/limits/sends' => \%post => form => { per_day => 100001 })->status_is(302);
$ta->get_ok('/admin/limits' => $H)->text_like('.banner--error' => qr/0 to 100000/, 'out of bounds: refused with the sentence');
$ta->post_ok('/admin/limits/sends' => $H => form => { per_day => 9 })->status_is(403, 'a post without the Origin is refused');
$ta->post_ok('/admin/limits/sends' => \%post => form => { default => 1 })->status_is(302);
is $st->send_settings->{per_day}, 20, 'back to the default';
$ta->get_ok('/admin/invite' => $H)->status_is(200)->element_exists('a[href="/admin/limits#invites"]', 'Invite points to Limits')->element_exists_not('form[action="/admin/invites/settings"]', 'and holds no invite numbers any more');
$ta->get_ok('/admin/settings' => $H)->status_is(200)->element_exists('section#second-factor')->element_exists_not('form[action="/admin/limits/sends"]', 'Settings keeps the second factor only');
# the account's block
$ta->get_ok('/admin/accounts/show?email=good@example.com' => $H)->status_is(200)->element_exists('section#sends form[action="/admin/accounts/send-limit"] input[name=per_day][value=""][placeholder=20]', 'the block: a number box, empty = the realm\'s')
  ->element_exists('section#sends input[type=checkbox][name=unlimited]:not([checked])', 'and the no-limit box');
all_like($ta, 'section#sends', qr/In good standing this account sends as much mail as it likes: there is no limit\./, 'says good standing has no limit');
all_like($ta, 'section#sends dl', qr/Now\s*good standing: no limit\s*While limited\s*at most 20 recipients a day -- the realm's number/, 'now and while limited');
$ta->post_ok('/admin/accounts/send-limit' => \%post => form => { email => 'own@example.com', per_day => 8 })->status_is(302)->header_like(Location => qr/#sends$/);
$ta->get_ok('/admin/accounts/show?email=own@example.com' => $H)->text_like('.banner--ok' => qr/^own\@example\.com: mail out limited now; at most 8 recipients a day while limited \(its own number\)\.$/, 'the notice')
  ->element_exists('section#sends input[name=per_day][value=8]')->element_exists('section#sends button[name=default][value=1]', 'Back to the realm\'s number is offered');
all_like($ta, 'section#sends dl', qr/Now\s*limited: \d+ of 8 recipients today/, 'today\'s count while limited');
all_like($ta, '#standing', qr/Ban: no mail in/, 'the standing block is still there');
$ta->post_ok('/admin/accounts/send-limit' => \%post => form => { email => 'own@example.com', unlimited => 1, per_day => '' })->status_is(302);
is $st->send_override($own), -1, 'the box ticked: no limit even while limited';
$ta->get_ok('/admin/accounts/show?email=own@example.com' => $H)->element_exists('section#sends input[name=unlimited][checked]', 'the box shows it');
all_like($ta, 'section#sends dl', qr/Now\s*limited, but no limit on mail out/, 'in words');
$ta->post_ok('/admin/accounts/send-limit' => \%post => form => { email => 'own@example.com', per_day => 'lots' })->status_is(400)->text_like('.banner--error' => qr/whole number/);
$ta->post_ok('/admin/accounts/send-limit' => \%post => form => { email => 'own@example.com', default => 1 })->status_is(302);
ok !defined $st->send_override($own), 'back to the realm\'s number: NULL';
my $tu = $app->(); $sign_in->($tu, 'good@example.com');
$tu->get_ok('/admin/limits' => $H)->status_is(403, 'a plain account cannot see Limits');
$tu->post_ok('/admin/limits/sends' => \%post => form => { per_day => 1 })->status_is(403, 'nor change the realm\'s number'); is $st->send_settings->{per_day}, 20, 'nothing changed';
$tu->post_ok('/admin/accounts/send-limit' => \%post => form => { email => 'good@example.com', unlimited => 1 })->status_is(403, 'nor its own'); ok !defined $st->send_override($good), 'nothing changed';
# the limited account's own pages say its number
$st->set_send_limit($own, per_day => 4, by => $by, via => 'test');
my $to = $app->(); $sign_in->($to, 'own@example.com');
$to->get_ok('/standing' => $H)->status_is(200)->content_like(qr/Mail still comes in\. At most 4 recipients a day go out, the links/, '/standing says its own number');
$to->get_ok('/account' => $H)->status_is(200)->content_like(qr/mail in as usual, at most 4 recipients a day out/, 'the account page\'s bands too');
$st->set_send_limit($own, unlimited => 1, by => $by, via => 'test');
$to->get_ok('/standing' => $H)->status_is(200)->content_like(qr/Mail still comes in\. Mail goes out as usual, the links/, 'no limit even while limited, in its words');
$st->set_send_limit($own, by => $by, via => 'test');

# ---- the API ---------------------------------------------------------------------------------------------------------
require Hearth::API::App;
$dbh->do("INSERT INTO identity.oauth_clients (client_id, name, secret_hash, redirect_uri) VALUES ('hearth-api', 'API', 'x', 'https://api.example.com/') ON CONFLICT DO NOTHING");
my $tx = Test::Mojo->new('Hearth::API::App');
$tx->app->hearth({ %$cfg, features => { %{ $cfg->{features} }, api => {}, identity => {}, web => {} } }); $tx->app->identity($store);
$tx->app->standing->{mailer} = FakeMailer82->new;
my $token = sub ($email) { $tx->post_ok('/api/v1/auth/login' => json => { email => $email, password => $pw })->status_is(200); return 'Bearer ' . $tx->tx->res->json('/token') };
my $AT = $token->('own@example.com'); my $BT = $token->('boss@example.com');
$tx->get_ok('/api/v1/admin/send-limit' => { Authorization => $AT })->status_is(403, 'a plain account may not read it');
$tx->get_ok('/api/v1' => { Authorization => $BT })->status_is(200);
my %ids = map { $_->{id} => 1 } @{ $tx->tx->res->json('/abilities') // [] };
ok $ids{$_}, "$_ is in an administrator's index" for qw(send-limit-settings set-send-limit-settings send-limit set-send-limit);
$tx->get_ok('/api/v1/account/standing' => { Authorization => $AT })->status_is(200)->json_is('/rules/limited_daily_sends' => 20)->json_is('/sends/per_day' => 20)->json_is('/sends/applies' => JSON::PP::true)->json_is('/sends/unlimited' => JSON::PP::false);
{ no warnings 'redefine'; my $orig = \&Hearth::Identity::Store::api_token_resolve; local *Hearth::Identity::Store::api_token_resolve = sub { my $r = $orig->(@_); if ($r) { $r->{kind} = 'admin'; $r->{scope} = 'admin' } return $r };
  $tx->get_ok('/api/v1/admin/send-limit' => { Authorization => $BT })->status_is(200)->json_is('/per_day' => 20)->json_is('/default' => 20)->json_is('/min' => 0)->json_is('/max' => 100000)->json_is('/custom' => JSON::PP::false)->json_is('/editable' => JSON::PP::true);
  $tx->put_ok('/api/v1/admin/send-limit' => { Authorization => $BT } => json => {})->status_is(400)->json_like('/error' => qr/give per_day/);
  $tx->put_ok('/api/v1/admin/send-limit' => { Authorization => $BT } => json => { per_day => 100001 })->status_is(400)->json_like('/error' => qr/0 to 100000/);
  $tx->put_ok('/api/v1/admin/send-limit' => { Authorization => $BT } => json => { per_day => 12 })->status_is(200)->json_is('/per_day' => 12)->json_is('/custom' => JSON::PP::true)->json_is('/updated_by' => 'boss@example.com')
    ->json_like('/said' => qr/^A limited account now may send to at most 12 recipients a day\./);
  like $chk->('own@example.com'), qr/^(DUNNO|REJECT 5\.7\.1 This account is limited to 12 )/, 'send_check reads it at once';
  $tx->get_ok('/api/v1/admin/accounts/own@example.com/send-limit' => { Authorization => $BT })->status_is(200)->json_is('/standing' => 'limited')->json_is('/own' => undef)->json_is('/per_day' => 12)->json_is('/suite' => 12)->json_is('/applies' => JSON::PP::true);
  $tx->post_ok('/api/v1/admin/accounts/own@example.com/send-limit' => { Authorization => $BT } => json => {})->status_is(400)->json_like('/error' => qr/give per_day/);
  $tx->post_ok("/api/v1/admin/accounts/$own/send-limit" => { Authorization => $BT } => json => { per_day => 3 })->status_is(200)->json_is('/own' => 3)->json_is('/per_day' => 3)->json_is('/custom' => JSON::PP::true)
    ->json_is('/said' => 'limited now; at most 3 recipients a day while limited (its own number)');
  $tx->post_ok('/api/v1/admin/accounts/own@example.com/send-limit' => { Authorization => $BT } => json => { unlimited => JSON::PP::true })->status_is(200)->json_is('/own' => -1)->json_is('/unlimited' => JSON::PP::true)->json_is('/per_day' => undef)->json_is('/applies' => JSON::PP::false);
  is $chk->('own@example.com'), 'DUNNO', 'no limit even while limited: DUNNO';
  $tx->post_ok('/api/v1/admin/accounts/own@example.com/send-limit' => { Authorization => $BT } => json => { default => JSON::PP::true })->status_is(200)->json_is('/own' => undef)->json_is('/custom' => JSON::PP::false);
  $tx->put_ok('/api/v1/admin/send-limit' => { Authorization => $BT } => json => { default => JSON::PP::true })->status_is(200)->json_is('/per_day' => 20)->json_is('/custom' => JSON::PP::false);
}
my ($napi) = $dbh->selectrow_array("SELECT count(*) FROM identity.audit WHERE event IN ('send.limit', 'settings.changed') AND details->>'via' = 'api'");
is $napi, 5, 'the API\'s changes are audited';

# ---- hearth account send-settings / send-limit ------------------------------------------------------------------------
{
    my $d = tempdir(CLEANUP => 1);
    mkdir "$d/$_" for qw(config.d features etc);
    spew_atomic("$d/features/identity.yml", slurp("$FindBin::Bin/../features/identity.yml"));
    spew_atomic("$d/hearth.conf", "base_domain: example.com\ninclude: $d/config.d/\n");
    spew_atomic("$d/config.d/identity.yml", "features:\n  identity:\n    enabled: true\n");
    spew_atomic("$d/config.d/database.yml", "database:\n  host: 127.0.0.1\n  port: 5432\n  name: hearth\n  user: hearth\n");
    local $ENV{HEARTH_CONF} = "$d/hearth.conf"; local $ENV{HEARTH_FEATURES_DIR} = "$d/features"; local $ENV{HEARTH_STATE} = "$d/state.yml";
    local $ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; local $ENV{HEARTH_PROC} = "$d/noproc"; local $ENV{HEARTH_LOCK} = "$d/lock"; local $ENV{HEARTH_NO_ROOT_CHECK} = 1;
    require Hearth::CLI;
    no warnings 'redefine';
    my $orig = \&Hearth::CLI::module;
    local *Hearth::CLI::module = sub ($self, $name) { my $m = $orig->($self, $name); if ($m->isa('Hearth::Identity')) { $m->{dbh} = $dbh; $m->{standing_obj} = $st } $m };
    my $cli = sub (@argv) {
        my ($out, $err) = ('', '');
        open my $o, '>', \$out; open my $e2, '>', \$err;
        my $rc; { local *STDOUT = $o; local *STDERR = $e2; $rc = Hearth::CLI->run(@argv) }
        return ($rc, $out, $err);
    };
    my ($rc, $out, $err) = $cli->('account', 'send-settings');
    is $rc, 0, 'send-settings' or diag $err; like $out, qr/^identity: a limited account may send to at most 20 recipients a day \(the default\)$/m, 'says the default';
    like $out, qr/accounts in good standing have no limit on mail out/, 'and that good standing has none';
    ($rc, $out, $err) = $cli->('account', 'send-settings', '--limit', '30');
    is $rc, 0, '--limit 30' or diag $err; like $out, qr/at most 30 recipients a day, set by \S+ \(hearth account\)/, 'set, and by whom';
    ($rc, $out, $err) = $cli->('account', 'send-settings', '--limit', '-3');
    isnt $rc, 0, 'a negative number: refused';
    ($rc, $out, $err) = $cli->('account', 'send-settings', '--default');
    is $rc, 0, '--default'; like $out, qr/at most 20 recipients a day \(the default\)/, 'back';
    ($rc, $out, $err) = $cli->('account', 'send-limit', 'good@example.com');
    is $rc, 0, 'send-limit <email>' or diag $err; is $out, "good\@example.com: no limit now (good standing); at most 20 recipients a day while limited (the realm's number)\n", 'good standing: no limit now';
    ($rc, $out, $err) = $cli->('account', 'send-limit', 'own@example.com', '--set', '6');
    is $rc, 0, '--set 6' or diag $err; like $out, qr/^own\@example\.com: limited now; at most 6 recipients a day while limited \(its own number\); \d+ counted today$/m, 'says it';
    ($rc, $out, $err) = $cli->('account', 'send-limit', 'own@example.com', '--unlimited');
    is $rc, 0, '--unlimited'; like $out, qr/no limit even while limited/, 'says it';
    ($rc, $out, $err) = $cli->('account', 'send-limit', 'own@example.com', '--set', '2', '--default');
    isnt $rc, 0, 'two at once: refused'; like $err, qr/usage: hearth account send-limit <email> \[--set <N> \| --unlimited \| --default\]/, 'with the usage';
    ($rc, $out, $err) = $cli->('account', 'send-limit', 'own@example.com', '--default');
    is $rc, 0, '--default'; ok !defined $st->send_override($own), 'NULL again';
    my ($c) = $dbh->selectrow_array("SELECT count(*) FROM identity.audit WHERE event IN ('send.limit', 'settings.changed') AND details->>'via' = 'cli'");
    is $c, 5, 'the CLI\'s changes are audited';
    # the MCP tools: a read and a write of each
    require Hearth::MCP::Tools;
    my %t = map { $_->{name} => $_ } grep { ($_->{verb} // '') =~ /^send-(?:limit|settings)$/ } Hearth::MCP::Tools->new(cli => Hearth::CLI->new)->all;
    is_deeply [ sort keys %t ], [ qw(account_send-limit account_send-limit_set account_send-settings account_send-settings_set) ], 'four tools';
    ok $t{'account_send-limit'}{read} && !$t{'account_send-limit_set'}{read} && $t{'account_send-settings'}{read} && !$t{'account_send-settings_set'}{read}, 'the setters are writes';
}

# ---- the migration again, over live rows --------------------------------------------------------------------------------
$st->set_send_limit($own, per_day => 9, by => $by, via => 'test');
ok eval { $dbh->do(slurp($file)); 1 }, 'the migration once more, over rows' or diag $@;
is $st->send_override($own), 9, 'an account\'s own number is kept';
is $chk->('good@example.com'), 'DUNNO', 'good standing: still DUNNO';

$pg->{stop}->();
done_testing;
