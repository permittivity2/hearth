# Invites and standing through the daemons (docs/invites.md), on a throwaway PostgreSQL (skipped where none can be made)
# and Test::Mojo: the invite box in the header of the login's pages and of an app's (notes), frozen for 14 days; the
# box's POST from another site of the suite (CORS, JSON) and without a script (a page with a link back); the invite's
# page making an account; the account page's Standing and Invites blocks; the admin page's Limit / Ban / Reinstate; a
# banned account signed in (the page that says why, /whoami and /auth refuse it, the apps send it away); a limited
# account's share links paused (notes, drive); the API's abilities (invites, invite-send, invite-revoke, invite-accept,
# standing, set-standing, standing-history) and a banned account's token refused with a sentence.
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use JSON::PP ();
use Hearth::Util qw(slurp);

plan skip_all => 'Mojolicious is not installed' unless eval { require Test::Mojo; 1 };
require Pg; no warnings "once";
my $pg = Pg::start(modules => [qw(identity notes)]);
plan skip_all => $Pg::why unless $pg;
$ENV{MOJO_REVERSE_PROXY} = 1;
my $dbh = $pg->{dbh};
require Hearth::Identity::Store; require Hearth::Identity::Standing; require Hearth::Identity::Password; require Hearth::Login::App;
my $store = Hearth::Identity::Store->new(dbh => $dbh);
my @mails;
{ package FakeMailer3; sub new ($c) { bless {}, $c } sub send ($self, %m) { push @mails, { %m }; return 1 } sub where { 'test' } sub from { 'noreply@example.com' } }
my $cfg = { base_domain => 'example.com', features => { login => { admin_second_factor => JSON::PP::false }, notes => {}, mail => { domains => [] } } };
my $pw = 'a long test password';
my $mk = sub ($name, %o) {
    my $id = $store->create(email => "$name\@example.com", display_name => ucfirst $name, secret_hash => Hearth::Identity::Password::hash($pw), roles => [ 'user', ($o{admin} ? 'admin' : ()) ]);
    $dbh->do("UPDATE identity.accounts SET created_at = now() - make_interval(days => ?), invited_by = ?, recovery_email = ? WHERE account_id = ?", undef, $o{age} // 30, $o{by}, "$name\@outside.example.org", $id);
    return $id;
};
my $ann = $mk->('ann'); my $boss = $mk->('boss', admin => 1); my $new = $mk->('newbie', age => 2);
my $t = Test::Mojo->new('Hearth::Login::App');
$t->app->hearth($cfg); $t->app->store($store); $t->app->mailer(FakeMailer3->new); $t->ua->max_redirects(0);
my $H = {};      # the test's own host: the session cookie stays host-only, so the jar sends it back
# the whole text under a selector (text_like reads an element's own text only)
sub all_like ($tm, $sel, $re, $name) { my $e = $tm->tx->res->dom->at($sel); like($e ? $e->all_text : '', $re, $name); return $tm }
my $sign_in = sub ($tm, $email) {
    $tm->ua->cookie_jar->empty;
    $tm->post_ok('/login' => $H => form => { email => $email, password => $pw, next => '/account' })->status_is(302);
};
# ---- the header's invite box on the login's pages ---------------------------------------------------------------------
$sign_in->($t, 'newbie@example.com');
$t->get_ok('/account' => $H)->status_is(200)
  ->element_exists('form.topbar__invite.is-closed[action="http://login.example.com/invites/send"][data-invite]', 'the box is in the header, frozen')
  ->element_exists('input.invitebar__input[disabled][placeholder="Invites open in 12 days"]', 'its words: invites open in 12 days')
  ->element_exists('button.invitebar__btn[disabled]', 'the button greyed')
  ->element_exists('#standing', 'the Standing block')->element_exists('#invites', 'the Invites block')
  ->element_exists('nav a[href="#standing"]', 'the bar names it');
$sign_in->($t, 'ann@example.com');
$t->get_ok('/account' => $H)->element_exists('form.topbar__invite:not(.is-closed)', 'an account a month old: open')
  ->element_exists('input.invitebar__input[placeholder="You have 5 invites left"]:not([disabled])', 'You have 5 invites left');
# ---- an app's pages carry the same box (notes, with the real identity store) --------------------------------------------
require Hearth::Notes::App;
my $tn = Test::Mojo->new('Hearth::Notes::App');
$tn->app->hearth($cfg); $tn->app->identity($store);
my ($sid) = $dbh->selectrow_array("SELECT session_id FROM identity.sessions WHERE account_id = ? ORDER BY created_at DESC LIMIT 1", undef, $ann);
$tn->ua->max_redirects(0);
$tn->get_ok('/' => { Host => 'notes.example.com', Cookie => "hearth_session=$sid" })->status_is(200)
  ->element_exists('header.topbar form.topbar__invite input[placeholder="You have 5 invites left"]', 'the notes page has the box too');
# ---- the box's POST: from another site of the suite, JSON with CORS; and the plain form -----------------------------
my %from_notes = (%$H, Origin => 'https://notes.example.com', Accept => 'application/json');
$t->post_ok('/invites/send' => \%from_notes => form => { address => 'friend@example.org' })->status_is(200)
  ->header_is('Access-Control-Allow-Origin' => 'https://notes.example.com')->header_is('Access-Control-Allow-Credentials' => 'true')
  ->json_is('/ok' => JSON::PP::true)->json_is('/left' => 4)->json_is('/words' => 'You have 4 invites left')->json_like('/said' => qr/^Invite sent to friend\@example\.org\. You have 4 invites left\.$/);
is $mails[-1]{to}, 'friend@example.org', 'the invite mail went out';
my ($tok) = $mails[-1]{body} =~ m{https://login\.example\.com/invite/([A-Za-z0-9]+)};
$t->post_ok('/invites/send' => \%from_notes => form => { address => 'Friend+x@Example.org' })->status_is(409)->json_like('/error' => qr/has invited .* already/);
$t->post_ok('/invites/send' => { %from_notes, Origin => 'https://example.net' } => form => { address => 'x@example.org' })->status_is(403)->header_exists_not('Access-Control-Allow-Origin', 'no CORS for a stranger');
$t->post_ok('/invites/send' => { %$H, Origin => 'https://drive.example.com' } => form => { address => 'x@ann.example.com', back => 'https://drive.example.com/d/1' })->status_is(400)
  ->text_like('.banner--error' => qr/is an address of this suite/)->element_exists('a.btn[href="https://drive.example.com/d/1"]', 'the page without a script: the words and a link back');
$t->post_ok('/invites/send' => { %$H, Origin => 'https://drive.example.com' } => form => { address => 'y@example.org', back => 'https://elsewhere.example.net/' })->status_is(200)
  ->element_exists('a.btn[href="/"]', 'a link back elsewhere is not followed');
# ---- the invite's page ---------------------------------------------------------------------------------------------------
my $tv = Test::Mojo->new('Hearth::Login::App'); $tv->app->hearth($cfg); $tv->app->store($store); $tv->app->mailer(FakeMailer3->new); $tv->ua->max_redirects(0);
$tv->get_ok("/invite/$tok" => $H)->status_is(200)->text_like('p.lead' => qr/^Ann \(ann\@example\.com\) invited you\./)->element_exists('input[name=name]')->content_like(qr/friend\@example\.org becomes your recovery address/);
$tv->post_ok("/invite/$tok" => { %$H, Origin => 'https://login.example.com' } => form => { name => 'postmaster', password => $pw, password2 => $pw })->status_is(400)->text_like('.banner--error' => qr/kept for the suite/);
$tv->post_ok("/invite/$tok" => { %$H, Origin => 'https://login.example.com' } => form => { name => 'friend', password => $pw, password2 => 'other one entirely' })->status_is(400)->text_like('.banner--error' => qr/differ/);
$tv->post_ok("/invite/$tok" => { %$H, Origin => 'https://login.example.com' } => form => { name => 'friend', display_name => 'A Friend', password => $pw, password2 => $pw })->status_is(302)->header_is(Location => '/account');
my $friend = $store->find('friend@example.com');
ok $friend, 'friend@example.com is made'; is $friend->{invited_by}, $ann, 'invited by ann';
$tv->get_ok('/account' => $H)->status_is(200)->text_like('.banner--ok' => qr/^Welcome, friend\@example\.com!/, 'signed in, welcomed');
$tv->get_ok("/invite/$tok" => $H)->status_is(404)->text_like('h1' => qr/does not work/, 'the link works once');
$t->get_ok('/account' => $H); all_like($t, '#invites', qr/friend\@example\.org\s*joined as friend\@example\.com/, 'ann\'s list says it became an account');
# ---- the admin page: Limit, Ban, Reinstate ---------------------------------------------------------------------------
my $ta = Test::Mojo->new('Hearth::Login::App'); $ta->app->hearth($cfg); $ta->app->store($store); $ta->app->mailer(FakeMailer3->new); $ta->ua->max_redirects(0);
$sign_in->($ta, 'boss@example.com');
$ta->get_ok('/admin/accounts/show?email=friend@example.com' => $H)->status_is(200)->element_exists('#standing'); all_like($ta, '#standing dd', qr/Good standing/, 'the admin sees its standing');
$ta
  ->element_exists('#standing form input[name=standing][value=limited]')->element_exists('#standing form input[name=standing][value=banned]')->element_exists_not('#standing form input[name=standing][value=good]');
$ta->post_ok('/admin/accounts/standing' => { %$H, Origin => 'https://login.example.com' } => form => { email => 'friend@example.com', standing => 'limited', reason => '' })->status_is(400)->text_like('.banner--error' => qr/Give a reason/);
$ta->post_ok('/admin/accounts/standing' => { %$H, Origin => 'https://login.example.com' } => form => { email => 'friend@example.com', standing => 'limited', reason => 'Spam from the new account.', abuse => 1 })->status_is(302);
$ta->get_ok('/admin/accounts/show?email=friend@example.com' => $H)->text_like('.banner--ok' => qr/is limited: .* 1 account above it in the invite tree lost points and were told\./)
  ->element_exists('#standing form input[name=standing][value=good]', 'Reinstate offered');
all_like($ta, '#standing table', qr/limited \(abuse\)\s*boss\@example\.com\s*Spam from the new account\./, 'the history: what, by whom, why');
$t->get_ok('/account' => $H)->element_exists('form.topbar__invite.is-closed', 'and ann, below 0, may not invite'); all_like($t, '#standing', qr/Someone you invited was limited for abuse/, 'ann\'s account page says why her score moved');
$ta->post_ok('/admin/accounts/standing' => { %$H, Origin => 'https://login.example.com' } => form => { email => 'boss@example.com', standing => 'banned', reason => 'x' })->status_is(400)->text_like('.banner--error' => qr/your own account/);
# ---- a limited account's share links are paused (notes; the drive below) --------------------------------------------------
require Hearth::Notes::Store;
my $ns = Hearth::Notes::Store->new(dbh => $dbh); $tn->app->store($ns);
my $note = $ns->create($friend->{account_id}, title => 'Shared', body => 'hello');
my $share = $ns->share($friend->{account_id}, ref $note ? $note->{note_id} : $note);
my $stoken = ref $share ? $share->{token} : $share;
$tn->get_ok("/s/$stoken" => { Host => 'notes.example.com' })->status_is(403)->text_like('h1' => qr/This link is paused/, 'friend is limited: the note\'s link is paused');
# ---- banned: signed in, one page ------------------------------------------------------------------------------------
$ta->post_ok('/admin/accounts/standing' => { %$H, Origin => 'https://login.example.com' } => form => { email => 'friend@example.com', standing => 'banned', reason => 'Kept at it.', abuse => 1 })->status_is(302);
my $tb = Test::Mojo->new('Hearth::Login::App'); $tb->app->hearth($cfg); $tb->app->store($store); $tb->app->mailer(FakeMailer3->new); $tb->ua->max_redirects(0);
$sign_in->($tb, 'friend@example.com');
$tb->get_ok('/account' => $H)->status_is(302)->header_is(Location => '/standing', 'a banned account is sent to its page from the account page');
$tb->get_ok('/login' => $H)->status_is(302)->header_is(Location => '/standing', '...from the sign-in form (an app that bounced it there)');
$tb->get_ok('/' => $H)->status_is(302)->header_is(Location => '/standing');
$tb->get_ok('/standing' => $H)->status_is(200)->text_like('h1' => qr/This account is banned/)->content_like(qr/Kept at it\./)->element_exists('textarea[name=text]')
  ->element_exists_not('form.topbar__invite', 'no invite box')->element_exists_not('.launcher', 'no launcher: nothing opens for it');
$tb->get_ok('/whoami' => $H)->status_is(401)->json_is('/error' => 'this account is banned');
$tb->get_ok('/auth' => $H)->status_is(401);
@mails = ();
$tb->post_ok('/standing/write' => { %$H, Origin => 'https://login.example.com' } => form => { text => 'Please look again.' })->status_is(302);
is $mails[0]{to}, 'whathappened@example.com', 'the words go to whathappened'; like $mails[0]{body}, qr/Please look again\./, 'as written';
my ($fsid) = $dbh->selectrow_array("SELECT session_id FROM identity.sessions WHERE account_id = ? ORDER BY created_at DESC LIMIT 1", undef, $friend->{account_id});
$tn->get_ok('/' => { Host => 'notes.example.com', Cookie => "hearth_session=$fsid" })->status_is(302)->header_like(Location => qr{^https?://login\.example\.com/login}, 'the notes app treats a banned account as nobody');
# ---- the drive: a limited owner's link paused ------------------------------------------------------------------------
SKIP: {
    skip 'the drive app needs its modules', 1 unless eval { require Hearth::Drive::App; require FakeDriveStore; 1 };
    { package ShareStore; our @ISA = ('FakeDriveStore'); sub share ($self, $token) { return { account_id => $self->{owner}, kind => 'file', rel => 'x', item_id => 1 } } }
    my $td = Test::Mojo->new('Hearth::Drive::App');
    $td->app->hearth({ %$cfg, features => { %{ $cfg->{features} }, drive => {} } }); $td->app->identity($store);
    my $ds = ShareStore->new(root => "$pg->{dir}/drive"); $ds->{owner} = $friend->{account_id}; $td->app->store($ds);
    $td->get_ok('/s/' . ('a' x 24) => { Host => 'drive.example.com' })->status_is(403)->text_like('.empty__title' => qr/This link is paused/, 'a banned owner\'s drive link is paused');
    $ds->{owner} = $ann;
    $dbh->do("UPDATE identity.accounts SET standing = 'good' WHERE account_id = ?", undef, $ann);
    ok $td->get_ok('/s/' . ('a' x 24) => { Host => 'drive.example.com' })->tx->res->code != 403, 'a good owner\'s link is not paused';
}
# ---- the API --------------------------------------------------------------------------------------------------------
require Hearth::API::App;
$dbh->do("INSERT INTO identity.oauth_clients (client_id, name, secret_hash, redirect_uri) VALUES ('hearth-api', 'API', 'x', 'https://api.example.com/')");
my $tx = Test::Mojo->new('Hearth::API::App');
$tx->app->hearth({ %$cfg, features => { %{ $cfg->{features} }, api => {}, identity => {}, web => {} } }); $tx->app->identity($store);
$tx->app->standing->{mailer} = FakeMailer3->new;
my $token = sub ($email) {
    $tx->post_ok('/api/v1/auth/login' => json => { email => $email, password => $pw })->status_is(200);
    return 'Bearer ' . $tx->tx->res->json('/token');
};
my $AT = $token->('ann@example.com');
$tx->get_ok('/api/v1/invites' => { Authorization => $AT })->status_is(200)->json_is('/total' => 2)->json_is('/items/1/status' => 'accepted')->json_is('/items/1/account' => 'friend@example.com');
$tx->post_ok('/api/v1/invites' => { Authorization => $AT } => json => { address => 'pal@example.org' })->status_is(201)->json_is('/address' => 'pal@example.org')->json_is('/mailed' => JSON::PP::true);
my $iid = $tx->tx->res->json('/invite_id');
$tx->post_ok('/api/v1/invites' => { Authorization => $AT } => json => { address => 'PAL+2@example.org' })->status_is(409);
$tx->post_ok('/api/v1/invites' => { Authorization => $AT } => json => { address => 'x@example.com' })->status_is(400)->json_like('/error' => qr/an address of this suite/);
$tx->delete_ok("/api/v1/invites/$iid" => { Authorization => $AT })->status_is(200)->json_is('/withdrawn' => JSON::PP::true);
$tx->delete_ok("/api/v1/invites/$iid" => { Authorization => $AT })->status_is(404);
$tx->get_ok('/api/v1/account/standing' => { Authorization => $AT })->status_is(200)->json_is('/standing' => 'good')->json_has('/score')->json_has('/bands/0/words')->json_is('/whathappened' => 'whathappened@example.com')
  ->json_like('/changes/0/words' => qr/someone you invited|Someone you invited/);
my $NT = $token->('newbie@example.com');
$tx->post_ok('/api/v1/invites' => { Authorization => $NT } => json => { address => 'z@example.org' })->status_is(403)->json_like('/error' => qr/^Invites open in 12 days\.$/);
# invite-accept for anyone
$tx->post_ok('/api/v1/invites' => { Authorization => $AT } => json => { address => 'mate@example.org' })->status_is(201);
my ($mtok) = $mails[-1]{body} =~ m{/invite/([A-Za-z0-9]+)};
$tx->post_ok('/api/v1/invites/accept' => json => { token => $mtok, name => 'mate', password => $pw })->status_is(201)->json_is('/email' => 'mate@example.com')->json_is('/recovery_email' => 'mate@example.org');
$tx->post_ok('/api/v1/invites/accept' => json => { token => $mtok, name => 'mate2', password => $pw })->status_is(404);
# the admin's
$dbh->do("UPDATE identity.accounts SET standing = 'banned' WHERE email = 'friend\@example.com'");
my $BT = $token->('boss@example.com');
{ no warnings 'redefine'; my $orig = \&Hearth::Identity::Store::api_token_resolve; local *Hearth::Identity::Store::api_token_resolve = sub { my $r = $orig->(@_); if ($r) { $r->{kind} = 'admin'; $r->{scope} = 'admin' } return $r };
  $tx->post_ok('/api/v1/admin/accounts/mate@example.com/standing' => { Authorization => $BT } => json => { standing => 'limited', reason => 'API test.' })->status_is(200)->json_is('/to' => 'limited')->json_is('/penalties/0/depth' => 1)->json_is('/penalties/0/account_id' => $ann)
    ->json_is('/penalties/0/points' => 0, 'ann lost 300 in 90 days already (friend\'s limit and ban): nothing more goes');
  $tx->get_ok('/api/v1/admin/accounts/mate@example.com/standing' => { Authorization => $BT })->status_is(200)->json_is('/standing' => 'limited')->json_is('/counts/limited' => 1)->json_is('/invited_by' => 'ann@example.com')->json_is('/history/0/reason' => 'API test.');
  $tx->post_ok('/api/v1/admin/accounts/mate@example.com/standing' => { Authorization => $BT } => json => { standing => 'good', reason => 'Back.' })->status_is(200)->json_is('/restored' => [], 'and nothing comes back');
}
# a banned account's token: a sentence
my $FT = do { $tx->post_ok('/api/v1/auth/login' => json => { email => 'friend@example.com', password => $pw }); my $j = $tx->tx->res->json; $j->{token} ? "Bearer $j->{token}" : undef };
if ($FT) { $tx->get_ok('/api/v1/account' => { Authorization => $FT })->status_is(403)->json_like('/error' => qr/^this account is banned: Kept at it\.$/)->json_is('/how' => 'https://login.example.com/standing') }
else { pass 'a banned account gets no token at all' }
$pg->{stop}->();
done_testing;
