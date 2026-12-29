# Invites (docs/invites.md): the similar-address key, every refusal, a new account's name, the realm's managed
# domains, the invite settings -- plain functions (Hearth::Identity::Invites) -- and the invites in the database
# (Hearth::Identity::Standing on a throwaway PostgreSQL, skipped where none can be made): the 14-day wait, the quota,
# one live invite per key realm-wide, the mail, revoke, the invite page's account (invited_by, the recovery address),
# reserved names, a three-level tree.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use Hearth::Util qw(slurp);
use Hearth::Identity::Invites;

my $I = 'Hearth::Identity::Invites';
my $root = "$FindBin::Bin/..";

# ---- the similar-address key --------------------------------------------------------------------------------------
is Hearth::Identity::Invites::canonical('Jeff20170316@Gmail.com'), 'jeff20170316@gmail.com', 'lowercase';
is Hearth::Identity::Invites::canonical('jeff20170316+anything@gmail.com'), 'jeff20170316@gmail.com', 'the +tag goes';
is Hearth::Identity::Invites::canonical('jeff.2017.0316+x@gmail.com'), 'jeff20170316@gmail.com', 'gmail ignores dots';
is Hearth::Identity::Invites::canonical('Jeff.20170316@googlemail.com'), 'jeff20170316@gmail.com', 'googlemail is gmail';
is Hearth::Identity::Invites::canonical('j.doe+tag@example.org'), 'j.doe@example.org', 'elsewhere the dots stay, the tag goes';
is Hearth::Identity::Invites::canonical('  ann@Example.ORG. '), 'ann@example.org', 'spaces and a trailing dot';
is Hearth::Identity::Invites::canonical('not-an-address'), 'not-an-address', 'no @: as it is';

# ---- the managed domains and the refusals ------------------------------------------------------------------------
my $cfg = { base_domain => 'example.com', features => { mail => { domains => [ 'example.net', 'Other.Example' ] }, dns => { zones => [ 'zone.example' ] } } };
my $m = Hearth::Identity::Invites::managed_domains($cfg, 'forge.example', 'EXAMPLE.NET');
is_deeply $m, [ 'example.com', 'example.net', 'other.example', 'zone.example', 'forge.example' ], 'base domain, mail domains, dns zones, the zones the database serves -- lowercase, once each';
ok Hearth::Identity::Invites::under_managed('ann.example.com', $m), 'an own domain is under the base domain';
ok !Hearth::Identity::Invites::under_managed('notexample.com', $m), 'a domain that only ends in the same letters is not';
my %taken = ('jeff20170316@gmail.com' => 1);
my $ref = sub ($addr) { Hearth::Identity::Invites::refusal(address => $addr, managed => $m, own_keys => [ 'ann@example.com', 'ann@private.example' ], taken => sub ($k) { $taken{$k} }) };
is $ref->('bob@elsewhere.example'), undef, 'an address outside the realm may be invited';
like $ref->(''), qr/Type an email address/, 'nothing typed';
like $ref->('bob@'), qr/is not an email address/, 'not an address';
like $ref->('bob@example.com'), qr/is an address of this realm/, 'the base domain';
like $ref->('shop@ann.example.com'), qr/is an address of this realm/, 'a subdomain of it (an own domain)';
like $ref->('x@example.net'), qr/is an address of this realm/, 'a mail domain';
like $ref->('x@sub.zone.example'), qr/is an address of this realm/, 'under a dns zone';
like $ref->('x@forge.example'), qr/is an address of this realm/, 'a zone the realm\'s DNS serves';
like $ref->('Ann+x@private.example'), qr/your own address/, 'the inviter\'s own (recovery) address, any spelling';
like $ref->('jeff.20170316+promo@googlemail.com'), qr/has invited .* already/, 'a similar address with an invite out or accepted';
like $ref->('whathappened@example.com'), qr/an address of this realm/, 'the reserved names are on the realm anyway';

# ---- reserved names and a new account's name ---------------------------------------------------------------------
is( (Hearth::Identity::Invites::reserved_names())[0], 'whathappened', 'whathappened is the first reserved name');
ok Hearth::Identity::Invites::is_reserved($_), "$_ is reserved" for qw(whathappened postmaster abuse admin root hostmaster webmaster security Postmaster@example.com);
ok !Hearth::Identity::Invites::is_reserved('ann'), 'ann is not';
is Hearth::Identity::Invites::whathappened('Example.COM'), 'whathappened@example.com', 'whathappened@<base_domain>';
is Hearth::Identity::Invites::name_refusal('ann', 'example.com'), undef, 'a plain name';
like Hearth::Identity::Invites::name_refusal('whathappened', 'example.com'), qr/kept for the realm/, 'a reserved name';
like Hearth::Identity::Invites::name_refusal('a', 'example.com'), qr/2 to 32/, 'too short';
like Hearth::Identity::Invites::name_refusal('ann.b', 'example.com'), qr/2 to 32 letters, digits or hyphens/, 'a dot';
like Hearth::Identity::Invites::name_refusal('-ann', 'example.com'), qr/starting with a letter/, 'a leading hyphen';
like Hearth::Identity::Invites::name_refusal('', 'example.com'), qr/Choose a name/, 'nothing';

# ---- the settings ---------------------------------------------------------------------------------------------------
is_deeply Hearth::Identity::Invites::settings({}), { enabled => 1, quota => 5, wait_days => 14, window_days => 30, days => 14 }, 'defaults: 5 invites in any 30 days, 14 days to wait, a link good for 14 days';
is_deeply Hearth::Identity::Invites::settings({ features => { login => { invites => { quota => 3, wait_days => 0, window_days => 7, enabled => 'false' } } } }), { enabled => 0, quota => 3, wait_days => 0, window_days => 7, days => 14 }, 'features.login.invites';

# ---- in the database -----------------------------------------------------------------------------------------------
SKIP: {
    require Pg; no warnings "once";
    my $pg = Pg::start() or skip $Pg::why, 1;
    my $dbh = $pg->{dbh};
    require Hearth::Identity::Store; require Hearth::Identity::Standing; require Hearth::Identity::Password;
    my $store = Hearth::Identity::Store->new(dbh => $dbh);
    $dbh->do('CREATE SCHEMA pdns'); $dbh->do('CREATE TABLE pdns.domains (id serial, name text)'); $dbh->do("INSERT INTO pdns.domains (name) VALUES ('forge.example')");
    my @mails;
    my $mailer = bless { sent => \@mails }, 'FakeMailer';
    { package FakeMailer; sub send ($self, %m) { push @{ $self->{sent} }, { %m }; return 1 } }
    my $now = time;
    my $st = Hearth::Identity::Standing->new(dbh => $dbh, cfg => $cfg, mailer => $mailer, now => sub { time });
    ok $st->table_ok, 'schema identity 015 is in';
    my $ann = $store->create(email => 'ann@example.com', display_name => 'Ann', secret_hash => Hearth::Identity::Password::hash('a long password'), roles => ['user']);
    my $s = $st->invite_state($ann);
    ok !$s->{open}, 'a new account may not invite yet'; is $s->{opens_in_days}, 14, 'for 14 days'; is $s->{reason}, 'Invites open in 14 days.', 'and says so'; is $s->{left}, 5, '5 invites';
    is_deeply $st->invite_bar($ann), { open => 0, left => 5, opens_in_days => 14, reason => 'Invites open in 14 days.', standing => 'good' }, 'the header\'s facts';
    $dbh->do("UPDATE identity.accounts SET created_at = now() - interval '13 days 1 hour' WHERE account_id = ?", undef, $ann);
    is $st->invite_state($ann)->{reason}, 'Invites open in 1 day.', 'a day to go: "1 day"';
    my $e = eval { $st->send_invite($ann, 'bob@elsewhere.example'); 1 } ? undef : $@;
    is $e->{status}, 403, 'sending before then is refused (403)'; like $e->{error}, qr/Invites open in 1 day/, 'in the same words';
    $dbh->do("UPDATE identity.accounts SET created_at = now() - interval '15 days' WHERE account_id = ?", undef, $ann);
    ok $st->invite_state($ann)->{open}, 'after 14 days invites are open';
    my $r = $st->send_invite($ann, 'Jeff.20170316+news@Gmail.com', via => 'page');
    ok $r->{invite_id}, 'an invite is made'; is $r->{left}, 4, '4 left'; ok $r->{mailed}, 'and mailed';
    is $mails[-1]{to}, 'jeff.20170316+news@gmail.com', 'to the address as typed (lowercase)';
    like $mails[-1]{subject}, qr/^Ann \(ann\@example\.com\) invited you to example\.com$/, 'the subject names the inviter';
    my ($token) = $mails[-1]{body} =~ m{https://login\.example\.com/invite/([A-Za-z0-9]+)} or fail 'the link is in the mail';
    like $mails[-1]{body}, qr/the link works once, for 14 days/, 'the link\'s life';
    for my $similar ('jeff20170316@googlemail.com', 'JEFF20170316+other@gmail.com') {
        my $x = eval { $st->send_invite($ann, $similar); 1 } ? undef : $@;
        is $x->{status}, 409, "$similar: an invite to a similar address is out (409)";
    }
    for ([ 'x@example.com', 400, qr/an address of this realm/ ], [ 'x@forge.example', 400, qr/an address of this realm/ ], [ 'x@sub.forge.example', 400, qr/an address of this realm/ ], [ 'ANN@example.com', 400, qr/an address of this realm/ ], [ 'not an address', 400, qr/not an email address/ ]) {
        my ($addr, $code, $re) = @$_;
        my $x = eval { $st->send_invite($ann, $addr); 1 } ? undef : $@;
        is $x->{status}, $code, "$addr refused ($code)"; like $x->{error}, $re, '  in words';
    }
    $dbh->do("UPDATE identity.accounts SET recovery_email = 'ann.private+me\@gmail.com' WHERE account_id = ?", undef, $ann);
    like((eval { $st->send_invite($ann, 'annprivate@gmail.com'); 1 } ? '' : $@->{error}), qr/your own address/, 'the inviter\'s recovery address in another spelling');
    is $st->used($ann), 1, 'one used';
    my $r2 = $st->send_invite($ann, 'carol@elsewhere.example');
    is $st->revoke_invite($ann, $r2->{invite_id}), 1, 'an invite out may be revoked'; is $st->used($ann), 1, 'which gives it back';
    is $st->revoke_invite($ann + 1, $r->{invite_id}), 0, 'nobody revokes another account\'s invite';
    ok $st->send_invite($ann, 'carol@elsewhere.example'), 'a revoked address may be invited again';
    $dbh->do("UPDATE identity.invites SET expires_at = now() - interval '1 minute' WHERE address = 'carol\@elsewhere.example' AND status = 'sent'");
    is $st->used($ann), 1, 'an expired invite gives its place back';
    ok $st->send_invite($ann, 'carol@elsewhere.example'), 'and the address may be invited again (the old row is marked expired)';
    is_deeply [ map { $_->{status} } @{ $st->invites_of($ann) } ], [ 'sent', 'expired', 'revoked', 'sent' ], 'the list says each one\'s state, newest first';
    # the quota
    $st->send_invite($ann, "p$_\@elsewhere.example") for 1 .. 3;
    my $q = $st->invite_state($ann);
    ok !$q->{open}, 'five out: closed'; is $q->{reason}, 'You have no invites left. Next invite in 30 days.', 'in words, with when the next frees up'; is $q->{left}, 0, '0 left';
    # the invite's page
    ok !$st->invite_by_token('x' x 40), 'an unknown token';
    my $inv = $st->invite_by_token($token); is $inv->{inviter_email}, 'ann@example.com', 'the token names the invite and its sender';
    my $acc = sub ($tok, $name) { my $x = eval { $st->accept_invite($tok, name => $name, password_hash => Hearth::Identity::Password::hash('another long one'), client => '192.0.2.1') }; return $x // $@ };
    like $acc->($token, 'whathappened')->{error}, qr/kept for the realm/, 'a reserved name is refused';
    like $acc->($token, 'ann')->{error}, qr/ann\@example\.com is taken/, 'an existing address is refused';
    my $jeff = $acc->($token, 'jeff');
    like $jeff, qr/^\d+$/, 'the account is made';
    my $j = $st->account($jeff);
    is $j->{email}, 'jeff@example.com', 'at the base domain'; is $j->{invited_by}, $ann, 'invited by Ann'; is $j->{recovery_email}, 'jeff.20170316+news@gmail.com', 'its recovery address is the invited one';
    is_deeply [ $store->roles_of($jeff) ], [ 'user' ], 'a plain user';
    ok Hearth::Identity::Password::verify('another long one', $store->password_hash($jeff)), 'the password it chose';
    is $acc->($token, 'jeff2')->{status}, 404, 'the link works once';
    like((eval { $st->send_invite($ann, 'jeff20170316@googlemail.com'); 1 } ? '' : $@->{error}), qr/no invites left|already/, 'an accepted address stays taken');
    is $st->invites_of($ann)->[-1]{account}, 'jeff@example.com', 'the list names the account an invite became';
    # a three-level tree: Ann -> Jeff -> Kim
    $dbh->do("UPDATE identity.accounts SET created_at = now() - interval '15 days' WHERE account_id = ?", undef, $jeff);
    $st->send_invite($jeff, 'kim@elsewhere.example');
    my ($kt) = $mails[-1]{body} =~ m{/invite/([A-Za-z0-9]+)};
    like $mails[-1]{subject}, qr/^jeff\@example\.com invited you/, 'no display name: the address';
    my $kim = $acc->($kt, 'kim');
    is_deeply [ $st->ancestors($kim) ], [ [ $jeff, 1 ], [ $ann, 2 ] ], 'Kim\'s tree above: Jeff (1), Ann (2)';
    is $st->descendants_count($ann), 2, 'Ann\'s tree below: two accounts';
    # a banned inviter's link is withdrawn
    $st->send_invite($jeff, 'lee@elsewhere.example'); my ($lt) = $mails[-1]{body} =~ m{/invite/([A-Za-z0-9]+)};
    $dbh->do("UPDATE identity.accounts SET standing = 'banned' WHERE account_id = ?", undef, $jeff);
    is $acc->($lt, 'lee')->{status}, 410, 'an invite from an account banned since is withdrawn';
    is $st->invite_state($jeff)->{reason}, 'Your account is banned: it cannot invite anyone.', 'and it cannot invite';
    $dbh->do("UPDATE identity.accounts SET standing = 'limited' WHERE account_id = ?", undef, $jeff);
    is $st->invite_state($jeff)->{reason}, 'Your account is limited: no invites while it lasts.', 'nor while limited';
    $pg->{stop}->();
}

done_testing;
