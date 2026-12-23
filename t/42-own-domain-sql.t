# Every account's own domain, in SQL, against the real schema: the pgsql maps Postfix runs (Hearth::Mail's
# domain, alias, blocked and sender queries, with Postfix's lookup order replayed), the identity store's
# ownership rule and block, the block-link milter's resolution and its store's "seen" list -- on a
# throwaway PostgreSQL cluster made for the test (initdb, a unix socket in a temp dir, gone afterwards).
# Skipped where no PostgreSQL server is installed: CI's test step runs before `hearth enable db` installs
# one, and its smoke test then sends the real mail (t/11-mail.t checks the query text everywhere).
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Hearth::Util qw(slurp spew_atomic own_domain);

my ($bindir) = grep { -x "$_/initdb" && -x "$_/pg_ctl" && -x "$_/postgres" } ((sort { $b cmp $a } glob('/usr/lib/postgresql/*/bin')), '/usr/bin', '/usr/local/bin');
plan skip_all => 'no PostgreSQL server here (initdb, pg_ctl, postgres)' unless $bindir;
plan skip_all => 'DBD::Pg is not installed' unless eval { require DBI; require DBD::Pg; 1 };
plan skip_all => 'initdb will not run as root' if $> == 0;
require Hearth::Config;
require Hearth::Mail;
require Hearth::Mail::BlockLink;
require Hearth::Mail::BlockLink::Store;
require Hearth::Identity::Store;

my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
my ($pgdata, $sock) = ("$d/pg", "$d/s");
mkdir $sock;
my $port = 54000 + ($$ % 1000);
my $quiet = sub (@cmd) { my $out = `@cmd 2>&1`; return ($? >> 8, $out) };
my ($rc, $out) = $quiet->("$bindir/initdb", '-D', $pgdata, '--auth=trust', '-U', 'postgres', '--no-sync', '-E', 'UTF8', '--locale=C');
plan skip_all => "initdb does not run here: $out" if $rc;
END { system("$bindir/pg_ctl", '-D', $pgdata, '-m', 'immediate', '-s', 'stop') if defined $pgdata && -f "$pgdata/postmaster.pid" }
($rc, $out) = $quiet->("$bindir/pg_ctl", '-D', $pgdata, '-l', "$d/pg.log", '-w', '-s', '-o', "\"-k $sock -p $port -c listen_addresses='' -c fsync=off -c synchronous_commit=off\"", 'start');
plan skip_all => 'a throwaway postgres would not start: ' . ($out . (-f "$d/pg.log" ? slurp("$d/pg.log") : '')) if $rc;

my $dbh = DBI->connect("dbi:Pg:dbname=postgres;host=$sock;port=$port", 'postgres', '', { RaiseError => 1, PrintError => 0, AutoCommit => 1 });
$dbh->do('SET client_min_messages TO warning');
# the identity schema up to the aliases' enabled flag and where a block came from (008), and the mail schema's block
# links (the function in identity 005 and the later tables are not what is under test here)
$dbh->do(slurp("$root/schema/identity/$_")) for qw(001_accounts.sql 002_aliases.sql 003_audit_index.sql 004_alias_enabled.sql 008_alias_blocked_from.sql);
$dbh->do(slurp("$root/schema/mail/$_")) for qw(001_quotas.sql 002_block_links.sql 003_block_link_optout.sql 004_reply_identity.sql);

my $acct = sub ($email, $status = 'active') { my ($id) = $dbh->selectrow_array('INSERT INTO identity.accounts (email, status) VALUES (?, ?) RETURNING account_id', undef, $email, $status); $id };
my ($ann, $bob, $off, $dot, $zed) = map { $acct->(@$_) } ['Ann@home.test'], ['bob@home.test'], ['off@home.test', 'disabled'], ['ann.smith@home.test'], ['zed@elsewhere.test'];
$dbh->do('INSERT INTO identity.aliases (address, account_id, forward_to, enabled) VALUES (?, ?, ?, ?)', undef, @$_) for
    [ 'shop@home.test', $ann, undef, 1 ], [ 'paused@home.test', $ann, undef, 0 ], [ 'fwd@home.test', $ann, 'ann@elsewhere.example', 1 ],
    [ 'leak@ann.home.test', $ann, undef, 0 ],         # a blocked address at ann's own domain: the paused row the block writes
    [ '@bob.home.test', $ann, undef, 1 ],             # an administrator's explicit catch-all for bob's own domain, pointed at ann
    [ '@other.example', $bob, undef, 1 ];             # bob's catch-all for a whole mail domain

# ---- the pgsql maps, as Postfix asks them: %s is the key (Postfix quotes it; these keys hold nothing to quote)
spew_atomic("$d/hearth.conf", "base_domain: home.test\n");
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my $m = Hearth::Mail->new(name => 'mail', config => $cfg, fcfg => { enabled => 1, domains => ['other.example'] });
my $ask = sub ($sql, $key) { $sql =~ s/%s/$key/g; return [ sort @{ $dbh->selectcol_arrayref($sql) } ] };
my ($dq, $aq, $bq, $sq) = ($m->domain_query, $m->alias_query, Hearth::Mail::blocked_query(), $m->sender_query);
# virtual_mailbox_domains: an account's own domain is a mail domain here, nobody else's is
is_deeply $ask->($dq, 'ann.home.test'), [1], 'ann.home.test is a domain: ann@home.test is active';
is_deeply $ask->($dq, 'bob.home.test'), [1], 'bob.home.test too';
is_deeply $ask->($dq, 'ann.smith.home.test'), [1], 'a dotted local part owns its domain as written (ann.smith.home.test)';
is_deeply $ask->($dq, 'ANN.home.test'), [1], 'case does not matter';
is_deeply $ask->($dq, 'off.home.test'), [], 'a disabled account has no domain';
is_deeply $ask->($dq, 'nobody.home.test'), [], 'no account, no domain';
is_deeply $ask->($dq, 'zed.elsewhere.test'), [], 'an account outside the mail domains has none: Postfix never takes mail for a domain it does not serve';
is_deeply $ask->($dq, 'home.test'), [], 'the mail domain itself is not an answer here (it is in the literal list)';
is_deeply $ask->($dq, 'x.ann.home.test'), [], 'a name below an own domain is not it';
# virtual_alias_maps, in Postfix's order: the full address first, then @domain when that found nothing
my $route = sub ($address) { my $r = $ask->($aq, $address); return @$r ? $r : $ask->($aq, '@' . ($address =~ s/^[^@]*@//r)) };
is_deeply $route->('shop@home.test'), ['Ann@home.test'], 'an alias delivers to its account';
is_deeply $route->('fwd@home.test'), ['ann@elsewhere.example'], 'a forward goes outside';
is_deeply $route->('ann@home.test'), ['Ann@home.test'], 'an account address maps to itself';
is_deeply $route->('shop@ann.home.test'), ['Ann@home.test'], 'anything at ann.home.test delivers to ann -- no row, the rule';
is_deeply $route->('Another.One+tag@ANN.home.test'), ['Ann@home.test'], 'whatever the local part and the case';
is_deeply $route->('x@ann.smith.home.test'), ['ann.smith@home.test'], 'the dotted own domain delivers to its account';
is_deeply $ask->($aq, 'leak@ann.home.test'), [], 'a blocked address at the own domain: the full-address lookup finds nothing (its row is paused)...';
is_deeply $ask->($bq, 'leak@ann.home.test'), ['REJECT 5.1.1 This address is not accepting mail'], '...and check_recipient_access refuses it before Postfix ever falls back to @ann.home.test';
is_deeply $ask->($bq, 'shop@ann.home.test'), [], 'a sibling address is not refused';
is_deeply $ask->($aq, '@bob.home.test'), ['Ann@home.test'], 'an explicit catch-all row for an own domain wins, and the rule yields: ONE answer, not two deliveries';
is_deeply $route->('x@off.home.test'), [], 'a disabled account\'s domain delivers nowhere';
is_deeply $route->('x@nobody.home.test'), [], 'no account: nothing (and the domain map refused the domain anyway)';
is_deeply $route->('x@zed.elsewhere.test'), [], 'outside the mail domains: nothing';
is_deeply $route->('x@other.example'), ['bob@home.test'], 'a mail domain\'s catch-all still works';
is_deeply $route->('paused@home.test'), [], 'a paused alias at the mail domain: nothing (refused by the blocked map, no catch-all at home.test)';
is_deeply $ask->($bq, 'paused@home.test'), ['REJECT 5.1.1 This address is not accepting mail'], 'and refused';
# smtpd_sender_login_maps, in Postfix's order: the address, then @domain
my $owners = sub ($address) { my $r = $ask->($sq, $address); return @$r ? $r : $ask->($sq, '@' . ($address =~ s/^[^@]*@//r)) };
is_deeply $owners->('ann@home.test'), ['Ann@home.test'], 'an account sends as itself';
is_deeply $owners->('shop@home.test'), ['Ann@home.test'], 'and as its alias';
is_deeply $owners->('fwd@home.test'), ['Ann@home.test'], 'a forwarding alias is still the account\'s to write from';
is_deeply $owners->('shop@ann.home.test'), ['Ann@home.test'], 'and from anything at its own domain';
is_deeply $owners->('leak@ann.home.test'), ['Ann@home.test'], 'a blocked address too: it is still hers (blocking is about receiving)';
is_deeply $owners->('x@ann.smith.home.test'), ['ann.smith@home.test'], 'the dotted one';
is_deeply $owners->('x@bob.home.test'), ['Ann@home.test', 'bob@home.test'], 'the explicit catch-all\'s account and the own domain\'s both may send from there';
is_deeply $owners->('x@other.example'), ['bob@home.test'], 'the catch-all\'s account sends from the whole domain';
is_deeply $owners->('bob@home.test'), ['bob@home.test'], 'bob is bob';
is_deeply $owners->('x@off.home.test'), [], 'a disabled account owns nothing';
is_deeply $owners->('x@zed.elsewhere.test'), [], 'outside the mail domains: nobody';
is_deeply $owners->('x@nobody.home.test'), [], 'nobody';

# ---- the identity store: whose is an address, and the block that writes the paused row
my $store = Hearth::Identity::Store->new(dbh => $dbh);
my @doms = ('home.test', 'other.example');
is $store->address_kind($ann, 'ann@home.test', \@doms)->{kind}, 'primary', 'her own address';
is $store->address_kind($ann, 'shop@ann.home.test', \@doms)->{kind}, 'domain', 'anything at her own domain';
is $store->address_kind($ann, 'Shop@ANN.home.test', \@doms)->{kind}, 'domain', 'case-insensitively';
is $store->address_kind($dot, 'x@ann.smith.home.test', \@doms)->{kind}, 'domain', 'the dotted one';
is $store->address_kind($ann, 'shop@home.test', \@doms)->{kind}, 'alias', 'her alias'; is $store->address_kind($ann, 'leak@ann.home.test', \@doms)->{alias}{enabled}, 0, 'her blocked one, with its row';
is $store->address_kind($ann, 'x@bob.home.test', \@doms)->{kind}, 'catchall', 'the explicit catch-all for bob\'s domain is hers';
is $store->address_kind($bob, 'x@bob.home.test', \@doms), undef, 'and so not bob\'s, the rule notwithstanding';
is $store->address_kind($bob, 'x@other.example', \@doms)->{kind}, 'catchall', 'bob\'s catch-all'; is $store->address_kind($ann, 'x@other.example', \@doms), undef, 'not ann\'s';
is $store->address_kind($ann, 'bob@home.test', \@doms), undef, 'another account\'s address'; is $store->address_kind($bob, 'shop@home.test', \@doms), undef, 'another account\'s alias';
is $store->address_kind($zed, 'x@zed.elsewhere.test', \@doms), undef, 'outside the mail domains: no own domain'; is $store->address_kind($zed, 'x@zed.elsewhere.test')->{kind}, 'domain', '(without the domain list the rule alone applies)';
is $store->address_kind($ann, 'garbage', \@doms), undef, 'not an address';
is $store->block_alias($ann, 'New@ann.home.test', via => 'page', domains => \@doms), 'added', 'blocking an own-domain address adds its paused row';
is_deeply $ask->($aq, 'new@ann.home.test'), [], 'Postfix: the full address finds nothing now'; is_deeply $ask->($bq, 'new@ann.home.test'), ['REJECT 5.1.1 This address is not accepting mail'], 'and it is refused';
is_deeply $route->('other@ann.home.test'), ['Ann@home.test'], 'every other address at her domain still delivers';
is $store->block_alias($ann, 'shop@home.test', via => 'page', domains => \@doms), 'paused', 'blocking an alias pauses it';
like(eval { $store->block_alias($ann, 'ann@home.test', domains => \@doms); 1 } ? '' : $@, qr/is an account's own address/, 'her own address cannot be blocked');
like(eval { $store->block_alias($ann, 'x@bob.home.test.evil.test', domains => \@doms); 1 } ? '' : $@, qr/is not one of your addresses/, 'nor anything that is not hers');
like(eval { $store->block_alias($bob, 'x@bob.home.test', domains => \@doms); 1 } ? '' : $@, qr/is not one of your addresses/, 'bob cannot block under the catch-all an administrator gave ann');
# where a block came from (identity 008): the row says when, through what and, via a link, which
ok $store->blocked_cols, 'the provenance columns are there';
my $T = 'ab' x 32;
is $store->block_alias($ann, 'Fromlink@ann.home.test', via => 'block_link', link => $T, domains => \@doms), 'added', 'blocked from a link';
my $row = $store->find_alias('fromlink@ann.home.test');
is $row->{blocked_via}, 'block_link', 'the row says the link'; is $row->{blocked_link}, $T, 'and which'; ok $row->{blocked_at}, 'and when';
is $store->find_alias('new@ann.home.test')->{blocked_via}, 'page', 'the page block says the page'; is $store->find_alias('new@ann.home.test')->{blocked_link}, undef, 'with no link';
is $store->find_alias('shop@home.test')->{blocked_via}, 'page', 'a paused alias too'; ok $store->find_alias('shop@home.test')->{blocked_at}, 'with the time';
is_deeply [ map { $_->{blocked_via} // '-' } grep { !$_->{enabled} } $store->aliases_of($ann) ], [ 'block_link', '-', 'page', '-', 'page' ], 'aliases_of carries them (fromlink, leak, new, paused, shop by name; leak and paused, paused before 008, say nothing)';
is $store->unblock_alias($ann, 'fromlink@ann.home.test', via => 'block_link'), 1, 'unblocked from the link page';
$row = $store->find_alias('fromlink@ann.home.test'); is_deeply [ @$row{qw(blocked_at blocked_via blocked_link)} ], [ undef, undef, undef ], 'unblocking clears where it came from';
$store->set_alias_enabled('fwd@home.test', 0, via => 'cli'); is $store->find_alias('fwd@home.test')->{blocked_via}, 'cli', 'the cli\'s pause says cli';
$store->set_alias_enabled('fwd@home.test', 1); is $store->find_alias('fwd@home.test')->{blocked_via}, undef, 'resuming clears it';
$store->set_alias_enabled('fwd@home.test', 0); is $store->find_alias('fwd@home.test')->{blocked_via}, undef, 'a pause without a via (an import) says nothing'; $store->set_alias_enabled('fwd@home.test', 1);
is $store->unblock_alias($ann, 'new@ann.home.test', via => 'page'), 1, 'unblocked'; is_deeply $route->('new@ann.home.test'), ['Ann@home.test'], 'delivers again (the exact row, enabled)';
is $store->unblock_alias($ann, 'new@ann.home.test'), 0, 'nothing to unblock twice'; is $store->unblock_alias($bob, 'shop@home.test'), 0, 'nor somebody else\'s';
my @audit = grep { $_->{event} =~ /^alias\.(?:un)?blocked$/ } $store->audit_rows(email => 'ann@home.test', limit => 20);
is_deeply [ map { $_->{event} } @audit ], [ 'alias.unblocked', 'alias.unblocked', 'alias.blocked', 'alias.blocked', 'alias.blocked' ], 'audited';
like $audit[4]{details}, qr/"how": "added".*"via": "page".*"kind": "domain"/, 'the block says how, what kind and through what';
like $audit[2]{details}, qr/"via": "block_link".*"link": "abababab"/, 'a block from a link names the link (its first characters)';

# ---- the block-link milter resolves the own domain as Postfix does, and its store lists what it saw
my $bl = Hearth::Mail::BlockLink->new(config => { base_domain => 'home.test', features => { mail => { block_link => 'both' } }, database => {} }, dbh => $dbh, log => sub { });
is_deeply $bl->resolve('x@ann.home.test'), { address => 'x@ann.home.test', account_id => $ann, kind => 'domain' }, 'milter: an own-domain address, kind domain';
is_deeply $bl->resolve('x@bob.home.test'), { address => 'x@bob.home.test', account_id => $ann, kind => 'catchall' }, 'milter: the explicit catch-all wins, as in Postfix';
is $bl->resolve('x@off.home.test'), undef, 'milter: a disabled account\'s domain is nobody\'s';
is $bl->resolve('x@zed.elsewhere.test')->{kind}, 'domain', 'milter: outside the mail domains the rule still names the account (Postfix never hands such a recipient over)';
my $links = Hearth::Mail::BlockLink::Store->new(dbh => $dbh);
$links->create([ { address => 'x@ann.home.test', account_id => $ann, kind => 'domain' }, { address => 'ann@home.test', account_id => $ann, kind => 'primary' } ]);
$links->create([ { address => 'x@ann.home.test', account_id => $ann, kind => 'domain' }, { address => 'y@bob.home.test', account_id => $ann, kind => 'catchall' } ]);
$links->create([ { address => 'z@bob.home.test', account_id => $bob, kind => 'domain' } ]);
my @seen = $links->seen($ann);
is_deeply [ map { [ $_->{address}, $_->{kind}, $_->{messages} ] } @seen ], [ [ 'x@ann.home.test', 'domain', 2 ], [ 'y@bob.home.test', 'catchall', 1 ] ], 'seen: her masked addresses with how many messages, never the primary, never bob\'s'
    or diag explain \@seen;
ok $seen[0]{last_seen}, 'when the last one came';
is_deeply [ $links->seen($zed) ], [], 'nothing seen for an account no link names';

# ---- the reply identity's table (mail 004) against the real schema
ok $links->reply_table_ok, 'the reply identity table';
is $links->record_reply($ann, 'orig-1@elsewhere.test', 'X@ann.home.test', 'to'), 1, 'recorded';
is $links->record_reply($ann, 'orig-1@elsewhere.test', 'y@bob.home.test', 'cc'), 0, 'the same message again: ON CONFLICT DO NOTHING';
is $links->reply_address($ann, 'orig-1@elsewhere.test'), 'x@ann.home.test', 'read back, lowercased'; is $links->reply_address($bob, 'orig-1@elsewhere.test'), undef, 'another account: nothing';
ok !eval { $links->record_reply($ann, 'orig-2@elsewhere.test', 'x@ann.home.test', 'bcc'); 1 }, 'via is to, cc or envelope (the check constraint)';
ok $links->paused('paused@home.test'), 'a paused alias is paused'; ok !$links->paused('fwd@home.test'), 'an enabled alias is not'; ok !$links->paused('x@ann.home.test'), 'nor an address with no row';
$dbh->do("UPDATE mail.reply_identity SET received_at = now() - interval '401 days' WHERE message_id = 'orig-1\@elsewhere.test'");
is $links->reply_address($ann, 'orig-1@elsewhere.test'), undef, 'past 400 days: not for a reply any more'; is $links->purge_replies, 1, 'and purged';

done_testing;
