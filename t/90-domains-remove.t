# Removing a domain as a TOMBSTONE (identity 023; docs/domains.md "Removing"): a config domain (features.mail.domains,
# features.dns.zones) can be removed through the domains API -- its row in 'removing', then 'removed', subtracts it from the
# mail domains, the zones, the certificate bundles and the DKIM keys although the config still names it; `hearth domains
# import` does not bring it back (--undo-remove does, as restore); restore within keep_days brings everything back; after
# that the checker purges the row once no node's config names it. A domain whose registration expired at the registrar is
# removed with no registrar call at all, and its DNS cannot be handed back to the registrar. `--registrar none` adds a test
# domain (TEST, no registrar call, no certificate bundle until it is active). show-domain answers for a domain of the table
# that takes no mail. On a throwaway PostgreSQL; the registrar is the fake driver (its writes recorded), the world a fake probe.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use lib "$FindBin::Bin/lib";
use JSON::PP ();
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Config;
use Hearth::CLI;
$ENV{HEARTH_FEATURES_DIR} = "$FindBin::Bin/../features";
use Hearth::Domains::Source;

my $d = tempdir(CLEANUP => 1);
$ENV{HEARTH_DOMAINS_SOURCE} = "$d/domains-source.json";
$ENV{HEARTH_DKIM_DIR} = "$d/dkim";
$ENV{HEARTH_TEXTFILE_DIR} = "$d/prom";
mkdir "$d/prom";

# ---- the tombstone's arithmetic, from rows --------------------------------------------------------------------------------
{
    my @rows = ({ domain => 'a.example', state => 'active', serves => [qw(mail dns)] }, { domain => 'b.example', state => 'removing', serves => [] },
                { domain => 'c.example', state => 'removed', serves => [qw(mail dns)] }, { domain => 'd.example', state => 'glue-pending', serves => [qw(mail dns)] },
                { domain => 'e.example', state => 'active', delegate => 'registrar', serves => ['dns'] }, { domain => 'f.example', state => 'added', serves => ['mail'] });
    is_deeply [ Hearth::Domains::Source::out_of_mail(@rows) ], [qw(b.example c.example)], 'out of the mail domains: removing and removed, whatever the row serves (a config domain\'s tombstone)';
    is_deeply [ Hearth::Domains::Source::out_of_dns(@rows) ], ['c.example'], 'out of the zones: removed only (a zone stays while the world still asks)';
    is_deeply [ Hearth::Domains::Source::not_in_bundle(@rows) ], [qw(b.example c.example d.example e.example f.example)], 'in no bundle: everything not active and delegated to the realm';
    is_deeply [ Hearth::Domains::Source::subtract([qw(example.com a.example b.example c.example)], [qw(c.example example.com)], 'example.com') ], [qw(example.com a.example b.example)], 'subtract: never the base domain';
    is_deeply [ Hearth::Domains::Source::mail(@rows) ], [qw(a.example d.example f.example)], 'the table\'s own mail list is as before';
}

require Pg; no warnings 'once';
my $pg = Pg::start(modules => [qw(identity fleet mail certificates)]) or do { diag $Pg::why; done_testing; exit };
my $dbh = $pg->{dbh};
my $ID = sub ($d) { scalar $dbh->selectrow_array('SELECT uuid::text FROM identity.domains WHERE domain = ?', undef, lc $d) };     # a domain's id (identity 025): a confirming change carries it
require Hearth::Identity::Store; require Hearth::Domains; require Hearth::Domains::Store; require Hearth::Domains::Manage; require Hearth::Fleet::Requests;
require Hearth::Mail; require Hearth::DNS; require Hearth::Certificates; require Hearth::Registrar::Provider;
my $ids = Hearth::Identity::Store->new(dbh => $dbh);
my $admin = $ids->create(email => 'root@example.com', display_name => 'Root', secret_hash => undef, roles => [qw(user admin)]);
my $ann = $ids->create(email => 'ann@example.com', display_name => 'Ann', secret_hash => undef, roles => ['user']);
# the realm's config: superchump.example and exittenwest.example are config mail domains and zones (as the seven expired ones on
# production are), gamma.example a config zone alone; each config domain has its catch-all to ann
$dbh->do("INSERT INTO identity.aliases (address, account_id) VALUES ('\@superchump.example', ?), ('\@exittenwest.example', ?), ('shop\@superchump.example', ?)", undef, $ann, $ann, $ann);
my $store = Hearth::Domains::Store->new(dbh => $dbh);
ok $store->has_023, 'identity 023: keep_until, no_registrar and the state removed';
my $RQ = Hearth::Fleet::Requests->new(dbh => $dbh);
mkdir "$d/conf.d";
my $dbblock = "database:\n  host: $pg->{sock}\n  port: $pg->{port}\n  name: postgres\n  user: postgres\n";
spew_atomic("$d/hearth.conf", "base_domain: example.com\ninclude: $d/conf.d/\n$dbblock"
    . "features:\n  mail:\n    enabled: true\n    domains: [superchump.example, exittenwest.example]\n    dkim: false\n"
    . "  dns:\n    enabled: true\n    public_ip: [203.0.113.4, 203.0.113.5]\n    nameservers: [ns1, ns2]\n    zones: [superchump.example, exittenwest.example, gamma.example]\n"
    . "  certificates:\n    enabled: true\n    manager: letsencrypt\n    scope: suite\n"
    . "  domains:\n    enabled: true\n    keep_days: 14\n");
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my ($out, $err) = ('', '');
open my $O, '>', \$out; open my $E, '>', \$err;
my $cli = bless { out => $O, err => $E, opt => {}, config => $cfg }, 'Hearth::CLI';
my $mail = sub { Hearth::Mail->new(cli => $cli, name => 'mail', config => $cfg, fcfg => $cfg->feature('mail'), dkim_dir => "$d/dkim", followed_file => "$d/followed", dkim_archive_dir => "$d/archive") };
my $dns = sub { Hearth::DNS->new(cli => $cli, name => 'dns', config => $cfg, fcfg => $cfg->feature('dns'), state_file => "$d/dns-state.json", runner => sub { (0, '', '') }) };
my $certs = sub { Hearth::Certificates->new(cli => $cli, name => 'certificates', command => 'cert', config => $cfg, fcfg => $cfg->feature('certificates'), migrate => sub { () }) };
my $lists = sub {
    delete $cli->{module};
    return { mail => [ sort $mail->()->domains ], zones => [ sort $dns->()->zones ], certs => $certs->()->suite->wanted->{domains} };
};
my $in = sub ($dom, $l) { return (grep { $_ eq $dom } @$l) ? 1 : 0 };
# the facts: a mail node and a dns node whose configs name the config domains (hearthd with identity 023 reports them)
my $facts = [ { feature => 'dns', node => 'dns-a', at => 5, facts => { nameservers => [qw(ns1.example.com ns2.example.com)], public_ip => [qw(203.0.113.4 203.0.113.5)], zones => [qw(example.com superchump.example exittenwest.example gamma.example)], config_zones => [qw(superchump.example exittenwest.example gamma.example)] } },
              { feature => 'mail', node => 'mail-a', at => 5, facts => { config_domains => [qw(example.com superchump.example exittenwest.example)] } },
              { feature => 'domains', node => 'ops-a', at => 5, facts => { registrars => [ { name => 't', type => 'fake' } ] } } ];
my $fakefile = "$d/fake-registrar.json";
my $ymd = sub ($days) { my @t = gmtime(time + $days * 86400); sprintf '%04d-%02d-%02d', $t[5] + 1900, $t[4] + 1, $t[3] };
spew_atomic($fakefile, JSON::PP->new->encode({ domains => { 'live.example' => { expires => $ymd->(300), nameservers => [qw(ns1.example.com ns2.example.com)] } } }), 0600);
my $fake = Hearth::Registrar::Provider->create('t', { type => 'fake', state_file => $fakefile });
my $writes = sub { [ map { "$_->{call} $_->{domain}" } @{ JSON::PP->new->decode(slurp($fakefile))->{writes} // [] } ] };
our %W;
my $probe = sub ($server, $name, $type) {
    my $z = $W{$server}{ lc $name };
    return { rcode => 'NXDOMAIN', answers => [] } unless $z;
    return { rcode => 'NOERROR', aa => 1, answers => [ map { { name => lc $name, type => $type, data => $_ } } @{ $z->{$type} // [] } ] };
};
my $world_ours = sub ($dom) { for my $r (qw(8.8.8.8 1.1.1.1)) { $W{$r}{$dom}{NS} = [qw(ns1.example.com ns2.example.com)]; $W{$r}{'ns1.example.com'}{A} = ['203.0.113.4']; $W{$r}{'ns2.example.com'}{A} = ['203.0.113.5'] } };
# an expired domain: the registrar's parking nameservers
my $world_parked = sub ($dom) { for my $r (qw(8.8.8.8 1.1.1.1)) { $W{$r}{$dom}{NS} = [qw(dns1.registrar-servers.example dns2.registrar-servers.example)] } };
my $NOW = time;
my $dm = sub (%o) { Hearth::Domains->new(cli => $cli, name => 'domains', config => $cfg, fcfg => $cfg->feature('domains'), probe => $probe, providers => sub ($n) { $n eq 't' ? $fake : undef }, facts => $facts, now => $o{now} // $NOW, mailer => bless({}, 'FakeMailer')) };
{ no strict 'refs'; *{'FakeMailer::send'} = sub { 1 } }
# production's case: no registrar account is configured on the node (the realm's rows have registrar '')
{ no warnings 'redefine'; *Hearth::Domains::provider_names = sub { () } }
$world_ours->($_) for qw(example.com gamma.example exittenwest.example);
$world_parked->('superchump.example');
my $before = $lists->();
is_deeply $before->{mail}, [qw(example.com exittenwest.example superchump.example)], 'before: the config\'s mail domains';
my $r = $dm->()->import_domains(by => 'import');
is_deeply [ sort @{ $r->{added} } ], [qw(example.com exittenwest.example gamma.example superchump.example)], 'imported';
is $store->get('superchump.example')->{state}, 'glue-pending', 'the expired one: its delegation is the registrar\'s parking, glue-pending';
is $store->get('superchump.example')->{registrar}, '', 'no registrar account configured: none recorded';
my $after = $lists->();
is_deeply $after->{mail}, $before->{mail}, 'the import changes no mail domain';
is_deeply $after->{zones}, $before->{zones}, 'nor a zone';
ok !$in->('superchump.example', $after->{certs}), 'certificates: a domain whose delegation is not the realm\'s (glue-pending) is in no bundle -- Let\'s Encrypt could not validate it';
ok $in->('exittenwest.example', $after->{certs}), 'an active one is';
# the registrar's last word on it: expired (as a node holding the account would have recorded it)
$dbh->do(q{UPDATE identity.domains SET reg_checked_at = now(), reg_ok = false, reg_status = 'Expired', reg_expires = current_date - 10 WHERE domain = 'superchump.example'});

my $ctx = { store => $store, identity => $ids, requests => $RQ, cfg => $cfg->load, facts => $facts, by => 'root@example.com', by_id => $admin, via => 'api' };

# ---- the plan in words ------------------------------------------------------------------------------------------------------
my $p = Hearth::Domains::Manage::plan_remove($ctx, 'superchump.example');
my $w = join("\n", @{ $p->{words} });
like $w, qr/Mail to superchump\.example is refused from the next minute on \("superchump\.example was removed from this realm"\); its 2 addresses \(\@superchump\.example, shop\@superchump\.example\) go/, 'words: the mail, the addresses';
like $w, qr/A config names it \(features\.mail\.domains and features\.dns\.zones on dns-a \(dns\), mail-a \(mail\)\): the tombstone overrules the config/, 'words: the config that names it, and where';
like $w, qr/The registration of superchump\.example expired on \S+ at the registrar: only the realm's side is removed; no registrar is asked, and its DNS cannot be handed back to the registrar\./, 'words: expired at the registrar -- only the realm\'s side';
like $w, qr/It can be restored for 14 days/, 'words: restorable';
ok $p->{expired}, 'expired';

# ---- refusals ----------------------------------------------------------------------------------------------------------------
like((eval { Hearth::Domains::Manage::remove($ctx, 'superchump.example', confirm => 'superchump.example', id => $ID->('superchump.example'), restore_registrar_dns => 1) } // $@),
     qr/no registrar account is recorded for superchump\.example/, 'restore_registrar_dns with no registrar recorded: refused');
$dbh->do(q{UPDATE identity.domains SET registrar = 't' WHERE domain = 'superchump.example'});
like((eval { Hearth::Domains::Manage::remove($ctx, 'superchump.example', confirm => 'superchump.example', id => $ID->('superchump.example'), restore_registrar_dns => 1) } // $@),
     qr/the registration of superchump\.example expired on \S+ at the registrar account "t": its DNS cannot be handed back -- a registrar takes no change to a domain that is not in good standing/, 'restore_registrar_dns for an expired registration: refused, explained');
$dbh->do(q{UPDATE identity.domains SET registrar = '' WHERE domain = 'superchump.example'});
is $store->get('superchump.example')->{state}, 'glue-pending', 'nothing changed by a refusal';
my $carol = $ids->create(email => 'carol@exittenwest.example', display_name => 'Carol', secret_hash => undef, roles => ['user']);
like((eval { Hearth::Domains::Manage::remove($ctx, 'exittenwest.example', confirm => 'exittenwest.example', id => $ID->('exittenwest.example')) } // $@), qr/cannot be removed while an account has its own address at it: carol\@exittenwest\.example/, 'an account at it: refused, named');
$ids->purge($carol);
like((eval { Hearth::Domains::Manage::remove($ctx, 'nope.example', confirm => 'nope.example', id => $ID->('nope.example')) } // $@), qr/nope\.example is not one of the realm's domains/, 'neither table nor config: not ours');

# ---- remove the expired config domain: no registrar call, mail refused, out of every list ---------------------------------------
my $calls = @{ $writes->() };
$r = Hearth::Domains::Manage::remove($ctx, 'superchump.example', confirm => 'superchump.example', id => $ID->('superchump.example'));
like $r->{said}, qr/^superchump\.example is being removed: mail to it is refused from the next minute on \("superchump\.example was removed from this realm"\) \(2 addresses at it removed: \@superchump\.example, shop\@superchump\.example\)/, 'said: mail refused, the addresses';
like $r->{said}, qr/The registration of superchump\.example expired on \S+ at the registrar: only the realm's side is removed, and no registrar is asked\./, 'said: only the realm\'s side, no registrar call';
like $r->{said}, qr/A config names it \(features\.mail\.domains and features\.dns\.zones\): the removal overrules it on every node, and hearth domains import does not bring it back/, 'said: the config overruled';
like $r->{said}, qr/It can be restored until \d{4}-\d\d-\d\d \d\d:\d\d UTC/, 'said: until when';
is scalar(@{ $writes->() }), $calls, 'no registrar write'; is $r->{request_id}, undef, 'no request queued';
is_deeply [ $RQ->list(kind => 'domains.set-glue') ], [], 'nothing for a registrar node';
my $row = $store->get('superchump.example');
is $row->{state}, 'removing', 'removing';
ok $row->{keep_epoch} > $NOW + 13 * 86400 && $row->{keep_epoch} < $NOW + 15 * 86400, 'kept 14 days (features.domains.keep_days)';
is $row->{removal}{prev_state}, 'glue-pending', 'the state it had, for restore';
is_deeply [ sort map { $_->{address} } @{ $row->{removal}{alias_rows} } ], [qw(@superchump.example shop@superchump.example)], 'the addresses it had, for restore';
is $dbh->selectrow_array(q{SELECT count(*) FROM identity.aliases WHERE address LIKE '%@superchump.example'}), 0, 'the addresses gone';
is $dbh->selectrow_array(q{SELECT count(*) FROM identity.audit WHERE event = 'domain.removing' AND details->>'domain' = 'superchump.example' AND details->>'registration' = 'expired'}), 1, 'audited, with the expiry';
my $l = $lists->();
ok !$in->('superchump.example', $l->{mail}), 'no mail domain any more, though the config names it';
ok $in->('superchump.example', $l->{zones}), 'still a zone while removing (the world may still ask)';
ok !$in->('superchump.example', $l->{certs}), 'in no certificate bundle';
ok $in->('exittenwest.example', $l->{mail}), 'the other config domains untouched';
# the mail map's sentence for it
{
    my $q = Hearth::Mail::removed_query() =~ s/%s/x\@superchump.example/gr;
    is_deeply $dbh->selectcol_arrayref($q), ['REJECT 5.1.2 superchump.example was removed from this realm: nobody receives mail at it here'], 'RCPT: refused with a sentence of its own';
    $q = Hearth::Mail::removed_query() =~ s/%s/x\@exittenwest.example/gr;
    is_deeply $dbh->selectcol_arrayref($q), [], 'a domain not removed: not this sentence';
    my $m = $mail->(); $m->{domains_ready} = 1;
    like $m->blocked_query, qr/was removed from this realm/, 'the blocked map asks it once the mail role may read the table';
    # ... and the relay check asks it first: a removed domain is no mail domain, so "Relay access denied" would come before
    like((eval { $m->postfix_settings->{smtpd_relay_restrictions} } // $@), qr{^check_recipient_access proxy:pgsql:\S+/hearth-removed\.cf, permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination$}, 'smtpd_relay_restrictions: the removed map first');
}
# the mail node follows: the config domain's DKIM keys archived
mkdir "$d/dkim"; mkdir "$d/dkim/superchump.example"; spew_atomic("$d/dkim/superchump.example/sel1.private", "k", 0600);
{
    no warnings 'redefine';
    local *Hearth::Mail::prepare = sub ($self) { ('rendered') }; local *Hearth::Mail::reconcile = sub ($self) { () };
    my @f = $mail->()->follow_domains;
    like "@f", qr/archived the DKIM keys of superchump\.example \(being removed\)/, 'a config domain\'s DKIM keys archived too';
    ok !-d "$d/dkim/superchump.example", 'out of the signing keys';
}
# import: the tombstone stands
$r = $dm->()->import_domains(by => 'import');
is_deeply $r->{added}, [], 'the import adds nothing'; is_deeply $r->{removed}, ['superchump.example'], 'and says the removed one stays removed';
is $store->get('superchump.example')->{state}, 'removing', 'still removing';
# the checker: the world asks the registrar's parking nameservers -> removed (the tombstone); the zone dropped
$r = $dm->()->run_check;
like "@{ $r->{removed} }", qr/superchump\.example: removed: the public resolvers no longer send it here/, 'the checker: removed';
is $store->get('superchump.example')->{state}, 'removed', 'state removed: the row is the tombstone';
$l = $lists->();
ok !$in->('superchump.example', $l->{zones}), 'no zone any more, though the config names it';
ok !$in->('superchump.example', $l->{mail}), 'no mail domain';
my $item = Hearth::Domains::Check::item($store->get('superchump.example'), now => $NOW);
is $item->{level}, 'removed', 'level removed'; like $item->{headline}, qr/^removed, can be restored until \d{4}-\d\d-\d\d$/, 'headline';
like join(' ', @{ $item->{words} }), qr/It was removed by root\@example\.com on \S+: the realm serves no zone and takes no mail for it/, 'its words';
ok $item->{restore_until}, 'restore_until';
# the dns node drops the config zone it served (its tombstone says so)
{
    my %zones = (1 => 'example.com', 2 => 'superchump.example', 3 => 'gamma.example');
    my $fake = bless { zones => \%zones }, 'FakePdns';
    { no strict 'refs'; no warnings 'redefine';
      *{'FakePdns::selectrow_array'} = sub ($s, $sql, $a, @b) { if ($sql =~ /SELECT id FROM domains WHERE name/) { my ($id) = grep { $s->{zones}{$_} eq $b[0] } keys %{ $s->{zones} }; return $id } return () };
      *{'FakePdns::selectall_arrayref'} = sub { [] };
      *{'FakePdns::do'} = sub ($s, $sql, $a, @b) { delete $s->{zones}{ $b[0] } if $sql =~ /^DELETE FROM domains WHERE id/; 1 };
      *{'FakePdns::begin_work'} = sub { 1 }; *{'FakePdns::commit'} = sub { 1 }; *{'FakePdns::rollback'} = sub { 1 }; }
    spew_atomic("$d/dns-state.json", JSON::PP->new->encode({ nodes => {} }));
    my $n = $dns->(); $n->{dbh} = $fake;
    no warnings 'redefine'; local *Hearth::DNS::desired = sub ($self) { return { map { $_ => [] } $self->zones } };
    my @c = $n->sync_zones;
    ok((grep { $_ eq 'dropped zone superchump.example (removed from the realm\'s domains)' } @c), 'the dns node drops the removed config zone') or diag explain \@c;
    ok !(grep { /gamma\.example/ && /dropped/ } @c), 'another config zone stays';
    is_deeply [ sort values %zones ], [qw(example.com gamma.example)], 'gone from the database';
}
# the doctor says nothing alarming of a removed domain
{
    my $c = $dm->()->check;
    ok !(grep { /superchump/ } @{ $c->{problems} }), 'no problem for a removed domain (its expiry no longer matters)';
}

# ---- restore: everything back --------------------------------------------------------------------------------------------------
mkdir "$d/dkim";
$r = Hearth::Domains::Manage::restore($ctx, 'superchump.example', now => $NOW);
like $r->{said}, qr/^superchump\.example is restored: it is glue-pending again\. From the next minute the mail nodes take its mail and bring its DKIM keys back from the archive, and the dns nodes serve its zone again \(written anew: it had been dropped\)\. 2 addresses at it made again: \@superchump\.example, shop\@superchump\.example\./, 'said';
$row = $store->get('superchump.example');
is $row->{state}, 'glue-pending', 'the state it had'; is $row->{removal}, undef, 'the removal record cleared'; is $row->{keep_until}, undef, 'no tombstone time';
is_deeply $dbh->selectcol_arrayref(q{SELECT a.email FROM identity.aliases l JOIN identity.accounts a USING (account_id) WHERE l.address = '@superchump.example'}), ['ann@example.com'], 'the catch-all back to its owner';
$l = $lists->();
ok $in->('superchump.example', $l->{mail}), 'a mail domain again'; ok $in->('superchump.example', $l->{zones}), 'a zone again';
{
    my @c = $mail->()->unarchive_dkim('superchump.example');
    like "@c", qr/brought the DKIM keys of superchump\.example back from \Q$d\E\/archive\/superchump\.example-\d+/, 'the archived DKIM keys come back (the key its zone published)';
    ok -f "$d/dkim/superchump.example/sel1.private", 'on disk again';
}
is $dbh->selectrow_array(q{SELECT count(*) FROM identity.audit WHERE event = 'domain.restored'}), 1, 'audited';
like((eval { Hearth::Domains::Manage::restore($ctx, 'superchump.example') } // $@), qr/is not removed \(its state: glue-pending\): nothing to restore/, 'nothing to restore');

# ---- the retention purge ----------------------------------------------------------------------------------------------------------
# a config zone: removed, forced; its time over -- the tombstone stays while a config names it (the config would bring it back)
$r = Hearth::Domains::Manage::remove($ctx, 'gamma.example', confirm => 'gamma.example', id => $ID->('gamma.example'), force => 1);
$dm->()->run_check;
is $store->get('gamma.example')->{state}, 'removed', 'forced: removed at the next check';
$dbh->do(q{UPDATE identity.domains SET keep_until = now() - interval '1 day' WHERE domain = 'gamma.example'});
like((eval { Hearth::Domains::Manage::restore($ctx, 'gamma.example') } // $@), qr/the time to restore gamma\.example ran out on \S+: hearth domains add gamma\.example brings it back as a new domain/, 'restore after its time: refused');
$r = $dm->()->run_check;
ok $store->get('gamma.example'), 'its time over, but a node\'s config names it: the tombstone stays';
my $c = $dm->()->check;
like "@{ $c->{notes} }", qr/gamma\.example: removed, its time to be restored ran out .*the row stays while .*dns-a \(dns\) still name/, 'the doctor says where to take it out';
# a table-only domain: purged
$r = Hearth::Domains::Manage::add($ctx, domain => 'test.example', registrar => 'none', owner => 'ann@example.com');
Hearth::Domains::Manage::remove($ctx, 'test.example', confirm => 'test.example', id => $ID->('test.example'), force => 1);
$dm->()->run_check;
is $store->get('test.example')->{state}, 'removed', 'removed';
$r = $dm->(now => $NOW + 15 * 86400)->run_check;
like "@{ $r->{removed} }", qr/test\.example: its time to be restored is over: the row is purged/, 'the checker purges it after keep_days';
ok !$store->get('test.example'), 'the row is gone';
is $dbh->selectrow_array(q{SELECT count(*) FROM identity.audit WHERE event = 'domain.purged' AND details->>'domain' = 'test.example'}), 1, 'audited: domain.purged';

# ---- --registrar none: a test domain -------------------------------------------------------------------------------------------------
my $plan = Hearth::Domains::Manage::plan_add($ctx, domain => 'expired-test.example', registrar => 'none');
like join("\n", @{ $plan->{steps} }), qr/check the registrar: none: no registrar call is made at all \(TEST: no registrar of the realm holds it\)/, 'the plan: no registrar';
like join("\n", @{ $plan->{steps} }), qr/certificate bundle domains-1 once it is active|once they are active/, 'the plan: a bundle only once active';
$calls = @{ $writes->() };
$r = Hearth::Domains::Manage::add($ctx, domain => 'expired-test.example', registrar => 'none');
like $r->{said}, qr/No registrar is asked \(TEST: no registrar\)/, 'said';
is $r->{request_id}, undef, 'no request for a registrar node';
$row = $store->get('expired-test.example');
ok $row->{no_registrar}, 'no_registrar'; is $row->{registrar}, '', 'no registrar account';
$item = Hearth::Domains::Check::item($row, now => $NOW);
is $item->{badge}, 'TEST (no registrar)', 'the TEST badge'; ok $item->{no_registrar}, 'in the item';
like $item->{words}[1], qr/^TEST: it was added with no registrar \(--registrar none\)/, 'its words say so';
$l = $lists->();
ok $in->('expired-test.example', $l->{mail}), 'its mail domain, from the table'; ok $in->('expired-test.example', $l->{zones}), 'its zone';
ok !$in->('expired-test.example', $l->{certs}), 'in no certificate bundle while its glue does not check ok (it would break the bundle\'s renewals)';
like((eval { Hearth::Domains::Manage::set_glue($ctx, 'expired-test.example', 'suite', confirm => 'expired-test.example', id => $ID->('expired-test.example')) } // $@), qr/added with no registrar \(TEST\)/, 'set glue: refused, no call');
# the node: no registrar call either -- once the realm answers it is glue-pending with words to set the nameservers by hand
$W{$_}{'expired-test.example'}{SOA} = ['ns1.example.com h 1 1 1 1 1'] for qw(203.0.113.4 203.0.113.5);
my $a = $dm->()->advance($store->get('expired-test.example'));
like $a->{said}, qr/the realm answers for expired-test\.example; set its nameservers to ns1\.example\.com, ns2\.example\.com at the registrar by hand/, 'advance: no registrar call';
is scalar(@{ $writes->() }), $calls, 'no registrar write at all';
is $store->get('expired-test.example')->{state}, 'glue-pending', 'glue-pending';
$world_ours->('expired-test.example');
$dm->()->check_glue($store->get('expired-test.example'));
is $store->get('expired-test.example')->{state}, 'active', 'its glue checks ok: active';
ok $in->('expired-test.example', $lists->()->{certs}), 'and now in a certificate bundle';
{
    my $v = $dm->();
    $out = ''; seek $O, 0, 0;
    $v->cmd_list;
    like $out, qr/^expired-test\.example\s+no user\s+TEST \(no registrar\)\s+active/m, 'hearth domains list: TEST';
    $out = ''; seek $O, 0, 0;
    $v->cmd_status('expired-test.example');
    like $out, qr/^expired-test\.example: \[TEST \(no registrar\)\] /, 'hearth domains status: TEST';
}

# ---- add a removed domain back; import --undo-remove ----------------------------------------------------------------------------------
Hearth::Domains::Manage::remove($ctx, 'exittenwest.example', confirm => 'exittenwest.example', id => $ID->('exittenwest.example'), force => 1);
$dm->()->run_check;
is $store->get('exittenwest.example')->{state}, 'removed', 'exittenwest removed';
is_deeply Hearth::Domains::Manage::plan_add($ctx, domain => 'exittenwest.example', registrar => 'none')->{problems}, [], 'a removed domain may be added again (a config domain too)';
{
    my $v = $dm->();
    $out = ''; seek $O, 0, 0;
    is $v->cmd_import('exittenwest.example', '--undo-remove'), 0, 'hearth domains import exittenwest.example --undo-remove';
    like $out, qr/exittenwest\.example is restored: it is active again/, 'restored';
}
is $store->get('exittenwest.example')->{state}, 'active', 'active again';
is_deeply $dbh->selectcol_arrayref(q{SELECT count(*) FROM identity.aliases WHERE address = '@exittenwest.example'}), [1], 'its catch-all back';
Hearth::Domains::Manage::remove($ctx, 'exittenwest.example', confirm => 'exittenwest.example', id => $ID->('exittenwest.example'), force => 1);
$r = Hearth::Domains::Manage::add($ctx, domain => 'exittenwest.example', registrar => 'none', owner => 'ann@example.com');
like $r->{said}, qr/^It was removed before \(removing\); it is back as a new domain\./, 'add brings it back as a new domain';
$row = $store->get('exittenwest.example');
is $row->{state}, 'added', 'state added'; is $row->{removal}, undef, 'no removal'; ok $row->{no_registrar}, 'TEST';

# ---- the verbs -----------------------------------------------------------------------------------------------------------------------
{
    my $v = $dm->();
    $out = ''; seek $O, 0, 0; $cli->{opt} = { 'dry-run' => 1 };
    is $v->cmd_remove('superchump.example'), 0, 'hearth domains remove --dry-run';
    like $out, qr/^domains: removing superchump\.example would:\n  Mail to superchump\.example is refused/m, 'the words';
    $cli->{opt} = {};
    $out = ''; seek $O, 0, 0;
    is $v->cmd_remove('superchump.example', '--confirm', 'superchump.example', '--id', $ID->('superchump.example'), '--force'), 0, 'hearth domains remove';
    like $out, qr/superchump\.example is being removed/;
    $out = ''; seek $O, 0, 0;
    is $v->cmd_restore('superchump.example'), 0, 'hearth domains restore';
    like $out, qr/superchump\.example is restored: it is glue-pending again/;
}

# ---- the API: show-domain for a domain of the table that takes no mail; domain-restore -------------------------------------------------
SKIP: {
    skip 'Mojolicious is not installed', 1 unless eval { require Test::Mojo; 1 };
    $ENV{MOJO_REVERSE_PROXY} = 1; $ENV{MOJO_LOG_LEVEL} = 'fatal';
    require Hearth::API::App;
    my $t = Test::Mojo->new('Hearth::API::App');
    my $app = $t->app;
    $app->hearth({ base_domain => 'example.com', features => { api => {}, identity => {}, web => {}, mail => { domains => [qw(superchump.example exittenwest.example)] } } });
    $app->identity($ids);
    $app->store_for('domains', 'Hearth::Domains::Store', $store);
    $app->store_for('requests', 'Hearth::Fleet::Requests', $RQ);
    my $tok = 'a' x 48;
    no warnings 'redefine';
    local *Hearth::Identity::Store::api_token_resolve = sub ($self, $raw) { return undef unless ($raw // '') eq $tok;
        return { account_id => $admin, email => 'root@example.com', display_name => 'Root', status => 'active', roles => [qw(admin user)], kind => 'admin', scope => 'admin', session_id => undef, expires_at => '2099-01-01 00:00:00+00' } };
    my $H = { Authorization => "Bearer $tok" };
    $store->add(domain => 'forge.example', state => 'active', added_by => 'import', serves => ['dns']);
    $t->get_ok('/api/v1/admin/domains/forge.example' => $H)->status_is(200, 'show-domain: a domain of the table that is no mail domain is never "no such mail domain"')
      ->json_is('/mail_domain', Mojo::JSON->false)->json_is('/managed/domain', 'forge.example')->json_like('/said', qr/forge\.example is one of the realm's domains, but the realm takes no mail for it \(it serves: dns\)/);
    $t->get_ok('/api/v1/admin/domains/elsewhere.example' => $H)->status_is(404)->json_like('/error', qr/neither one of the realm's domains/);
    $t->get_ok('/api/v1/admin/domains/exittenwest.example' => $H)->status_is(200)->json_is('/mail_domain', Mojo::JSON->true)->json_is('/managed/badge', 'TEST (no registrar)', 'a mail domain: the old block and its status');
    $t->delete_ok('/api/v1/admin/managed-domains/superchump.example' => $H => json => { id => $ID->('superchump.example'), confirm => 'superchump.example' })->status_is(202)->json_is('/state', 'removing')->json_like('/restore_until', qr/^\d{4}-/);
    delete $app->{mail_domains_memo};      # the API reads the mail domains at most once a minute
    $t->get_ok('/api/v1/admin/domains/superchump.example' => $H)->status_is(200)->json_is('/mail_domain', Mojo::JSON->false, 'a removed config domain: no mail domain here')->json_like('/said', qr/superchump\.example is removing: it takes no mail in this realm/);
    $t->get_ok('/api/v1/admin/managed-domains?state=removing' => $H)->status_is(200)->json_is('/items/0/domain', 'superchump.example');
    $t->post_ok('/api/v1/admin/managed-domains/superchump.example/restore' => $H)->status_is(200)->json_is('/state', 'glue-pending')->json_like('/said', qr/is restored/);
    $t->post_ok('/api/v1/admin/managed-domains/superchump.example/restore' => $H)->status_is(400)->json_like('/error', qr/nothing to restore/);
}

# ---- production's case of 2026-12-29: a CONFIG domain whose row 0.122.0 deleted (its removal found no config naming it on the
# API node, went through, and the checker deleted the row) -- every config still named it: mail, zone and bundle stayed.
# Removed now from an API node whose own config names nothing, with facts from nodes before identity 023 (no config_* lists)
{
    spew_atomic("$d/conf.d/zz-exitnet.yml", "features:\n  mail:\n    domains: [superchump.example, exittenwest.example, exitnet.example]\n  dns:\n    zones: [superchump.example, exittenwest.example, gamma.example, exitnet.example]\n");
    my $cfg2 = Hearth::Config->new(conf_path => "$d/hearth.conf");
    my $mail2 = sub { Hearth::Mail->new(cli => $cli, name => 'mail', config => $cfg2, fcfg => $cfg2->feature('mail'), dkim_dir => "$d/dkim", followed_file => "$d/followed2", dkim_archive_dir => "$d/archive") };
    my $dns2 = sub { Hearth::DNS->new(cli => $cli, name => 'dns', config => $cfg2, fcfg => $cfg2->feature('dns'), state_file => "$d/dns-state2.json", runner => sub { (0, '', '') }) };
    my $certs2 = sub { Hearth::Certificates->new(cli => $cli, name => 'certificates', command => 'cert', config => $cfg2, fcfg => $cfg2->feature('certificates'), migrate => sub { () }) };
    my $lists2 = sub { delete $cli->{module}; return { mail => [ sort $mail2->()->domains ], zones => [ sort $dns2->()->zones ], certs => $certs2->()->suite->wanted->{domains} } };
    $world_parked->('exitnet.example');
    $store->add(domain => 'exitnet.example', state => 'active', added_by => 'import', serves => [qw(mail dns)]);
    $store->delete('exitnet.example');                      # what 0.122.0 left: no row, the configs unchanged
    my $l2 = $lists2->();
    ok $in->('exitnet.example', $l2->{mail}) && $in->('exitnet.example', $l2->{zones}) && $in->('exitnet.example', $l2->{certs}), 'before: still a mail domain, a zone and a bundle domain (the false success of 0.122.0)';
    my $suite = $certs2->()->suite;
    my @sync = $suite->sync_domains($suite->wanted);
    ok((grep { /exitnet\.example to bundle domains-\d+/ } @sync), 'it sits in a certificate bundle') or diag explain \@sync;
    # the API node: no mail or dns block of its own; the mail and dns nodes' facts from before identity 023
    my $old_facts = [ { feature => 'dns', node => 'hearth-pdns74', at => 5, facts => { nameservers => [qw(ns1.example.com ns2.example.com)], public_ip => [qw(203.0.113.4 203.0.113.5)], zones => [qw(example.com exitnet.example)] } },
                      { feature => 'mail', node => 'hearth-pmail81', at => 5, facts => { dkim => [ { domain => 'example.com', selector => 'hearth1' }, { domain => 'exitnet.example', selector => 'hearth1' } ] } } ];
    my $api_ctx = { %$ctx, cfg => { base_domain => 'example.com', features => { api => {} } }, facts => $old_facts };
    my $p2 = Hearth::Domains::Manage::plan_remove($api_ctx, 'exitnet.example');
    like join(' ', @{ $p2->{words} }), qr/A config names it \(features\.mail\.domains and features\.dns\.zones on hearth-pdns74 \(dns\), hearth-pmail81 \(mail\)\)/, 'no row, but the nodes\' facts know it: the plan names them';
    like join(' ', @{ $p2->{words} }), qr/not recorded yet .* so it has no id to confirm the removal with: sudo hearth domains import records it first/, 'the plan says it has no id yet';
    # identity 025: a removal is confirmed with the domain's id, and a domain with no row has none -- refused, with the way
    like((eval { Hearth::Domains::Manage::remove($api_ctx, 'exitnet.example', confirm => 'exitnet.example', id => '3f0c9a52-7d1e-4b8a-9c2f-5e6d7a8b9c01') } // $@),
         qr/exitnet\.example is named by the config but not recorded yet, so it has no id to confirm the removal with: sudo hearth domains import records it/, 'no row, no id: refused, pointing at the import');
    ok !$store->get('exitnet.example'), 'nothing written by the refusal';
    # what `sudo hearth domains import` on a domains node records (its serves from what the configs say)
    $store->add(domain => 'exitnet.example', registrar => '', state => 'active', added_by => 'import', serves => [qw(mail dns)]);
    $r = Hearth::Domains::Manage::remove($api_ctx, 'exitnet.example', confirm => 'exitnet.example', id => $ID->('exitnet.example'));
    like $r->{said}, qr/^exitnet\.example is being removed/, 'removed from the API node';
    my $row2 = $store->get('exitnet.example');
    is $row2->{state}, 'removing', 'the recorded row, state removing (the tombstone)';
    is_deeply $row2->{serves}, [qw(mail dns)], 'serving what the configs say';
    $l2 = $lists2->();
    ok !$in->('exitnet.example', $l2->{mail}), 'mail refused now, though every config names it';
    ok !$in->('exitnet.example', $l2->{certs}), 'out of the bundle domains';
    @sync = $certs2->()->suite->sync_domains($certs2->()->suite->wanted);
    ok((grep { $_ eq 'exitnet.example is no longer wanted: it leaves bundle domains-1 at the bundle\'s next renewal' } @sync), 'the bundle drops it at its next renewal (the certificate in use keeps the name until then)') or diag explain \@sync;
    is_deeply $dbh->selectcol_arrayref(Hearth::Mail::removed_query() =~ s/%s/x\@exitnet.example/gr), ['REJECT 5.1.2 exitnet.example was removed from this realm: nobody receives mail at it here'], 'RCPT: the sentence';
    $dm->()->run_check;
    is $store->get('exitnet.example')->{state}, 'removed', 'the world asks the registrar\'s parking: removed, the tombstone stays';
    ok !$in->('exitnet.example', $lists2->()->{zones}), 'the zone is gone, though every config names it';
    my $imp = Hearth::Domains->new(cli => $cli, name => 'domains', config => $cfg2, fcfg => $cfg2->feature('domains'), probe => $probe, facts => $facts, now => $NOW)->import_domains(by => 'import', no_check => 1);
    ok((grep { $_ eq 'exitnet.example' } @{ $imp->{removed} }) && !(grep { $_ eq 'exitnet.example' } @{ $imp->{added} }), 'the import with the config naming it: not brought back');
    is $store->get('exitnet.example')->{state}, 'removed', 'still removed';
    unlink "$d/conf.d/zz-exitnet.yml";
}

# ---- the admin page: Remove with its words, the Removed list with Restore, TEST -------------------------------------------------------------
SKIP: {
    skip 'Mojolicious is not installed', 1 unless eval { require Test::Mojo; 1 };
    require Hearth::Login::App;
    my $t = Test::Mojo->new('Hearth::Login::App');
    my $app = $t->app;
    $app->hearth({ base_domain => 'example.com', features => { login => { admin_second_factor => JSON::PP::false }, mail => { domains => [qw(superchump.example exittenwest.example)] }, dns => { zones => [qw(superchump.example exittenwest.example gamma.example)] } } });
    $app->store($ids);
    $app->requests($RQ);
    $RQ->set_facts(feature => 'mail', node => 'mail-a', facts => { config_domains => [qw(example.com superchump.example exittenwest.example)] });
    $ids->create_session(session_id => 'S' x 40, account_id => $admin, client => '203.0.113.9');
    my $ck = { Cookie => 'hearth_session=' . ('S' x 40) };
    my $P = { %$ck, Origin => 'https://login.example.com' };
    $dbh->do(q{UPDATE identity.domains SET reg_checked_at = now(), reg_ok = false, reg_status = 'Expired', reg_expires = current_date - 10 WHERE domain = 'superchump.example'});
    $t->get_ok('/admin/domains' => $ck)->status_is(200)->element_exists('a.btn-danger[href="/admin/domains/show?domain=superchump.example#remove"]', 'a Remove per domain')
      ->content_like(qr{exittenwest\.example</strong></a></td>\s*<td>.*?</td>\s*<td><span class="pill pill--warn"[^>]*>TEST</span> <small class="sub">no registrar</small>}s, 'TEST beside a domain with no registrar');
    $t->get_ok('/admin/domains/show?domain=superchump.example' => $ck)->status_is(200)
      ->content_like(qr/The registration of superchump\.example expired on \S+ at the registrar: only the realm&#39;s side is removed; no registrar is asked/, 'the words: expired, only the realm\'s side')
      ->content_like(qr/A config names it \(features\.mail\.domains and features\.dns\.zones on mail-a \(mail\)\)/, 'the words: the config that names it')
      ->element_exists('form[action="/admin/domains/remove"] input[name=confirm]', 'confirmed by typing the name')
      ->element_exists_not('form[action="/admin/domains/remove"] input[name=restore_registrar_dns]', 'no hand-back for an expired registration');
    $t->post_ok('/admin/domains/remove' => $P => form => { domain => 'superchump.example', id => $ID->('superchump.example'), confirm => 'superchump.example', force => 1 })->status_is(302);
    is $store->get('superchump.example')->{state}, 'removing', 'removing';
    $t->get_ok('/admin/domains' => $ck)->status_is(200)->element_exists('section#removed form[action="/admin/domains/restore"] input[name=domain][value="superchump.example"]', 'the Removed list, with Restore')
      ->element_exists_not('a.btn-danger[href="/admin/domains/show?domain=superchump.example#remove"]', 'not in the main table any more');
    $t->get_ok('/admin/domains/show?domain=superchump.example' => $ck)->status_is(200)->element_exists('section#restore form[action="/admin/domains/restore"]', 'Restore on its page')
      ->element_exists_not('form[action="/admin/domains/remove"]', 'no second Remove');
    $t->post_ok('/admin/domains/restore' => $P => form => { domain => 'superchump.example' })->status_is(302);
    is $store->get('superchump.example')->{state}, 'glue-pending', 'restored from the page';
    $t->get_ok('/admin/activity' => $ck)->status_is(200)->content_like(qr/domain restored \(its removal undone\): superchump\.example/);
}

done_testing;
