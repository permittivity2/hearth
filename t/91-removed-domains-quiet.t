# A removed domain goes QUIET (docs/domains.md "The tombstone, list by list"): a row in removing/removed takes every artefact
# derived from its domain away, consistently, through one helper (Hearth::Domains::Source::gone / is_removed / keep_names) --
# (1) the dns feature's config records under it, and the doctor says nothing of them; (2) the records other nodes publish for
# names under it (no "publishes records under no zone" note); (3) the web sites whose names are under it (a site that mixes
# names keeps the others), their A records, the web nodes follow within a minute; (4) certificates names: [mail.<d>] under it
# (no "under no zone" note); (5) the metrics server's blackbox probes of its sites. Restore brings every one back; a database
# that does not answer keeps the last list read. Production's case: exittenwest.com removed on the admin page (0.123.0), the
# monitor mailed three problems from the dns trio.
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use FindBin ();
use lib "$FindBin::Bin/../lib";
use JSON::PP ();
use Hearth::Config;
use Hearth::Util qw(spew_atomic slurp);
use Hearth::Domains::Source;
use Hearth::DNS::Records ();

my $root = "$FindBin::Bin/..";
my $d = tempdir(CLEANUP => 1);
mkdir "$d/$_" for qw(config.d etc state nginx nginx/sites-available nginx/sites-enabled www srv srv/gone srv/mix srv/kept);
$ENV{HEARTH_CONF} = "$d/hearth.conf"; $ENV{HEARTH_FEATURES_DIR} = "$root/features"; $ENV{HEARTH_STATE} = "$d/state.yml";
$ENV{HEARTH_SYSTEMD_ETC} = "$d/etc"; $ENV{HEARTH_PROC} = "$d/noproc"; $ENV{HEARTH_LOCK} = "$d/lock"; $ENV{HEARTH_NO_ROOT_CHECK} = 1;
$ENV{HEARTH_NGINX_DIR} = "$d/nginx"; $ENV{HEARTH_WWW_DIR} = "$d/www"; $ENV{HEARTH_LANDING_DIR} = "$d/landing"; $ENV{HEARTH_THEME_DIR} = "$d/theme"; $ENV{HEARTH_THEME_ETC} = "$d/theme-etc";
$ENV{HEARTH_DOMAINS_SOURCE} = "$d/domains-source.json"; $ENV{HEARTH_WEB_FOLLOWED} = "$d/web-sites-followed";

# the realm: example.com; gone.example and kept.example config zones with config records (production's exittenwest.com:
# records 27..31 in dns-zones.yml), web sites under them (web-sites.yml), a mail.<d> certificate name (cert-names.yml)
spew_atomic("$d/hearth.conf", <<"EOT");
base_domain: example.com
include: $d/config.d/
features:
  web:
    enabled: true
    sites:
      gonesite: { host: [gone.example, www.gone.example], root: $d/srv/gone }
      mixed: { host: [shop.kept.example, shop.gone.example], root: $d/srv/mix }
      keptsite: { host: [www.kept.example], root: $d/srv/kept }
  dns:
    enabled: true
    public_ip: [203.0.113.4, 203.0.113.5]
    nameservers: [ns1, ns2]
    zones: [gone.example, kept.example]
    records:
      - { zone: gone.example, name: '\@', type: TXT, content: '"google-site-verification=x"' }
      - { zone: gone.example, name: blog, type: CNAME, content: ghs.example.net. }
      - { zone: kept.example, name: '\@', type: TXT, content: '"kept"' }
      - { name: legacy.gone.example., type: A, content: 198.51.100.7 }
  certificates:
    enabled: true
    names: [mail.gone.example, mail.kept.example]
  metrics:
    enabled: true
    probes_extra: [https://status.gone.example/, https://status.kept.example/health]
EOT

my $ROWS = [];          # the domains table as every module sees it (domains_rows)
my $runner = sub (@cmd) { pop @cmd if ref $cmd[-1]; return (0, 'nginx: configuration file test is successful', '') if "@cmd" eq 'nginx -t'; return (0, "active\n", '') if "@cmd" =~ /is-active/; return (0, '', '') };
require Hearth::CLI; require Hearth::Web; require Hearth::DNS; require Hearth::Certificates; require Hearth::Metrics;
{
    no warnings 'redefine';
    my $orig = \&Hearth::CLI::module;
    *Hearth::CLI::module = sub ($self, $name) { my $m = $orig->($self, $name); $m->{domains_rows} = $ROWS; $m->{runner} = $runner if $m->isa('Hearth::Web'); $m };
}
my $cfg = Hearth::Config->new(conf_path => "$d/hearth.conf");
my $cli = sub { bless { out => \*STDOUT, err => \*STDERR, opt => {}, config => $cfg }, 'Hearth::CLI' };
my $rows_on = sub ($m) { $m->{domains_rows} = $ROWS; return $m };
my $web = sub { $rows_on->(Hearth::Web->new(cli => $cli->(), name => 'web', config => $cfg, fcfg => $cfg->feature('web'), runner => $runner, http => sub { { success => 1, status => 200 } })) };
# another node of the fleet (a web node of the pool) as the dns node last heard it: its sites' A records
my $other = { hostname => 'hearth-pweb92', asked_at => time, base_domain => 'example.com', hearth => $Hearth::VERSION,
              records => [ map { Hearth::DNS::Records::normalize({ zone => Hearth::DNS::Records::home($_, 'example.com'), name => $_, type => 'A', content => undef, feature => 'web' }) } qw(gone.example www.gone.example www.kept.example) ] };
my $dns = sub { my $m = Hearth::DNS->new(cli => $cli->(), name => 'dns', config => $cfg, fcfg => $cfg->feature('dns'), runner => sub { (0, '', '') }, state_file => "$d/state/dns.json"); $rows_on->($m);
                $m->{state} = { nodes => { '10.12.0.92' => $other } }; $m };
my $certs = sub { $rows_on->(Hearth::Certificates->new(cli => $cli->(), name => 'certificates', command => 'cert', config => $cfg, fcfg => $cfg->feature('certificates'), migrate => sub { () })) };
my $metrics = sub { $rows_on->(Hearth::Metrics->new(cli => $cli->(), name => 'metrics', config => $cfg, fcfg => $cfg->feature('metrics'))) };
my $view = { '10.12.0.91' => { hostname => 'hearth-pweb91', tls => 1, hosts => [qw(example.com www.example.com gone.example www.gone.example shop.kept.example shop.gone.example www.kept.example)] } };

my $names = sub ($want) { my %n; for my $z (values %$want) { $n{"$_->{name} $_->{type}"} = 1 for @$z } return \%n };
my $look = sub {
    my $w = $web->();
    my ($sites, $wp) = $w->sites;
    my $dn = $dns->();
    my $want = $dn->desired;
    my $chk = $dn->check;
    my $c = $certs->();
    return { sites => { map { $_->{name} => join(' ', @{ $_->{hosts} }) } @$sites }, web_problems => $wp, web_a => [ sort map { $_->{name} } $w->dns_records ],
             zones => [ sort keys %$want ], recs => $names->($want), dns_problems => $chk->{problems}, dns_notes => $chk->{notes},
             cert_names => [ $c->names ], probes => [ sort map { @{ $_->{targets} } } @{ $metrics->()->probe_groups($view) } ], left_out => $w->{left_out} };
};
my $quiet = sub ($l) { return !grep { /gone\.example/ } @{ $l->{dns_problems} }, @{ $l->{dns_notes} }, @{ $l->{web_problems} } };

# ---- before: everything served ---------------------------------------------------------------------------------------------
my $before = $look->();
is_deeply $before->{sites}, { landing => 'example.com www.example.com', gonesite => 'gone.example www.gone.example', mixed => 'shop.kept.example shop.gone.example', keptsite => 'www.kept.example' }, 'before: three sites and the landing';
is_deeply $before->{zones}, [qw(example.com gone.example kept.example)], 'before: the zones';
ok $before->{recs}{'blog.gone.example CNAME'} && $before->{recs}{'gone.example TXT'} && $before->{recs}{'www.gone.example A'} && $before->{recs}{'legacy.gone.example A'}, 'before: the config records and the web A records under gone.example';
ok $quiet->($before), 'before: the doctor says nothing about gone.example' or diag explain $before;
ok((grep { $_ eq 'mail.gone.example' } @{ $before->{cert_names} }), 'before: mail.gone.example a certificate name');
ok((grep { m{gone\.example} } @{ $before->{probes} }), 'before: gone.example probed');
my $w0 = $web->(); $w0->reconcile;
ok -f "$d/nginx/sites-available/hearth-gonesite.conf", 'before: the gone site rendered';
is_deeply [ $w0->follow_domains ], [], 'nothing changed: the web node follows with nothing to do';

# ---- removing: the site goes at once, the zone stays with its SOA and NS only ------------------------------------------------
@$ROWS = ({ domain => 'gone.example', state => 'removing', serves => [qw(mail dns)] });
my $removing = $look->();
is_deeply [ sort keys %{ $removing->{sites} } ], [qw(keptsite landing mixed)], '(3) removing: the site whose names are all under it is not served';
is $removing->{sites}{mixed}, 'shop.kept.example', '(3) the mixed site keeps its other name';
is_deeply $removing->{left_out}, [ { name => 'gonesite', hosts => [qw(gone.example www.gone.example)], whole => 1 }, { name => 'mixed', hosts => ['shop.gone.example'], whole => 0 } ], '(3) what was left out, said';
ok !(grep { /gone\.example/ } @{ $removing->{web_a} }), '(3) no A record published for a name under it';
is_deeply $removing->{zones}, [qw(example.com gone.example kept.example)], 'removing: the zone still served (the world may still ask)';
is_deeply [ sort grep { /gone\.example/ } keys %{ $removing->{recs} } ], [ 'gone.example NS', 'gone.example SOA' ], '(1)(2) only its SOA and NS: no config record, no other node\'s A, no mail.<d>' or diag explain $removing->{recs};
ok $removing->{recs}{'kept.example TXT'} && $removing->{recs}{'www.kept.example A'}, '... the other zone untouched';
ok $quiet->($removing), '(1)(2) the doctor quiet' or diag explain $removing;

# ---- removed (production's state): no zone, still quiet ---------------------------------------------------------------------
@$ROWS = ({ domain => 'gone.example', state => 'removed', serves => [qw(mail dns)] });
my $removed = $look->();
is_deeply $removed->{zones}, [qw(example.com kept.example)], 'removed: the zone dropped';
ok !(grep { /gone\.example/ } keys %{ $removed->{recs} }), '(1)(2) no record of it anywhere';
ok !(grep { /record \d+: zone 'gone\.example' is not served here/ } @{ $removed->{dns_problems} }), '(1) no "record N: zone is not served here" problem' or diag explain $removed->{dns_problems};
ok !(grep { /publishes records under no zone/ } @{ $removed->{dns_notes} }), '(2) no "publishes records under no zone served here" note' or diag explain $removed->{dns_notes};
ok $quiet->($removed), 'removed: the doctor quiet about it' or diag explain $removed;
is_deeply [ grep { /\.example$/ } @{ $removed->{cert_names} } ], [qw(www.kept.example shop.kept.example mail.kept.example)], '(4) mail.gone.example asked for nobody (the web names under it neither)' or diag explain $removed->{cert_names};
ok !(grep { /under no zone/ && /gone\.example/ } eval { @{ $certs->()->suite->wanted->{notes} } }), '(4) no "under no zone" note for it';
is_deeply $removed->{probes}, [ sort((map { "https://$_/" } qw(example.com www.example.com shop.kept.example www.kept.example)), 'https://status.kept.example/health') ], '(5) its sites probed no more (the config\'s extra probe neither): PublicVhostDown cannot fire' or diag explain $removed->{probes};
is_deeply [ sort keys %{ $metrics->()->probe_groups($view)->[0]{labels} } ], [qw(host node)], '... the labels as before';
# the web node follows within a minute: the site goes from nginx
my $w1 = $web->();
my @f = $w1->follow_domains;
like "@f", qr/the sites' names changed.*removed site gonesite/, '(3) the web node follows: rendered again, the site removed' or diag explain \@f;
ok !-f "$d/nginx/sites-available/hearth-gonesite.conf" && !-l "$d/nginx/sites-enabled/hearth-gonesite.conf", '(3) no nginx site for it';
unlike slurp("$d/nginx/sites-available/hearth-mixed.conf"), qr/shop\.gone\.example/, '(3) the mixed site without the removed name';
is_deeply [ $web->()->follow_domains ], [], '... and the next minute nothing to do';
# a name that only looks alike is no name under it
is Hearth::Domains::Source::under_any('www.notgone.example', 'gone.example'), undef, 'notgone.example is not under gone.example';
is Hearth::Domains::Source::under_any('WWW.Gone.Example.', 'gone.example'), 'gone.example', 'case and a trailing dot';
is Hearth::Domains::Source::is_removed($web->(), 'a.b.gone.example'), 'gone.example', 'is_removed: the tombstone it falls under';
{   # the base domain is never a tombstone, whatever the table says
    my @keep = @$ROWS;
    @$ROWS = ({ domain => 'example.com', state => 'removed', serves => [] });
    is_deeply [ Hearth::Domains::Source::gone($web->()) ], [], 'the base domain is never gone';
    @$ROWS = @keep;
}

# ---- restore: everything back --------------------------------------------------------------------------------------------------
@$ROWS = ({ domain => 'gone.example', state => 'active', serves => [qw(mail dns)] });
my $back = $look->();
is_deeply $back->{sites}, $before->{sites}, 'restore: the sites back';
is_deeply $back->{zones}, $before->{zones}, '... the zones';
is_deeply $back->{recs}, $before->{recs}, '... every record';
is_deeply $back->{cert_names}, $before->{cert_names}, '... the certificate names';
is_deeply $back->{probes}, $before->{probes}, '... the probes';
@f = $web->()->follow_domains;
like "@f", qr/the sites' names changed/, 'the web node follows the restore';
ok -f "$d/nginx/sites-available/hearth-gonesite.conf", '... the nginx site back';
like slurp("$d/nginx/sites-available/hearth-mixed.conf"), qr/shop\.gone\.example/, '... the mixed site whole again';
ok $quiet->($back), 'restore: the doctor quiet';
@$ROWS = ();      # no row at all: the config alone, as before the table
is_deeply $look->()->{sites}, $before->{sites}, 'no row: the config alone';

# ---- the database does not answer: the last list stays ------------------------------------------------------------------------
{
    package FakeDbh;
    sub new ($c, @rows) { bless { rows => \@rows }, $c }
    sub selectrow_array ($s, @) { return (2) }
    sub selectall_arrayref ($s, @) { return [ map { +{ domain => $_->{domain}, state => $_->{state}, delegate => 'suite', serves => '["mail","dns"]' } } @{ $s->{rows} } ] }
}
my $fail = 0;
my $connect = sub ($c) { die "could not connect to server: Connection refused\n" if $fail; FakeDbh->new({ domain => 'gone.example', state => 'removed' }) };
my $mk = sub { my $m = Hearth::Web->new(cli => $cli->(), name => 'web', config => $cfg, fcfg => $cfg->feature('web'), runner => $runner); $m->{connect} = $connect; $m };
my $wm = $mk->();
is_deeply [ Hearth::Domains::Source::gone($wm) ], ['gone.example'], 'read from the database: gone.example';
$fail = 1;
$wm->{_domains_source}{at} = 0;           # the memo expired
is_deeply [ Hearth::Domains::Source::gone($wm) ], ['gone.example'], 'the database fails: the module keeps its last list';
is_deeply [ Hearth::Domains::Source::gone($mk->()) ], ['gone.example'], '... a new module of the same process too (the process\'s last list)';
ok !(grep { $_ eq 'gonesite' } map { $_->{name} } @{ ($mk->()->sites)[0] }), '... so the removed site does not come back because one query failed';
{
    local @Hearth::Domains::Source::LAST = ();
    spew_atomic("$d/domains-source.json", JSON::PP->new->encode({ rows => [ { domain => 'gone.example', state => 'removed', serves => [] } ] }));
    is_deeply [ Hearth::Domains::Source::gone($mk->()) ], ['gone.example'], 'a fresh process: the list on disk (written by root when it changes)';
}
$fail = 0;
$wm->{_domains_source}{at} = 0;
is_deeply [ Hearth::Domains::Source::gone($wm) ], ['gone.example'], 'the database back: read again';

done_testing;
