package Hearth::Domains::Source;
use v5.36;
use JSON::PP ();
use Hearth::Util qw(slurp spew_atomic);

# The domains table as the other features read it (docs/domains.md "The table is the source"): the realm's domain list
# is the config (features.mail.domains, features.dns.zones) PLUS the rows of identity.domains (schema identity 021/022).
# A row says what the realm does for its domain in `serves`: 'mail' (a mail domain: Postfix takes it, a DKIM key, MX,
# SPF, DMARC), 'dns' (a zone the realm's nameservers serve), 'names' (mail.<domain> at the edges in that zone). Which
# states count:
#
#   mail     added, glue-pending, active          (removing: mail to it is refused from the moment the removal starts)
#   dns      added, glue-pending, active, removing (the zone is served until the registrar no longer sends the world here)
#   certs    the dns and mail lists without the removing ones (a removed domain leaves its bundle at the next renewal)
#
# A removal is a TOMBSTONE (identity 023; docs/domains.md "Removing"): a row in 'removing' or 'removed' SUBTRACTS its domain
# from the lists the config makes too -- a domain features.mail.domains or features.dns.zones still names is no mail
# domain while it is removing or removed, and no zone once it is removed -- so a config domain can be removed without a
# config edit on every node, and `hearth domains import` never brings it back:
#
#   out_of_mail   removing, removed      subtracted from the mail domains (config and table): mail to it is refused
#   out_of_dns    removed                subtracted from the zones (config and table): the zone is dropped
#   not_in_bundle every row that is not active and delegated to the realm (added, glue-pending, removing, removed, or
#                 handed back to the registrar): a domain Let's Encrypt cannot validate through the realm's nameservers
#                 is never put into a certificate bundle -- one such name would fail the whole bundle's order
#
# The base domain is never a row the readers take (its own config makes it everything). Rows that serve nothing --
# stage 1's, before `hearth domains import` runs again -- are taken by nobody, so turning the table on changes nothing.
#
#   my @rows = Hearth::Domains::Source::for_module($mod);   # a feature module: its config, its {connect} (tests), its
#                                                           # {domains_rows} (tests: the rows outright); memo on the module
#   my @rows = Hearth::Domains::Source::rows(cfg => $cfg, dbh => $dbh | sub { $dbh }, cache_file => $f)
#   mail(@rows)  dns(@rows)  names(@rows)  removing(@rows)  certs(@rows)   the domain names of each list, sorted
#
# The database may not answer (a restart of the leader, a node cut off): the last list read is kept on disk
# (/var/lib/hearth/domains-source.json, written by root when it changes) and used then -- a mail node must never drop a
# domain from Postfix's list because one query failed. No database block, or no table yet: no rows, the config alone.

use constant MAIL_STATES => qw(added glue-pending active);
use constant DNS_STATES  => qw(added glue-pending active removing);
use constant MEMO_SECONDS => 20;

# the last rows this process read from the database, and whether the last read answered: a process that cannot write the
# cache file (a daemon not running as root) keeps its own last list when a query fails, never none
our @LAST;
our $LAST_OK = 1;

sub cache_file () { return $ENV{HEARTH_DOMAINS_SOURCE} // '/var/lib/hearth/domains-source.json' }

# the rows from one handle: [ { domain, state, serves => [...] } ], the base domain left out; dies when the query fails,
# answers () when the table or its 022 columns are not there yet
sub rows_from_dbh ($dbh) {
    my ($ok) = $dbh->selectrow_array(q{SELECT count(*) FROM information_schema.columns WHERE table_schema = 'identity' AND table_name = 'domains' AND column_name IN ('serves', 'pending')});
    return () unless ($ok // 0) == 2;
    my $r = $dbh->selectall_arrayref(q{SELECT domain, state, delegate, array_to_json(serves)::text AS serves FROM identity.domains WHERE NOT base ORDER BY domain}, { Slice => {} });
    return map { +{ domain => lc $_->{domain}, state => $_->{state}, delegate => ($_->{delegate} // 'suite'), serves => (eval { JSON::PP->new->decode($_->{serves} // '[]') } // []) } } @$r;
}

sub _save ($file, @rows) {
    return unless defined $file && $> == 0;
    my $text = JSON::PP->new->canonical->encode({ rows => \@rows });
    my $old = -f $file ? eval { slurp($file) } // '' : '';
    return if $old eq $text;
    eval { (my $dir = $file) =~ s{/[^/]+$}{}; mkdir $dir unless -d $dir; spew_atomic($file, $text, 0644); 1 };
}
sub _load ($file) {
    return () unless defined $file && -f $file;
    my $j = eval { JSON::PP->new->decode(slurp($file)) };
    return ref $j eq 'HASH' && ref $j->{rows} eq 'ARRAY' ? @{ $j->{rows} } : ();
}

# rows(cfg => $cfg, dbh => $dbh|coderef [, cache_file => ...]): () without a database block or a password this process may read
sub rows (%o) {
    my $cfg = $o{cfg} // {};
    my $file = exists $o{cache_file} ? $o{cache_file} : cache_file();
    my $dbh = $o{dbh};
    unless ($dbh) {
        return () unless ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} };
        require Hearth::DB::Client;
        return () unless eval { Hearth::DB::Client::secret_readable($cfg) };
    }
    my @rows = eval {
        my $h = ref $dbh eq 'CODE' ? $dbh->() : $dbh;
        unless ($h) { require Hearth::DB::Client; $h = Hearth::DB::Client->connect($cfg) }
        my @r = rows_from_dbh($h);
        _save($file, @r);
        @r;
    };
    unless ($@) { @LAST = @rows; $LAST_OK = 1; return @rows }
    $LAST_OK = 0;
    my @kept = _load($file);    # the database did not answer: the last list read (on disk, else this process's own)
    return @kept ? @kept : @LAST;
}

# a feature module's rows, remembered on the module for a few seconds (a module object lives for one run or one request)
sub for_module ($mod) {
    return @{ $mod->{domains_rows} } if ref $mod->{domains_rows} eq 'ARRAY';
    my $m = $mod->{_domains_source};
    return @{ $m->{rows} } if $m && time - $m->{at} < MEMO_SECONDS;
    my $cfg = eval { $mod->config->load } // {};
    my @rows = rows(cfg => $cfg, ($mod->{connect} ? (dbh => sub { $mod->{connect}->($cfg) }) : ()));
    @rows = @{ $m->{rows} } if !$LAST_OK && $m && !@rows;     # the query failed and nothing was kept: this module's last list
    $mod->{_domains_source} = { at => time, rows => \@rows };
    return @rows;
}

sub _serves ($r, $what) { return (grep { $_ eq $what } @{ $r->{serves} // [] }) ? 1 : 0 }
sub _in ($state, @states) { return (grep { $_ eq ($state // '') } @states) ? 1 : 0 }
sub _names (@rows) { my %s; return sort grep { !$s{$_}++ } map { $_->{domain} } @rows }

sub mail     (@rows) { return _names(grep { _serves($_, 'mail') && _in($_->{state}, MAIL_STATES) } @rows) }
sub dns      (@rows) { return _names(grep { _serves($_, 'dns')  && _in($_->{state}, DNS_STATES) } @rows) }
sub names    (@rows) { return _names(grep { _serves($_, 'names') && _serves($_, 'dns') && _in($_->{state}, DNS_STATES) } @rows) }
sub removing (@rows) { return _names(grep { ($_->{state} // '') eq 'removing' } @rows) }
sub certs    (@rows) { return _names(grep { (_serves($_, 'dns') || _serves($_, 'mail')) && _in($_->{state}, MAIL_STATES) } @rows) }
sub removed  (@rows) { return _names(grep { ($_->{state} // '') eq 'removed' } @rows) }
# the tombstones (whatever the row serves: a removal is the administrator's word on the domain, config or not)
sub out_of_mail   (@rows) { return _names(grep { _in($_->{state}, qw(removing removed)) } @rows) }
sub out_of_dns    (@rows) { return removed(@rows) }
sub not_in_bundle (@rows) { return _names(grep { ($_->{state} // '') ne 'active' || ($_->{delegate} // 'suite') eq 'registrar' } @rows) }
# a list less the domains given, never the base domain: subtract([list], [out], $base)
sub subtract ($list, $out, $base = '') { my %o = map { lc($_) => 1 } @$out; delete $o{ lc $base }; return grep { !$o{ lc $_ } } @$list }

# ---- names under a tombstone (docs/domains.md "Removing": everything derived from a removed domain goes quiet) ----------------
# A removal is the administrator's word on a domain AND every name under it: the web sites of its names are not served, the
# records the features publish for them and the config's own records under it are left out of the zones, the certificate
# names under it asked for nobody, the blackbox probes of its sites stop -- quietly, with no doctor note saying a name is
# "under no zone" (the zone is gone on purpose). `hearth domains restore` brings every one of them back at the next run.
#
#   my @gone = Hearth::Domains::Source::gone($mod);              # the tombstoned domains (removing, removed), never the base domain
#   Hearth::Domains::Source::is_removed($mod, $name)              # the tombstoned domain $name is or is under, or undef
#   my @kept = Hearth::Domains::Source::keep_names($mod, @names)  # the names under no tombstone
#
# $mod is a feature module (for_module: its config's database block, the rows memoed on it for a few seconds; a failed query
# keeps the last list read -- on disk, in the process, on the module -- never none because one query failed).
sub under_any ($name, @domains) {
    return undef unless defined $name && length $name;
    my $n = lc $name; $n =~ s/\.$//;
    for my $dom (@domains) { my $x = lc $dom; return $x if $n eq $x || substr($n, -(length($x) + 1)) eq ".$x" }
    return undef;
}
sub gone ($mod) {
    my @rows = eval { for_module($mod) };
    my $bd = lc(eval { $mod->config->load->{base_domain} } // '');
    return grep { $_ ne $bd } out_of_mail(@rows);
}
sub is_removed ($mod, $name) { my @g = gone($mod); return @g ? under_any($name, @g) : undef }
sub keep_names ($mod, @names) { my @g = gone($mod); return @names unless @g; return grep { !defined under_any($_, @g) } @names }

1;
