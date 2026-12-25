package Hearth::BadIPs;
use v5.36;
use parent 'Hearth::Module';
use File::Path qw(make_path);
use POSIX qw(strftime);
use Hearth::Util qw(run_cmd slurp spew_atomic errmsg bool read_secret write_secret table);
use Hearth::Exporters ();

# Feature module `badips`: bad-ips -- the distributed ban list (attacks detected
# in the logs, the addresses dropped with nftables and shared between nodes
# through one database) -- on this node, driven by Hearth. The package is its
# own project (it is in the Hearth apt repo, next to hearthd):
# Hearth installs it, writes its role-mode configuration from the suite's
# config and the enabled features, gives it a login and a schema on the suite
# database, and gates its daemon like every other feature. Every Hearth node
# that points at the same suite database shares one ban list.
#
#   features:
#     badips:
#       enabled: true
#       role: block                # block:  detect, report, and drop listed addresses (default)
#                                  # watch:  block, but dry-run -- logs what it would drop
#                                  # report: detect and report to the shared list, never drop
#                                  # off:    installed and configured, switched off
#       interfaces: [eth0]         # block role: drop on these interfaces only (default: every interface)
#       never_block: [203.0.113.0/24]    # never banned -- besides the private and loopback ranges, the
#                                        # firewall feature's admin_nets and trusted_nets, fleet.nodes
#                                        # and the database host, which are never banned anyway
#       never_block_v6: [2001:db8::/32]
#
# Files under /usr/local/etc/badips.d/ (root:badips 0640): 94-role.conf (the
# name the fleet's orchestrator uses too, so hearth replaces its file on a node
# that had one), 95-hearth-never-block.conf, 96-hearth-db.conf (only when the
# role uses the list), 97-hearth-rules.conf (the rules for what this node runs: the nginx
# rules over every site's log, the login and api daemons' journals, the mail rules in
# Hearth's terms; none for a node with none of those). The package's own 10-80 files
# stay as shipped; the fleet orchestrator's 95-fleet.conf / 96-fleet-db.conf leftovers are removed
# (they would set the same keys twice, which bad-ips refuses). There is no
# /usr/local/etc/badips.conf: that file means standalone mode, and the role
# file -- written before the package is installed -- keeps its postinst from
# setting that up.

use constant HDR => "# Managed by hearth (badips feature) -- do not edit: change features.badips in\n# /etc/hearth/config.d/badips.yml and run `hearth apply`.\n";
use constant NEVER_V4 => [qw(127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 224.0.0.0/4 240.0.0.0/4 0.0.0.0/8)];
use constant NEVER_V6 => [qw(::1/128 fe80::/10 fc00::/7 ff00::/8 ::/128)];
use constant ROLES => { block => 1, watch => 1, report => 1, off => 1 };
use constant LEFTOVERS => [qw(95-fleet.conf 96-fleet-db.conf)];     # the fleet orchestrator's files: same keys, so they must go
use constant OLD_OURS  => [qw(94-hearth-role.conf)];                # hearthd 0.28.0 wrote the role under this name
sub _orchestrators ($text) { return ($text // '') =~ /^# Written by \S+ install-orchestrators\/badips-orchestrate\.sh/m ? 1 : 0 }   # the fleet's orchestrator

sub conf_dir    ($self) { return $self->{conf_dir} // $ENV{HEARTH_BADIPS_CONF_DIR} // '/usr/local/etc/badips.d' }
sub conf_main   ($self) { return $self->{conf_main} // $ENV{HEARTH_BADIPS_CONF_MAIN} // '/usr/local/etc/badips.conf' }
sub bin         ($self) { return $self->{bin} // $ENV{HEARTH_BADIPS_BIN} // '/usr/local/sbin/bad_ips' }
sub schema_file ($self) { return $self->{schema_file} // $ENV{HEARTH_BADIPS_SCHEMA} // '/usr/local/share/bad_ips/schema.sql' }
sub secrets_dir { return $ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets' }
sub password_file { return secrets_dir() . '/badips.password' }
sub runner      ($self) { return $self->{runner} // \&run_cmd }
sub is_root     ($self) { return $self->{is_root} // ($> == 0) }
sub unit        { return 'bad_ips.service' }
sub geo_unit    { return 'bad_ips-geo.timer' }
sub geo_dir     ($self) { return $self->{geo_dir} // $ENV{HEARTH_BADIPS_GEO_DIR} // '/var/lib/bad_ips/geo' }
sub now         ($self) { return $self->{now} ? $self->{now}->() : time }

sub init ($self, %o) { $self->{$_} = $o{$_} for grep { exists $o{$_} } qw(runner conf_dir conf_main bin schema_file db is_root counts hostname geo_dir connect now) }

sub verbs ($self) {
    return (
        { name => 'status', args => '[--json]', summary => 'role, the daemon, the shared list', code => 'cmd_status', read => 1 },
        { name => 'test',   summary => 'bad_ips --test-config: what the daemon makes of its configuration', code => 'cmd_test', root => 1, read => 1 },
        { name => 'list',   args => '[...]', summary => 'the bans (bad_ips list)', code => 'cmd_list', root => 1, read => 1 },
        { name => 'ban',    args => '<address> [...]', summary => 'ban an address fleet-wide (bad_ips ban)', code => 'cmd_ban', root => 1 },
        { name => 'unban',  args => '<address> [--hours N] [--reason TEXT]', summary => 'lift a ban fleet-wide and exempt the address for a while (bad_ips unban)', code => 'cmd_unban', root => 1 },
        { name => 'why',    args => '<address>', summary => 'why an address is banned (bad_ips why)', code => 'cmd_why', root => 1, read => 1 },
        { name => 'exempt', args => '[--json]', summary => 'the exemptions still running: addresses and networks no node bans, whoever reports them', code => 'cmd_exempt', root => 1, read => 1 },
        { name => 'exempt', args => 'add <address|network> [--hours N|--days N] [--reason TEXT]', summary => 'exempt an address or a whole network for a while (24 h unless said); a ban already in force: unban', code => 'cmd_exempt', root => 1 },
        { name => 'exempt', args => 'remove <address|network>', summary => 'end its exemptions now', code => 'cmd_exempt', root => 1 },
    );
}

# the block role looks every banned address up (country, network owner) in DB-IP Lite data that
# bad_ips-geo.timer fetches monthly: the timer is gated with the daemon on that role only
sub units ($self) { return $self->role eq 'block' ? (geo_unit()) : () }

# when the data was last fetched (the UPDATED file's first line), or undef
sub geo_state ($self) {
    my $f = $self->geo_dir . '/UPDATED';
    return undef unless -f $f;
    my ($line) = split /\n/, slurp($f);
    return { updated => $line // '?' };
}

# ---- config -----------------------------------------------------------------------------

sub _list ($v) { return ref $v eq 'ARRAY' ? @$v : (defined $v && length $v) ? ($v) : () }
sub role       ($self) { return lc($self->fcfg->{role} // 'block') }
sub interfaces ($self) { return _list($self->fcfg->{interfaces}) }
sub uses_list  ($self) { return $self->role ne 'off' }
sub hostname   ($self) { return $self->{hostname} // eval { $self->cli->node->hostname } // 'this node' }

sub db_module ($self) { return $self->{db} // $self->cli->module('db') }
sub firewall  ($self) {
    my $cli = $self->cli or return undef;
    return undef unless eval { $cli->config->is_enabled('firewall') };
    return eval { $cli->module('firewall') };
}
sub web_enabled ($self) { return $self->is_on('web') }

sub _valid_net ($n) {
    return 0 unless defined $n && length $n;
    if ($n =~ /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/) { return 0 if grep { $_ > 255 } $1, $2, $3, $4; return !defined $5 || $5 <= 32 }
    return 0 unless $n =~ /:/ && $n =~ /^[0-9a-f:]+(?:\/(\d{1,3}))?$/i;
    my $bits = $1;
    return (!defined $bits || $bits <= 128) ? 1 : 0;
}
sub _uniq (@l) { my %s; return grep { !$s{$_}++ } @l }

# what is never banned: the private and loopback ranges, the firewall feature's own
# networks, every fleet node, the database host, and what the config adds
sub never_block_v4 ($self) {
    my @n = @{ +NEVER_V4 };
    if (my $fw = $self->firewall) { push @n, grep { !/:/ } ($fw->admin_nets, $fw->trusted_nets) }
    my $cfg = eval { $self->config->load } // {};
    my $fleet = ref $cfg->{fleet} eq 'HASH' ? $cfg->{fleet}{nodes} : undef;
    push @n, grep { /^\d+\.\d+\.\d+\.\d+$/ } (ref $fleet eq 'ARRAY' ? @$fleet : defined $fleet ? ($fleet) : ());
    my $dbh = ref $cfg->{database} eq 'HASH' ? $cfg->{database}{host} : undef;
    push @n, $dbh if defined $dbh && $dbh =~ /^\d+\.\d+\.\d+\.\d+$/;
    push @n, grep { !/:/ } _list($self->fcfg->{never_block});
    return _uniq(map { lc } @n);
}
sub never_block_v6 ($self) {
    my @n = @{ +NEVER_V6 };
    if (my $fw = $self->firewall) { push @n, grep { /:/ } ($fw->admin_nets, $fw->trusted_nets) }
    push @n, grep { /:/ } _list($self->fcfg->{never_block}), _list($self->fcfg->{never_block_v6});
    return _uniq(map { lc } @n);
}

# ---- the files ---------------------------------------------------------------------------

sub role_file  ($self) { return $self->conf_dir . '/94-role.conf' }
sub never_file ($self) { return $self->conf_dir . '/95-hearth-never-block.conf' }
sub db_file    ($self) { return $self->conf_dir . '/96-hearth-db.conf' }
sub rules_file ($self) { return $self->conf_dir . '/97-hearth-rules.conf' }

sub role_text ($self, $role = undef) {
    $role //= $self->role;
    my %line = (block  => "role = block\ndry_run = 0\n", watch => "role = block\ndry_run = 1\n",
                report => "role = report\n", off => "role = off\n");
    my %why  = (block  => 'detects attacks in the logs, reports them to the shared list, drops every listed address',
                watch  => 'WATCH: detects and reports, drops nothing (dry run)',
                report => 'detects and reports to the shared list; never drops',
                off    => 'installed and configured, switched off');
    my @if = $self->interfaces;
    # metrics_dir: where bad-ips drops badips.prom for node_exporter's textfile collector every
    # metrics_interval seconds (docs/metrics-exposed.md); empty, it writes none
    my $metrics = Hearth::Exporters::on($self) ? 'metrics_dir = ' . Hearth::Exporters::textfile_dir() . "\nmetrics_interval = " . $self->metrics_interval . "\n" : "metrics_dir =\n";
    return HDR . "# $why{$role}.\n[global]\n" . $line{$role}
         . (($role eq 'block' || $role eq 'watch') ? 'block_interfaces = ' . join(', ', @if) . "\n" : '')
         . $metrics;
}
sub metrics_interval ($self) { return $self->fcfg->{metrics_interval} // 30 }

# bad-ips (user badips) must be able to write badips.prom there: the directory is root:badips 0775 -- made
# when the node exporter's package has not brought it yet (dpkg leaves an existing directory's mode alone)
sub ensure_textfile_dir ($self) {
    return () unless Hearth::Exporters::on($self);
    my $gid = (getgrnam('badips'))[2] // return ();            # before the package: nothing to grant yet
    my $dir = Hearth::Exporters::textfile_dir();
    my @st = stat $dir;
    return () if @st && $st[5] == $gid && ($st[2] & 0775) == 0775;
    unless ($self->dry_run) { make_path($dir) unless -d $dir; chown 0, $gid, $dir if $> == 0; chmod 0775, $dir }
    return ("$dir writable by group badips (bad-ips writes badips.prom there)");
}
sub never_text ($self) {
    return HDR . "# Addresses that are never banned: the private and loopback ranges, the firewall\n# feature's networks, the fleet, the database host, features.badips.never_block.\n[global]\n"
         . 'never_block_cidrs = ' . join(',', $self->never_block_v4) . "\n"
         . 'never_block_cidrs_v6 = ' . join(',', $self->never_block_v6) . "\n";
}
sub db_text ($self, $pw) {
    require Hearth::DB::Client;
    my $s = Hearth::DB::Client::settings($self->config->load);
    return HDR . "# The shared ban list: the suite database, schema badips, as the badips login.\n[global]\n"
         . "db_host = $s->{host}\ndb_port = $s->{port}\ndb_name = $s->{name}\ndb_user = badips\ndb_password = $pw\ndb_schema = badips\ndb_ssl_mode = prefer\n";
}
# ---- the rules -------------------------------------------------------------------------------
# What this node's own logs can show, as [rule:*] sections for bad-ips's role mode (docs/badips.md, "Where
# to run it"). The package's 60-rules.conf has the ssh rules, and the mail rules in its own words; a section
# here with a shipped rule's name replaces that rule whole (the file's own convention). Every pattern pins the
# client address to a fixed place in the line -- the last word of a Hearth daemon's line, the bracketed address
# Postfix writes, the last rip= Dovecot writes, the first field of nginx's log -- so nothing a client types (an
# email address, a user name, a URL) can plant one.

use constant IP => '(?<ip>[0-9A-Fa-f.:]+)';
# a Hearth daemon's journal line: Mojolicious' own prefix ([time] [pid] [level]), the words the daemon wrote, the
# client address as the last word after "from"; what the client typed is one word (Hearth::Util::one_line)
use constant DAEMON_PREFIX => '^(?:\[[^\]]*\] ){0,3}';
my %DAEMON_LINE = (throttled => 'sign-in throttled for \S+', failed => 'sign-in failed for \S+', refused => 'token refused', webdav => 'webdav sign-in failed for \S+');
sub daemon_match ($kind) { return DAEMON_PREFIX . $DAEMON_LINE{$kind} . ' from ' . IP . '$' }

sub is_on ($self, $feature) { my $cli = $self->cli or return 0; return eval { $cli->config->is_enabled($feature) } ? 1 : 0 }

# one [rule:NAME] section in the shipped file's layout, a comment line before it saying what it catches
sub _rule (%r) {
    return "# $r{why}\n[rule:$r{name}]\n"
         . (defined $r{journal} ? "journal = $r{journal}\n" : "source  = $r{source}\nformat  = $r{format}\n")
         . "match   = $r{match}\ncount   = $r{count}\nwindow  = $r{window}\nban     = $r{ban}\nservice = $r{service}\n";
}

sub rules_text ($self) {
    my @parts = grep { length } ($self->web_rules, $self->login_rules, $self->api_rules, $self->webdav_rules, $self->mail_rules);
    return '' unless @parts;
    return HDR . "# What this node's logs can show, for bad-ips's role mode (docs/badips.md, \"Where to run it\"); a\n# section with a shipped rule's name (60-rules.conf) replaces that rule whole.\n\n" . join("\n", @parts);
}

# the web feature: the shipped nginx rules over every site's log this node writes -- the probe over all of them
# (and nginx's own access.log), the "not found" flood over the default server's log alone: that is the catch-all
# for names that are no site's (the landing, unless configured otherwise), and nothing a visitor of a real site does
# lands there
sub web_rules ($self) {
    return '' unless $self->is_on('web');
    my $web = eval { $self->cli->module('web') } or return '';
    my @logs = eval { $web->site_logs };
    @logs = ({ name => 'landing', log => $web->access_log('landing'), default => 1 }) unless @logs;   # the site list failed: the landing at least
    my @probe = ('/var/log/nginx/access.log', map { $_->{log} } sort { $a->{name} cmp $b->{name} } @logs);
    my ($catchall) = grep { $_->{default} } @logs;
    my $nginx = '^' . IP . ' \S+ \S+ \[[^\]]+\] ';
    return _rule(name => 'nginx-probe', why => "bots probing for files no visitor asks for (the shipped rule, over every site's log here)",
                 source => join(', ', @probe), format => 'nginx',
                 match => $nginx . '"[A-Z]+ /(?:[A-Za-z0-9_.-]+/)?(?:\.env|\.git/|wp-login\.php|xmlrpc\.php|(?i:phpmyadmin)|cgi-bin/|vendor/phpunit|\.aws/|actuator|boaform|HNAP1)',
                 count => 3, window => 600, ban => 604800, service => 'http')
         . ($catchall ? "\n" . _rule(name => 'nginx-catchall-flood', why => "\"not found\" floods in the default server's log ($catchall->{name}), where names that are no site's land",
                                     source => $catchall->{log}, format => 'nginx', match => $nginx . '"[^"]*" 404(?=\s)', count => 50, window => 600, ban => 86400, service => 'http')
                      : '');
}

# the login feature: its daemon writes one journal line per refused sign-in (Hearth::Login::App; docs/login.md,
# "Brute force"). A throttled line means the login's own throttle has already seen max_failures (ten) for that
# address or from that client, so one is enough; plain failures are counted slower than the throttle, which stays
# the first line of defence. The api feature's daemon writes the same lines (Hearth::API::Auth), and one more for
# a credential sent with a call that opened nothing: an unknown, expired or revoked token, or a guess (Hearth::API::App).
sub login_rules ($self) { return $self->is_on('login') ? $self->_signin_rules('hearth-login', 'login') : '' }
sub api_rules ($self) {
    return '' unless $self->is_on('api');
    return $self->_signin_rules('hearth-api', 'api') . "\n"
         . _rule(name => 'hearth-api-token-refused', why => 'tokens the API refused: unknown, expired, revoked or guessed (hearth-api.service)',
                 journal => 'hearth-api.service', match => daemon_match('refused'), count => 30, window => 600, ban => 3600, service => 'api');
}
# the webdav feature: its daemon checks HTTP Basic itself (a password at the login service, or a personal API token) and
# writes `webdav sign-in failed for <addr> from <client>` for every request whose credential opened no account
# (Hearth::WebDAV::App; docs/webdav.md "Who is asking") -- the login's throttle still stands behind a password, so the
# count here is the slower line, like the login's own
sub webdav_rules ($self) {
    return '' unless $self->is_on('webdav');
    return _rule(name => 'hearth-webdav-failed', why => 'failed WebDAV sign-ins: a wrong password or a token that is none (hearth-webdav.service)',
                 journal => 'hearth-webdav.service', match => daemon_match('webdav'), count => 20, window => 600, ban => 3600, service => 'webdav');
}
sub _signin_rules ($self, $daemon, $service) {
    return _rule(name => "$daemon-throttled", why => "sign-ins the ${service}'s own throttle refused: ten failures already for that address or from that client ($daemon.service)",
                 journal => "$daemon.service", match => daemon_match('throttled'), count => 1, window => 900, ban => 3600, service => $service)
         . "\n"
         . _rule(name => "$daemon-failed", why => "failed sign-ins at the ${service}, counted slower than its throttle, which stays the first line ($daemon.service)",
                 journal => "$daemon.service", match => daemon_match('failed'), count => 20, window => 600, ban => 3600, service => $service);
}

# the mail feature: the shipped Postfix and Dovecot rules in Hearth's terms. Hearth names its Postfix listeners
# (postfix/submission, postfix/edge, postfix/edge-submission: Hearth::Mail::master_services) and the shipped rules
# know only postfix/smtpd, postfix/submission/smtpd and postfix/smtps/smtpd, so the internet-facing listeners of a
# mail pool would never count. Read from /var/log/mail.log where rsyslog writes it (Ubuntu's default; RFC 3339
# stamps), else from the two units' journals, where the pattern sees the bare message.
sub mail_rules ($self) {
    return '' unless $self->is_on('mail');
    require Hearth::Mail;
    my $log = Hearth::Mail::mail_log();
    my $file = -f $log ? 1 : 0;
    my %pf = $file ? (source => $log, format => 'rfc3339') : (journal => 'postfix.service');
    my %dc = $file ? (source => $log, format => 'rfc3339') : (journal => 'dovecot.service');
    my $smtpd   = $file ? '^\S+ \S+ postfix/(?:[A-Za-z0-9_-]+/)?smtpd\[\d+\]: ' : '^';
    my $dovecot = $file ? '^\S+ \S+ dovecot: ' : '^';
    my $client  = '[^\s\[\]]+\[' . IP . '\]';
    my $auth    = $smtpd . 'warning: ' . $client . ': SASL \S+ authentication failed';
    my $where   = $file ? $log : 'the journal';
    return join "\n",
        _rule(name => 'postfix-auth', why => "failed SMTP logins on every Postfix listener Hearth names ($where)", %pf, match => $auth, count => 5, window => 600, ban => 3600, service => 'smtp'),
        _rule(name => 'postfix-auth-slow', why => 'the same over a day, for patient guessers', %pf, match => $auth, count => 10, window => 86400, ban => 86400, service => 'smtp'),
        _rule(name => 'postfix-abuse', why => 'SMTP abuse: non-SMTP traffic, pipelining before the greeting, open-relay attempts', %pf,
              match => $smtpd . '(?:improper command pipelining after \S+ from ' . $client . ':|warning: non-SMTP command from ' . $client . ':|NOQUEUE: reject: RCPT from ' . $client . ': 554 5\.7\.1 <[^>]*>: Relay access denied;)',
              count => 3, window => 600, ban => 86400, service => 'smtp'),
        _rule(name => 'dovecot-auth', why => 'failed IMAP/POP3 logins, a line weighted by its attempts; the address is the last rip=, which Dovecot writes', %dc,
              match => $dovecot . '(?:imap|pop3|submission|managesieve)-login: [^(]*\(auth failed, (?<n>\d+) attempts? in \d+ secs?\).*, rip=' . IP . ', lip=',
              count => 5, window => 600, ban => 3600, service => 'imap');
}

sub _ours ($text) { return ($text // '') =~ /^# Managed by hearth \(badips feature\)/m ? 1 : 0 }

# write a file when it differs (empty text = must not exist); root:badips 0640 once the group exists
sub _put ($self, $path, $text) {
    my $have = -f $path ? slurp($path) : undef;
    if ($text eq '') {
        return () unless defined $have;
        return ("would remove $path") if $self->dry_run;
        unlink $path or die "cannot remove $path: $!\n";
        return ("removed $path");
    }
    return () if defined $have && $have eq $text;
    return ((defined $have ? 'would update ' : 'would write ') . $path) if $self->dry_run;
    make_path($self->conf_dir) unless -d $self->conf_dir;
    my $gid = (getgrnam('badips'))[2];
    spew_atomic($path, $text, defined $gid ? 0640 : 0644);
    chown 0, $gid, $path if defined $gid && $> == 0;
    $self->{conf_changed} = 1;
    return ((defined $have ? 'updated ' : 'wrote ') . $path);
}

# ---- hooks --------------------------------------------------------------------------------

sub firewall_ports ($self) { return () }      # it opens nothing; it only drops

# a role file that is neither hearth's nor the fleet orchestrator's is somebody's: not touched
sub _role_file_ok ($self) {
    my $rf = $self->role_file;
    return 1 unless -f $rf;
    my $t = slurp($rf);
    return 1 if _ours($t) || _orchestrators($t);
    die "badips: $rf exists and is not hearth's (nor the fleet orchestrator's): look at it, then remove it\n";
}
# the fleet orchestrator's leftovers set the same keys (never_block_cidrs, db_*) and bad-ips
# refuses two files for one key; hearthd 0.28.0's own role file name is retired the same way
sub retire_leftovers ($self) {
    my @c;
    for my $name (@{ +LEFTOVERS }, @{ +OLD_OURS }) {
        my $p = $self->conf_dir . "/$name";
        next unless -f $p;
        my $t = slurp($p);
        next unless _orchestrators($t) || _ours($t);
        if ($self->dry_run) { push @c, "would remove $p"; next }
        unlink $p or die "cannot remove $p: $!\n";
        $self->{conf_changed} = 1;
        push @c, "removed " . (_ours($t) ? "hearth's old $p" : "the fleet orchestrator's leftover $p");
    }
    return @c;
}

# before the package: the role file, so the postinst sees role mode and sets up no standalone badips.conf
sub pre_install ($self, @missing) {
    return () unless grep { $_ eq 'bad-ips' } @missing;
    $self->_role_file_ok;
    my @c = $self->_put($self->role_file, $self->role_text);
    return @c ? ('wrote the role before the package (role mode: the postinst sets up no standalone badips.conf)') : ();
}

sub prepare ($self) {
    my @changed;
    my $cfg = $self->config->load;
    $self->_role_file_ok;
    push @changed, $self->retire_leftovers;
    my $pw;
    if ($self->uses_list) {
        die "badips: no database configured yet (hearth enable db provisions one)\n" unless ref $cfg->{database} eq 'HASH' && %{ $cfg->{database} };
        my $pwf = password_file();
        my $new_pw;
        if (-f $pwf) { $pw = read_secret($pwf) }
        else { $pw = _random(32); write_secret($pwf, $pw) unless $self->dry_run; push @changed, "wrote $pwf"; $new_pw = 1 }
        # the badips role and schema, on the suite's database wherever it is (Hearth::DB, "for other modules";
        # docs/db.md "Roles of the features on a shared database"): the role with this node's password -- the
        # same on every node that uses it, so a node without the superuser proves its file opens the role
        # rather than guessing --, the schema as the superuser when this node reaches one
        my $db = $self->db_module;
        push @changed, $db->ensure_role('badips', password => $pw, new => $new_pw, file => $pwf, sql => "ALTER ROLE badips SET search_path = badips;\n");
        my ($su, $why) = $db->superuser_access;
        if ($su) {
            require Hearth::DB::Client;
            my $s = Hearth::DB::Client::settings($cfg);
            my $has = $db->superuser_value("SELECT count(*) FROM information_schema.tables WHERE table_schema = 'badips' AND table_name = 'jailed_ips'", $s->{name});
            if (!$has) {
                my $file = $self->schema_file;
                die "badips: the bad-ips schema file $file is missing (is bad-ips installed?)\n" unless -f $file;
                $db->superuser_sql("CREATE SCHEMA IF NOT EXISTS badips AUTHORIZATION badips;\nSET ROLE badips;\nSET search_path TO badips;\n" . slurp($file), $s->{name}) unless $self->dry_run;
                push @changed, 'created the badips schema in the suite database' . ($su->{via} eq 'remote' ? " on $su->{host}" : '');
            }
        }
        else { push @changed, "remote database: the badips schema must exist already (the node that made the badips role made it); not checked from here: $why" }
    }
    push @changed, $self->_put($self->role_file, $self->role_text);
    push @changed, $self->ensure_textfile_dir;
    push @changed, $self->_put($self->never_file, $self->never_text);
    push @changed, $self->_put($self->db_file, $self->uses_list ? $self->db_text($pw) : '');
    push @changed, $self->_put($self->rules_file, $self->rules_text);
    if (-f $self->conf_main) {
        die 'badips: ' . $self->conf_main . " exists: that is standalone mode and it would shadow the role; remove it (hearth keeps everything in " . $self->conf_dir . ")\n";
    }
    if (!$self->dry_run && -x $self->bin) {
        my ($rc, $out, $err) = $self->test_config;
        die "badips: bad_ips --test-config refuses the configuration:\n" . _problems($err, $out) . "\n" if $rc != 0;
    }
    return @changed;
}
# the errors (stderr) first, then what it understood, at most a dozen lines
sub _problems ($err, $out) { my @l = grep { /\S/ } (split(/\n/, $err // ''), split(/\n/, $out // '')); return join("\n", map { "  $_" } @l[0 .. ($#l < 11 ? $#l : 11)]) }
# the one line that says what is wrong: bad-ips prints its summary first (role, database, notes) and the ERROR
# lines after it, so the first line is not the problem -- the first ERROR line is, when there is one
sub _first_error ($err, $out) { my @l = grep { /\S/ } (split(/\n/, $err // ''), split(/\n/, $out // '')); my ($e) = grep { /^\s*ERROR\b/i } @l; return $e // $l[0] // '?' }

# the daemon reads its files at start: a changed configuration restarts it (when it runs)
sub reconcile ($self) {
    my @changed;
    if ($self->{conf_changed} && $self->_active) {
        $self->runner->('systemctl', '--no-ask-password', 'restart', '--', unit()) unless $self->dry_run;
        push @changed, 'restarted bad_ips';
    }
    # the geo timer is gated with the feature on the block role (units); on any other role it is
    # not hearth's unit any more, so one the package's postinst (or an earlier block role) left running stops
    if ($self->role ne 'block' && $self->_unit_active(geo_unit())) {
        $self->runner->('systemctl', '--no-ask-password', 'disable', '--now', '--', geo_unit()) unless $self->dry_run;
        push @changed, 'stopped ' . geo_unit() . ' (only the block role looks addresses up)';
    }
    return @changed;
}

# the feature off: the daemon is stopped by apply; the role file says so and the login goes
# forget: hearth's files go (the package's own are the package's); the ban list is the fleet's
sub forget ($self) {
    my @changed;
    for my $p ($self->role_file, $self->never_file, $self->db_file, $self->rules_file) {
        next unless -f $p && _ours(slurp($p));
        if ($self->dry_run) { push @changed, "would remove $p"; next }
        unlink $p or die "cannot remove $p: $!\n";
        push @changed, "removed $p";
    }
    return @changed;
}

sub data ($self) {
    return ((-f password_file() ? { what => "the badips role's password (this node's copy)", path => password_file() } : ()),
            { what => 'the shared ban list (schema badips) and the badips role -- every node that runs badips uses them', db => 1 });
}

sub disabled ($self) {
    my @changed;
    my $rf = $self->role_file;
    return () unless -f $rf && _ours(slurp($rf));
    push @changed, $self->_put($rf, $self->role_text('off'));
    push @changed, $self->_put($self->db_file, '');
    return @changed;
}

# ---- state --------------------------------------------------------------------------------

sub _active ($self) { return $self->_unit_active(unit()) }
sub _unit_active ($self, $u) { my ($rc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', $u); return $rc == 0 ? 1 : 0 }
sub table_loaded ($self) { my ($rc) = $self->runner->('nft', 'list', 'table', 'inet', 'badips'); return $rc == 0 ? 1 : 0 }
sub test_config ($self) {
    return (1, '', 'bad_ips is not installed') unless -x $self->bin;
    my ($rc, $out, $err) = $self->runner->($self->bin, '--test-config');
    return ($rc, $out // '', $err // '');
}

# bans on the shared list: [active, from this node] -- as the badips login (root reads the secret)
sub counts ($self) {
    return $self->{counts}->() if $self->{counts};
    my $pwf = password_file();
    return undef unless -r $pwf;
    require Hearth::DB::Client; require DBI;
    my $s = Hearth::DB::Client::settings($self->config->load);
    my $host = $self->hostname;
    my $dbh = eval { DBI->connect(Hearth::DB::Client::dsn($s), 'badips', read_secret($pwf), { RaiseError => 1, PrintError => 0, AutoCommit => 1, AutoInactiveDestroy => 1 }) } or return undef;
    my $r = eval { $dbh->selectrow_arrayref(
        'SELECT count(*), count(*) FILTER (WHERE originating_server = ?) FROM badips.jailed_ips WHERE expires_at > extract(epoch FROM now())', undef, $host) };
    $dbh->disconnect;
    return $r;
}

sub check ($self) {
    my (@problems, @notes);
    push @problems, "role '" . $self->role . "' is not one of block, watch, report, off" unless ROLES->{ $self->role };
    push @problems, "interfaces: '$_' is not an interface name" for grep { !/^[A-Za-z0-9_.-]{1,15}$/ } $self->interfaces;
    push @problems, "never_block: '$_' is not a network" for grep { !_valid_net($_) } _list($self->fcfg->{never_block}), _list($self->fcfg->{never_block_v6});
    push @problems, "metrics_interval must be 5-3600 seconds (got '" . $self->metrics_interval . "')" unless $self->metrics_interval =~ /^\d+$/ && $self->metrics_interval >= 5 && $self->metrics_interval <= 3600;
    return { problems => \@problems, notes => \@notes } if @problems || !$self->is_root;
    if ($self->uses_list && (my $dbm = eval { $self->db_module })) { push @problems, $dbm->role_doctor('badips', file => password_file()) }   # a database elsewhere: does the role open it?
    push @problems, $self->conf_main . ' exists: standalone mode would shadow the role (remove it)' if -f $self->conf_main;
    my ($rc, $out, $err) = $self->test_config;
    push @problems, 'bad_ips --test-config refuses the configuration: ' . _first_error($err, $out) if $rc != 0;
    if (!@problems && ($self->role eq 'block' || $self->role eq 'watch') && $self->_active && !$self->table_loaded) {
        push @notes, 'no table inet badips yet (the daemon builds it once it has the list)';
    }
    push @notes, 'no country data yet (' . geo_unit() . ' fetches it; bans carry no country until then)' if !@problems && $self->role eq 'block' && !$self->geo_state;
    return { problems => \@problems, notes => \@notes };
}

sub status_text ($self) {
    my $r = $self->role;
    my $head = $r eq 'watch' ? 'watch (block, dry run)' : $r;
    return $head if $r eq 'off';
    return $head unless $self->is_root;            # the list needs the secret: root's business
    my $c = $self->counts;
    return "$head; shared list: " . (ref $c ? "$c->[0] active ban" . ($c->[0] == 1 ? '' : 's') . " ($c->[1] from here)" : 'not reachable');
}

# ---- verbs ---------------------------------------------------------------------------------

sub cmd_status ($self, @args) {
    my $o = @args ? $self->getopts(\@args, 'json') : {};
    die "usage: hearth badips status [--json]\n" if @args;
    my $root = $self->is_root;
    my ($rc) = $root ? $self->test_config : (undef);
    my $active = $root ? $self->_active : undef;
    my $table  = $root ? $self->table_loaded : undef;
    my $c = $root ? $self->counts : undef;
    if ($self->opt('json') || $o->{json}) {
        $self->json({ role => $self->role, interfaces => [ $self->interfaces ], never_block => [ $self->never_block_v4 ], never_block_v6 => [ $self->never_block_v6 ],
                      daemon => $active, table => $table, config_ok => (defined $rc ? ($rc == 0 ? 1 : 0) : undef),
                      bans => (ref $c ? { active => $c->[0] + 0, from_here => $c->[1] + 0 } : undef) });
        return 0;
    }
    $self->say('badips: role ' . $self->role . ($self->role eq 'watch' ? ' (block, dry run)' : '') . (($self->role eq 'block' || $self->role eq 'watch') && $self->interfaces ? ' on ' . join(', ', $self->interfaces) : ''));
    $self->say('  daemon:      ' . (defined $active ? ($active ? 'running' : 'not running') : 'needs root to tell'));
    $self->say('  config:      ' . (defined $rc ? ($rc == 0 ? 'accepted by bad_ips --test-config' : 'REFUSED (hearth badips test)') : 'needs root to tell'));
    $self->say('  table:       ' . ($table ? 'inet badips loaded' : 'not loaded')) if $root && $self->role ne 'off' && $self->role ne 'report';
    $self->say('  shared list: ' . (ref $c ? "$c->[0] active ban" . ($c->[0] == 1 ? '' : 's') . ", $c->[1] reported from here" : ($root ? 'not reachable' : 'needs root to read'))) if $self->uses_list;
    if ($self->role eq 'block') {
        my $g = $self->geo_state;
        $self->say('  country data: ' . ($g ? "fetched $g->{updated} (DB-IP Lite, CC BY 4.0)" : 'not fetched yet (' . geo_unit() . ')'));
    }
    $self->say('  never block: ' . join(', ', $self->never_block_v4));
    $self->say('  never (v6):  ' . join(', ', $self->never_block_v6));
    return (defined $rc && $rc != 0) ? 1 : 0;
}

# ---- exemptions: "do not ban this, whoever reports it, until ..." in the shared list -----------------
# bad_ips unban writes one when it lifts a ban; these verbs manage them on their own (a network
# can be exempted before anything happens to it). Every node's daemon re-reads them each minute.

sub exempt_dbh ($self) {
    return $self->{connect}->() if $self->{connect};
    my $pwf = password_file();
    die "the shared list needs $pwf (root reads it)\n" unless -r $pwf;
    require Hearth::DB::Client; require DBI;
    my $s = Hearth::DB::Client::settings($self->config->load);
    return DBI->connect(Hearth::DB::Client::dsn($s), 'badips', read_secret($pwf), { RaiseError => 1, PrintError => 0, AutoCommit => 1, AutoInactiveDestroy => 1 });
}
sub _by { return $ENV{SUDO_USER} || (getpwuid($<))[0] || "uid $<" }     # what bad_ips itself records
sub _when ($t) { return strftime('%Y-%m-%d %H:%M', localtime $t) }
sub _left ($secs) {
    return 'ended' if $secs <= 0;
    return int($secs / 86400) . ' d' if $secs >= 86400;
    return int($secs / 3600) . ' h' if $secs >= 3600;
    return int($secs / 60) . ' min';
}

sub cmd_exempt ($self, @args) {
    my $sub = (@args && $args[0] =~ /^(add|remove)$/) ? shift @args : 'list';
    my $usage = "usage: hearth badips exempt [--json] | exempt add <address|network> [--hours N|--days N] [--reason TEXT] | exempt remove <address|network>\n";
    my $now = $self->now;
    if ($sub eq 'list') {
        my $o = $self->getopts(\@args, 'json');
        die $usage if @args;
        my $dbh = eval { $self->exempt_dbh } or die 'badips: cannot reach the shared list: ' . errmsg($@) . "\n";
        my $rows = $dbh->selectall_arrayref('SELECT ip::text AS ip, until_at, reason, created_by, created_at FROM badips.exemptions WHERE until_at > ? ORDER BY until_at, ip', { Slice => {} }, $now);
        if ($self->opt('json') || $o->{json}) { $self->json([ map { { address => $_->{ip}, until => $_->{until_at} + 0, since => $_->{created_at} + 0, by => $_->{created_by}, reason => $_->{reason} } } @$rows ]); return 0 }
        unless (@$rows) { $self->say('no exemptions running'); return 0 }
        $self->say(table([ 'ADDRESS', 'UNTIL', 'LEFT', 'BY', 'REASON' ], map { [ $_->{ip}, _when($_->{until_at}), _left($_->{until_at} - $now), $_->{created_by} // '?', $_->{reason} // '' ] } @$rows));
        $self->say(scalar(@$rows) . ' exemption' . (@$rows == 1 ? '' : 's') . ' running');
        return 0;
    }
    if ($sub eq 'add') {
        my $o = $self->getopts(\@args, 'hours=i', 'days=i', 'reason=s');
        my $addr = shift @args;
        die $usage unless defined $addr && !@args;
        die "usage: hearth badips exempt add: '$addr' is not an address or a network (203.0.113.9, 203.0.113.0/24, 2001:db8::/32)\n" unless _valid_net($addr);
        die "usage: hearth badips exempt add: give --hours or --days, not both\n" if $o->{hours} && $o->{days};
        my $secs = $o->{days} ? $o->{days} * 86400 : ($o->{hours} // 24) * 3600;
        die "usage: hearth badips exempt add: --hours/--days must be at least 1\n" if $secs < 3600;
        my $until = $now + $secs;
        if ($self->dry_run) { $self->say("badips: would exempt $addr until " . _when($until)); return 0 }
        my $dbh = eval { $self->exempt_dbh } or die 'badips: cannot reach the shared list: ' . errmsg($@) . "\n";
        $dbh->do('INSERT INTO badips.exemptions (ip, until_at, reason, created_by, created_at) VALUES (?, ?, ?, ?, ?)', undef, $addr, $until, $o->{reason} // 'hearth badips exempt', _by(), $now);
        $self->say("$addr: exempt until " . _when($until) . ' -- every node stops banning it within a minute; a ban already in force: hearth badips unban ' . ($addr =~ m{/} ? '<address>' : $addr));
        return 0;
    }
    $self->getopts(\@args);
    my $addr = shift @args;
    die $usage unless defined $addr && !@args;
    die "usage: hearth badips exempt remove: '$addr' is not an address or a network\n" unless _valid_net($addr);
    if ($self->dry_run) { $self->say("badips: would end the exemptions of $addr"); return 0 }
    my $dbh = eval { $self->exempt_dbh } or die 'badips: cannot reach the shared list: ' . errmsg($@) . "\n";
    my $n = $dbh->do('UPDATE badips.exemptions SET until_at = ? WHERE ip = ? AND until_at > ?', undef, $now, $addr, $now);
    $n = 0 if !defined $n || $n eq '0E0';
    $self->say($n ? "$addr: ended $n exemption" . ($n == 1 ? '' : 's') . ' (kept for `why`; the nodes ban it again if it misbehaves)' : "$addr: no exemption was running");
    return 0;
}

sub cmd_test ($self, @args) {
    die "usage: hearth badips test\n" if @args;
    my ($rc, $out, $err) = $self->test_config;
    $self->say($out =~ s/\s+$//r) if $out =~ /\S/;
    $self->say_err($err =~ s/\s+$//r) if $err =~ /\S/;
    return $rc == 0 ? 0 : 1;
}
sub _pass ($self, $verb, @args) {
    die "badips: " . $self->bin . " is not installed\n" unless -x $self->bin;
    my ($rc, $out, $err) = $self->runner->($self->bin, $verb, @args);
    $self->say($out =~ s/\s+$//r) if length $out;
    $self->say_err($err =~ s/\s+$//r) if length $err;
    return $rc == 0 ? 0 : 1;
}
sub cmd_list  ($self, @args) { return $self->_pass('list', @args) }
sub cmd_ban   ($self, @args) { die "usage: hearth badips ban <address> [...]\n" unless @args; return $self->_pass('ban', @args) }
sub cmd_unban ($self, @args) { die "usage: hearth badips unban <address> [--hours N] [--reason TEXT]\n" unless @args; return $self->_pass('unban', @args) }
sub cmd_why   ($self, @args) { die "usage: hearth badips why <address>\n" unless @args == 1; return $self->_pass('why', @args) }

sub _random ($n) { my @c = ('a' .. 'z', 'A' .. 'Z', 0 .. 9); return join '', map { $c[int rand @c] } 1 .. $n }

1;
