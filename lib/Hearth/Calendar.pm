package Hearth::Calendar;
use v5.36;
use parent 'Hearth::Module';
use HTTP::Tiny;
use JSON::PP ();
use File::Path qw(remove_tree make_path);
use Fcntl qw(:flock);
use Digest::SHA qw(sha1_hex);
use Hearth::DB::Client;
use Hearth::Identity::Store;
use Hearth::Util qw(run_cmd errmsg slurp spew_atomic table);

# Feature module `calendar`: calendars and contacts that phones and desktops
# sync -- CalDAV and CardDAV served by Radicale (a stock package, certified
# like nginx and Postfix) behind the web feature at calendar.<base_domain>.
# Who you are is the suite account: nginx asks the login service (auth basic:
# the session cookie, or email + password the HTTP way, which is what a phone
# sends), and hands Radicale the answer in X-Remote-User. Radicale itself
# listens on the loopback and never sees a password.
#
# One directory per account under /var/lib/radicale/collections/collection-root/
# holds their calendars and address books (plain .ics/.vcf files): the backup
# feature archives it, `hearth account deprovision --purge` removes it.
#
#   features:
#     calendar:
#       enabled: true
#       listen: http://127.0.0.1:5232   # where Radicale listens (loopback; nginx proxies to it)
#
#   hearth calendar status | url
#   hearth calendar accounts [--json]   who has calendars and address books, how many items -- never the content
#   hearth calendar import <email> <file.ics|file.vcf> [--name <display name>]   a calendar or an address book from another system

sub init ($self, %o) { $self->{runner} = $o{runner}; $self->{http} = $o{http}; $self->{connect} = $o{connect} }
sub dbh ($self) { return $self->{dbh} //= $self->{connect} ? $self->{connect}->($self->config->load) : Hearth::DB::Client->connect($self->config->load) }
sub identity ($self) { return $self->{identity} //= Hearth::Identity::Store->new(dbh => $self->dbh) }
sub runner ($self) { return $self->{runner} // \&run_cmd }
sub config_path     { return $ENV{HEARTH_RADICALE_CONF}  // '/etc/radicale/config' }
sub collections_dir { return $ENV{HEARTH_RADICALE_DIR}   // '/var/lib/radicale/collections' }
sub cache_dir       { return $ENV{HEARTH_RADICALE_CACHE} // '/var/cache/radicale' }
sub unit ($self) { return 'radicale.service' }
sub service_user ($self) { return 'radicale' }

sub verbs ($self) {
    return (
        { name => 'status', summary => 'is Radicale answering, where the calendars are served', code => 'cmd_status', root => 1 },
        { name => 'url', summary => 'the address to give a phone or a calendar program', code => 'cmd_url' },
        { name => 'accounts', args => '[--json]', summary => 'who has calendars and address books, how many items (never the content)', code => 'cmd_accounts', root => 1 },
        { name => 'import', args => '<email> <file.ics|file.vcf> [--name <display name>] [--dry-run]', summary => 'a calendar (.ics: events, to-dos, journal entries) or an address book (.vcf: cards) from another system becomes a collection of the account; what is there already (by UID) is left alone', code => 'cmd_import', root => 1 },
    );
}

sub listen ($self) { return $self->fcfg->{listen} // 'http://127.0.0.1:5232' }
sub host_port ($self) { return $self->listen =~ s{^https?://}{}r =~ s{/+$}{}r }

# where to point a phone: https once the web feature serves TLS
sub url ($self) {
    my $cli = $self->cli;
    my $web = $cli && eval { $cli->config->is_enabled('web') && $cli->features->exists('web') } ? eval { $cli->module('web') } : undef;
    my $bd = $self->config->load->{base_domain};
    my $host = $web && $web->can('host_for') ? $web->host_for('calendar') : "calendar.$bd";
    return (($web && $web->can('tls') && eval { $web->tls }) ? 'https' : 'http') . "://$host";
}
# the site: behind the login, email + password the HTTP way; the well-known paths a
# client probes go to the root, where Radicale answers the discovery
sub http_sites ($self) {
    return ({ name => 'calendar', host => 'calendar', proxy => $self->listen, auth => 'basic',
              extra => "    location = /.well-known/caldav { return 301 /; }\n    location = /.well-known/carddav { return 301 /; }\n    client_max_body_size 50m;" });
}
sub firewall_ports ($self) { return () }      # loopback; nginx fronts it

sub render_config ($self) {
    my $dir = collections_dir();
    return <<"EOT";
# Written by hearth (the calendar feature): Radicale behind nginx at calendar.<base_domain>.
# Edit /etc/hearth/config.d/calendar.yml and run `hearth apply`; this file is rewritten.
[server]
hosts = @{[ $self->host_port ]}
max_connections = 20
max_content_length = 100000000
timeout = 30

[auth]
# nginx checks the visitor with the login service and passes the account in X-Remote-User (lowercased by the login)
type = http_x_remote_user

[rights]
type = owner_only

[storage]
type = multifilesystem
filesystem_folder = $dir

[web]
type = internal

[logging]
level = warning
EOT
}

# Before the unit starts (and on every apply): Radicale's config, and its directories
# owned by its user (the package leaves them root's).
sub prepare ($self) {
    my @changed;
    my $path = config_path();
    my $want = $self->render_config;
    my $have = -f $path ? slurp($path) : '';
    if ($have ne $want) {
        my ($rc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', $self->unit);
        $self->{restart} = 1 if $rc == 0;                      # running on the old config: reconcile restarts it
        spew_atomic($path, $want, 0644) unless $self->dry_run;
        push @changed, ($have eq '' ? 'wrote' : 'updated') . " $path";
    }
    my @pw = getpwnam($self->service_user);
    if (@pw) {
        my ($uid, $gid) = @pw[2, 3];
        for my $d (collections_dir(), cache_dir()) {
            my $exists = -d $d;
            make_path($d, { mode => 0750 }) if !$exists && !$self->dry_run;
            my @st = stat $d;
            next if @st && $st[4] == $uid && $st[5] == $gid;
            chown $uid, $gid, $d unless $self->dry_run;
            push @changed, ($exists ? "$d now owned by " : "created $d for ") . $self->service_user;
        }
    }
    return @changed;
}

sub reconcile ($self) {
    my @changed;
    if (delete $self->{restart}) {
        $self->_run('systemctl', '--no-ask-password', 'restart', '--', $self->unit) unless $self->dry_run;
        push @changed, 'restarted radicale (its config changed)';
    }
    unless ($self->dry_run) {
        my $h = $self->wait_up;
        die 'radicale is not answering on ' . $self->host_port . " ($h->{error}; journalctl -u radicale)\n" unless $h->{up};
    }
    return @changed;
}

# Radicale's own web page answers without a user; the DAV paths want one
sub health ($self) {
    my $url = $self->listen =~ s{/+$}{}r . '/.web/';
    my $res = $self->{http} ? $self->{http}->($url) : HTTP::Tiny->new(timeout => 3, max_redirect => 0)->get($url);
    my $up = ($res->{status} // 599) =~ /^[23]\d\d$/ ? 1 : 0;
    return { up => $up, error => ($up ? undef : "HTTP $res->{status} $res->{reason}" . ($res->{status} == 599 ? ": $res->{content}" : '')) };
}
sub wait_up ($self) {
    my $h;
    for my $i (1 .. ($self->{wait_tries} // 50)) { $h = $self->health; last if $h->{up}; select(undef, undef, undef, 0.2) }
    return $h;
}

sub check ($self) {
    my (@problems, @notes);
    push @problems, "listen must be http://host:port (got '" . $self->listen . "')" unless $self->listen =~ m{^http://[A-Za-z0-9.\[\]:_-]+:\d+/?$};
    my ($arc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', $self->unit);
    if ($arc == 0) { my $h = $self->health; push @problems, $self->unit . " is running but Radicale does not answer: $h->{error}" unless $h->{up} }
    return { problems => \@problems, notes => \@notes };
}
sub status_text ($self) { return $self->health->{up} ? 'answering on ' . $self->host_port : 'not answering' }

sub cmd_status ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth calendar status [--json]\n" if @args;
    my $h = $self->health;
    my @u = $self->users;
    if ($self->opt('json')) { $self->json({ %$h, url => $self->url, accounts => scalar @u }); return $h->{up} ? 0 : 1 }
    $self->say($h->{up} ? 'calendar: Radicale answering on ' . $self->host_port : 'calendar: Radicale not answering on ' . $self->host_port . " ($h->{error})");
    $self->say('  ' . (@u ? sprintf('%d account%s with calendars or address books', scalar @u, @u == 1 ? '' : 's') : 'nothing stored yet'));
    $self->say('  phones and calendar programs: ' . $self->url . '/ with the account email and password');
    return $h->{up} ? 0 : 1;
}
sub cmd_url ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth calendar url\n" if @args;
    $self->say($self->url . '/');
    return 0;
}

# what is stored, per account: Radicale keeps collection-root/<user>/<collection>/
# with a .Radicale.props (JSON: tag VCALENDAR or VADDRESSBOOK) and one file per item
sub users ($self) {
    my $root = collections_dir() . '/collection-root';
    opendir my $dh, $root or return ();
    my @u;
    for my $user (sort grep { !/^\./ && -d "$root/$_" } readdir $dh) {
        my %r = (email => $user, calendars => 0, address_books => 0, items => 0, bytes => 0);
        opendir my $ch, "$root/$user" or next;
        for my $coll (grep { !/^\./ && -d "$root/$user/$_" } readdir $ch) {
            my $props = eval { JSON::PP->new->decode(slurp("$root/$user/$coll/.Radicale.props")) } // {};
            my $tag = $props->{tag} // '';
            $tag eq 'VCALENDAR' ? $r{calendars}++ : $tag eq 'VADDRESSBOOK' ? $r{address_books}++ : next;
            opendir my $ih, "$root/$user/$coll" or next;
            for my $f (grep { !/^\./ && -f "$root/$user/$coll/$_" } readdir $ih) { $r{items}++; $r{bytes} += -s "$root/$user/$coll/$f" }
        }
        push @u, \%r;
    }
    return @u;
}
sub cmd_accounts ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth calendar accounts [--json]\n" if @args;
    my @u = $self->users;
    if ($self->opt('json')) { $self->json(\@u); return 0 }
    return $self->say('nobody has calendars or address books yet') // 0 unless @u;
    $self->say(table([ 'ACCOUNT', 'CALENDARS', 'ADDRESS BOOKS', 'ITEMS', 'SIZE' ], map { [ $_->{email}, $_->{calendars}, $_->{address_books}, $_->{items}, sprintf('%.1f MB', $_->{bytes} / 1048576) ] } @u));
    return 0;
}

# ---- import: a calendar or an address book from another system ----------------------------------
# Radicale's multifilesystem storage is plain files, so an import writes what Radicale would have:
# collection-root/<email>/<collection>/ with a .Radicale.props (JSON: the tag and the display name)
# and one file per item -- <uid>.ics, each a VCALENDAR of its own around one VEVENT/VTODO/VJOURNAL
# (with the VTIMEZONE blocks it refers to), or <uid>.vcf for a card. An item without a UID gets one
# made from its content, so a second run of the same file finds it there. The parser is deliberately
# simple: CRLF or LF, continuation lines unfolded, components by BEGIN/END, nested ones (VALARM) kept
# with their parent. Radicale's own lock is taken while writing, when Radicale has made one.
my %ITEM = (VEVENT => [ 'event', 'events' ], VTODO => [ 'to-do', 'to-dos' ], VJOURNAL => [ 'journal entry', 'journal entries' ], VCARD => [ 'card', 'cards' ]);

# the text of an .ics or .vcf -> { props => { PRODID => ..., 'X-WR-CALNAME' => ... } (the VCALENDAR's own),
# timezones => [ { tzid, lines } ], items => [ { tag, uid, lines } ], other => n (components not taken),
# bad => n (END without its BEGIN, or a BEGIN left open) }
sub parse_vobject ($raw) {
    $raw =~ s/\r\n?/\n/g;
    $raw =~ s/\n[ \t]//g;                                          # unfold
    my (%props, @tz, @items, @stack, %n);
    for my $l (grep { /\S/ } split /\n/, $raw) {
        if ($l =~ /^BEGIN:([A-Za-z0-9-]+)\s*$/i) { push @stack, [ uc $1, [ 'BEGIN:' . uc $1 ] ]; next }
        if ($l =~ /^END:([A-Za-z0-9-]+)\s*$/i) {
            my $name = uc $1;
            unless (@stack && $stack[-1][0] eq $name) { $n{bad}++; @stack = (); next }   # out of step: start afresh at the next BEGIN
            my $blk = pop @stack;
            push @{ $blk->[1] }, "END:$name";
            if (@stack && $stack[-1][0] ne 'VCALENDAR') { push @{ $stack[-1][1] }, @{ $blk->[1] }; next }   # VALARM and such stay with their parent
            if ($name eq 'VTIMEZONE') { push @tz, { tzid => _vprop($blk->[1], 'TZID'), lines => $blk->[1] } }
            elsif ($ITEM{$name}) { push @items, { tag => $name, uid => _vprop($blk->[1], 'UID'), lines => $blk->[1] } }
            elsif ($name ne 'VCALENDAR') { $n{other}++ }
            next;
        }
        next unless @stack;
        if (@stack == 1 && $stack[0][0] eq 'VCALENDAR') { my ($k, $v) = $l =~ /^([A-Za-z0-9-]+)(?:;[^:]*)?:(.*)$/ or next; $props{uc $k} //= $v }
        else { push @{ $stack[-1][1] }, $l }
    }
    $n{bad} += @stack;
    return { props => \%props, timezones => \@tz, items => \@items, other => $n{other} // 0, bad => $n{bad} // 0 };
}
# the value of a component's own property (not one of a nested component's)
sub _vprop ($lines, $name) {
    my $depth = 0;
    for my $l (@$lines[1 .. $#$lines - 1]) {
        if ($l =~ /^BEGIN:/i) { $depth++; next }
        if ($l =~ /^END:/i) { $depth--; next }
        next if $depth;
        return $1 =~ s/^"(.*)"$/$1/r if $l =~ /^\Q$name\E(?:;[^:]*)?:(.*)$/i;
    }
    return undef;
}
# a UID as a file name: Radicale wants one path component, not hidden, not ending in ~
sub _item_file ($uid, $ext) {
    my $n = $uid =~ s/[^A-Za-z0-9._@+-]/_/gr =~ s/^\.+//r =~ s/~+$//r;
    $n = substr($n, 0, 200);
    $n .= '-' . substr(sha1_hex($uid), 0, 8) if $n ne $uid;      # changed: keep two UIDs that differ only in what was replaced apart
    return (length $n ? $n : 'item-' . substr(sha1_hex($uid), 0, 16)) . $ext;
}
sub _fold ($line) { return join "\r\n ", $line =~ /(.{1,75})/gs }   # iCalendar's 75-character lines (characters, not octets: every reader takes either)
# the UIDs of the items a collection already holds, from the files themselves (a client may have named them as it liked)
sub _uids_in ($dir) {
    opendir my $dh, $dir or return {};
    my %u;
    for my $f (grep { !/^\./ && /\.(ics|vcf)$/ && -f "$dir/$_" } readdir $dh) {
        my $t = eval { slurp("$dir/$f") } // next;
        $t =~ s/\r\n?/\n/g; $t =~ s/\n[ \t]//g;
        $u{ $1 =~ s/^"(.*)"$/$1/r } = $f while $t =~ /^UID(?:;[^:\n]*)?:(.*)$/mg;
    }
    return \%u;
}

sub cmd_import ($self, @args) {
    my $o = $self->getopts(\@args, 'name=s');
    my ($email, $file) = @args;
    die "usage: hearth calendar import <email> <file.ics|file.vcf> [--name <display name>] [--dry-run]\n" if @args != 2 || $email !~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    die "usage: hearth calendar import: --name must be 1 to 100 characters\n" if defined $o->{name} && ($o->{name} !~ /\S/ || length $o->{name} > 100);
    die "$file is not a file\n" unless -f $file;
    my $a = $self->identity->find($email) or die "no account $email\n";
    die "$email is deleted; only an active or disabled account takes calendars\n" if $a->{status} eq 'deleted';
    my $raw = slurp($file);
    utf8::decode($raw);                                            # as characters (an invalid file stays bytes: Latin-1, re-encoded)
    my $v = parse_vobject($raw);
    my $kind = $file =~ /\.vcf$/i ? 'VADDRESSBOOK' : $file =~ /\.ics$/i ? 'VCALENDAR' : (grep { $_->{tag} eq 'VCARD' } @{ $v->{items} }) ? 'VADDRESSBOOK' : 'VCALENDAR';
    my @items = grep { ($_->{tag} eq 'VCARD') == ($kind eq 'VADDRESSBOOK') } @{ $v->{items} };
    my $wrong = @{ $v->{items} } - @items;
    die "nothing to import in $file: no " . ($kind eq 'VADDRESSBOOK' ? 'VCARD' : 'VEVENT, VTODO or VJOURNAL') . " component\n" unless @items;
    for (@items) {
        next if defined $_->{uid} && length $_->{uid};
        $_->{uid} = 'hearth-' . substr(sha1_hex(join "\n", @{ $_->{lines} }), 0, 32);     # from the content: the same file imported twice is found
        splice @{ $_->{lines} }, 1, 0, "UID:$_->{uid}";
        $_->{made_uid} = 1;
    }
    my $ext = $kind eq 'VADDRESSBOOK' ? '.vcf' : '.ics';
    my $name = $o->{name} // ($kind eq 'VCALENDAR' ? $v->{props}{'X-WR-CALNAME'} : undef) // ($file =~ s{.*/}{}r =~ s/\.(ics|vcf)$//ir);
    $name =~ s/^\s+|\s+$//g;
    # the collection: one of the account's with that display name (and kind), else a new directory named after it
    my $udir = $self->user_dir($email);
    my ($cdir, $new);
    if (-d $udir) {
        opendir my $dh, $udir or die "cannot read $udir: $!\n";
        for my $c (sort grep { !/^\./ && -d "$udir/$_" } readdir $dh) {
            my $p = eval { JSON::PP->new->decode(slurp("$udir/$c/.Radicale.props")) } // next;
            next unless ($p->{tag} // '') eq $kind && lc($p->{'D:displayname'} // '') eq lc $name;
            $cdir = "$udir/$c"; last;
        }
    }
    unless ($cdir) {
        my $slug = lc($name) =~ s/[^a-z0-9]+/-/gr =~ s/^-+|-+$//gr;
        $slug = substr($slug, 0, 60) || ($kind eq 'VCALENDAR' ? 'calendar' : 'contacts');
        my $try = $slug; my $i = 1;
        $try = $slug . '-' . ++$i while -e "$udir/$try";
        ($cdir, $new) = ("$udir/$try", 1);
    }
    my $have = $new ? {} : _uids_in($cdir);
    my (@add, %kinds);
    for (@items) { if ($have->{ $_->{uid} }) { $_->{there} = 1 } else { push @add, $_; $kinds{ $_->{tag} }++ } }
    my $dry = $self->dry_run;
    my $prodid = $v->{props}{PRODID} // '-//Hearth//import//EN';
    my $base = collections_dir();
    my $rel = $cdir =~ s{^\Q$base\E/}{}r;
    $self->say(sprintf('%s: %s "%s" at %s (%s)', $email, $kind eq 'VCALENDAR' ? 'calendar' : 'address book', $name, $rel, $new ? ($dry ? 'would be created' : 'new') : 'exists'));
    unless ($dry) {
        my @pw = getpwnam($self->service_user);
        my $own = sub ($p) { chown $pw[2], $pw[3], $p if @pw };
        my $lockf = collections_dir() . '/.Radicale.lock';
        my $lock;
        if (-f $lockf) { open $lock, '+<', $lockf or die "cannot open $lockf: $!\n"; flock($lock, LOCK_EX) or die "cannot lock $lockf: $!\n" }
        for my $d (collections_dir() . '/collection-root', $udir, $cdir) {
            next if -d $d;
            mkdir $d, 0700 or die "cannot create $d: $!\n";
            $own->($d);
        }
        if ($new) {
            my %props = (tag => $kind, 'D:displayname' => $name, ($kind eq 'VCALENDAR' ? ('C:supported-calendar-component-set' => 'VEVENT,VTODO,VJOURNAL') : ()));
            spew_atomic("$cdir/.Radicale.props", JSON::PP->new->canonical->utf8->encode(\%props), 0600);
            $own->("$cdir/.Radicale.props");
        }
        for my $it (@add) {
            my @lines = @{ $it->{lines} };
            if ($kind eq 'VCALENDAR') {
                my %want = map { $_ => 1 } map { s/^"(.*)"$/$1/r } map { /;TZID=([^;:]+)/g } @lines;
                @lines = ('BEGIN:VCALENDAR', 'VERSION:2.0', "PRODID:$prodid", (map { @{ $_->{lines} } } grep { defined $_->{tzid} && $want{ $_->{tzid} } } @{ $v->{timezones} }), @lines, 'END:VCALENDAR');
            }
            my $text = join('', map { _fold($_) . "\r\n" } @lines);
            utf8::encode($text);
            my $path = "$cdir/" . _item_file($it->{uid}, $ext);
            spew_atomic($path, $text, 0600);
            $own->($path);
        }
        close $lock if $lock;
    }
    my $made = grep { $_->{made_uid} } @add;
    $self->say(sprintf('  %s %d item%s%s, %d already there%s%s%s%s', $dry ? 'would add' : 'added', scalar @add, @add == 1 ? '' : 's',
                       @add ? ' (' . join(', ', map { "$kinds{$_} " . $ITEM{$_}[ $kinds{$_} == 1 ? 0 : 1 ] } sort keys %kinds) . ')' : '',
                       scalar(grep { $_->{there} } @items), $made ? "; $made had no UID and got one" : '',
                       $wrong ? "; $wrong skipped (not " . ($kind eq 'VADDRESSBOOK' ? 'a card' : 'an event, to-do or journal entry') . ')' : '',
                       $v->{other} ? "; $v->{other} other component" . ($v->{other} == 1 ? '' : 's') . ' skipped (VFREEBUSY and such)' : '',
                       $v->{bad} ? "; $v->{bad} BEGIN/END out of step: what was in between is lost" : ''));
    return ($wrong || $v->{other} || $v->{bad}) ? 1 : 0;
}

# hearth account deprovision: the account's directory
sub user_dir ($self, $email) { return collections_dir() . '/collection-root/' . lc $email }
sub account_objects ($self, $email) {
    my $dir = $self->user_dir($email);
    return () unless -d $dir;
    my ($u) = grep { $_->{email} eq lc $email } $self->users;
    return ({ what => 'calendars and address books', path => $dir,
              detail => $u ? sprintf('%d calendar%s, %d address book%s, %d item%s', $u->{calendars}, $u->{calendars} == 1 ? '' : 's', $u->{address_books}, $u->{address_books} == 1 ? '' : 's', $u->{items}, $u->{items} == 1 ? '' : 's') : $dir });
}
sub account_purge ($self, $email) {
    my $dir = $self->user_dir($email);
    return () unless -d $dir;
    remove_tree($dir);
    die "could not remove $dir\n" if -d $dir;
    return ("removed the calendars and address books $dir");
}

# the backup feature archives the collections; forget keeps them unless --data
sub backup_paths ($self) { return (collections_dir()) }
sub data ($self) { return ({ what => 'the calendars and address books', path => collections_dir() }) }
sub forget ($self) {
    my $path = config_path();
    return () unless -f $path && slurp($path) =~ /^# Written by hearth/;
    unlink $path unless $self->dry_run;
    return ("removed $path (hearth's rendering; a reinstall of radicale brings the package's back)");
}

sub _run ($self, @cmd) {
    my ($rc, $out, $err) = $self->runner->(@cmd);
    die "$cmd[0] failed: " . errmsg($err || $out) . "\n" if $rc != 0;
    return 1;
}

1;
