package Hearth::Drive;
use v5.36;
use parent 'Hearth::Daemon';
use File::Path qw(make_path remove_tree);
use File::Find ();
use Hearth::DB::Client;
use Hearth::DB::Schema;
use Hearth::Identity::Store;
use Hearth::Drive::Store;
use Hearth::Util qw(slurp spew_atomic table errmsg parse_size size_text);

# Feature module `drive`: files, one folder per account, at drive.<base_domain>.
# Two doors to the same folder:
#   the page      https://drive.<bd>/        Hearth::Drive::App (hearth-drive.service): browse, upload,
#                                            download, folders, rename, delete -- behind the login (cookie)
#   WebDAV        https://drive.<bd>/dav/    nginx's own dav module (+ dav-ext for PROPFIND and locks) with
#                                            email + password the HTTP way: Finder, Explorer, GNOME Files,
#                                            Android file managers mount it; the login service checks the
#                                            password, nginx serves <root>/<account id>/ as the folder
# The folder is <root>/<account_id>/ (the id, never the address: stable, and safe in a path). Files
# are owned by whoever wrote them (hearth-drive or www-data) in group www-data, group-writable, in
# setgid directories, so both doors read and write everything. The backup feature archives the
# root, `hearth account deprovision --purge` removes the account's folder.
#
#   features:
#     drive:
#       enabled: true
#       listen: http://127.0.0.1:8083   # where the page's daemon listens (loopback; nginx proxies to it)
#       root: /srv/hearth/drive          # where the files live (a drop-in lets the daemon write there)
#       max_file_mb: 2048                # the biggest single upload, either door
#       quota: 0                         # everyone's folder limit (10G, 500M; 0 = unlimited); drive.quotas overrides per account
#
#   hearth drive status | url
#   hearth drive accounts [--json]     who has files: how many, how much, the limit -- never the names
#   hearth drive quota <email> [<size>|default]   one account's limit and use
#
# The quota holds for both doors: the page refuses an upload that would go over, and
# every WebDAV request is checked by the daemon first (nginx's auth_request goes to
# /dav-auth, which asks the login service who it is and, for a PUT, whether the bytes
# fit; over the limit the client gets 507 Insufficient Storage).

sub init ($self, %o) { $self->SUPER::init(%o); $self->{connect} = $o{connect}; $self->{migrate} = $o{migrate} }
sub default_port   ($self) { return 8083 }
sub site_auth      ($self) { return 1 }
sub service_groups ($self) { return ('www-data') }
use constant DEFAULT_ROOT => '/srv/hearth/drive';
sub root ($self) { return $ENV{HEARTH_DRIVE_ROOT} // $self->fcfg->{root} // DEFAULT_ROOT }
sub max_file_mb ($self) { return $self->fcfg->{max_file_mb} // 2048 }
sub quota_mb ($self) { my $q = $self->fcfg->{quota} // 0; return 0 if $q =~ /^(0|unlimited|none)$/i; return parse_size($q) // 0 }
sub nginx_snippet { return $ENV{HEARTH_NGINX_CONFD} // '/etc/nginx/conf.d/hearth-drive.conf' }
sub dropin_path   { return ($ENV{HEARTH_SYSTEMD_DIR} // '/etc/systemd/system') . '/hearth-drive.service.d/hearth-root.conf' }

sub verbs ($self) {
    return (
        $self->SUPER::verbs,
        { name => 'accounts', args => '[--json]', summary => 'who has files: how many, how much, the limit (never the names)', code => 'cmd_accounts', root => 1 },
        { name => 'quota', args => '<email> [<size>|default]', summary => 'a folder\'s limit and use; set one (10G, 500M, 0 = unlimited) or go back to the default', code => 'cmd_quota', root => 1 },
    );
}

sub dbh ($self) {
    return $self->{dbh} //= $self->{connect} ? $self->{connect}->($self->config->load) : Hearth::DB::Client->connect($self->config->load);
}
sub identity ($self) { return $self->{identity} //= Hearth::Identity::Store->new(dbh => $self->dbh) }
sub store    ($self) { return $self->{store}    //= Hearth::Drive::Store->new(dbh => $self->dbh) }

# the schema (drive.quotas): before the daemon first starts, and on every apply
sub migrate ($self) {
    return $self->{migrate}->($self) if $self->{migrate};
    my $schema = Hearth::DB::Schema->new(dbh => $self->dbh);
    if ($self->dry_run) { my @p = $schema->pending('drive'); return @p ? ('would migrate drive to ' . sprintf('%03d', $p[-1]{version})) : () }
    $schema->ensure;
    my @d = $schema->apply('drive');
    return @d ? ('migrated drive to ' . sprintf('%03d', $d[-1]{version})) : ();
}

# the site: the page behind the login, and under /dav/ nginx's WebDAV with email + password
sub http_sites ($self) {
    my ($root, $max) = ($self->root, int $self->max_file_mb);
    my $listen = $self->listen =~ s{/+$}{}r;
    # WebDAV asks the drive daemon first (/dav-auth): who is this (the login service decides,
    # email + password the HTTP way) and, for a PUT, does it fit the quota (the daemon's 403
    # carries X-Hearth-Quota: over, and only that 403 becomes 507 Insufficient Storage)
    my $extra = <<"EOT";
    client_max_body_size ${max}m;
    proxy_request_buffering off;
    location = /_hearth/drive_auth {
        internal;
        proxy_pass $listen/dav-auth;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header X-Original-URI \$request_uri;
        proxy_set_header X-Original-Method \$request_method;
        proxy_set_header X-Original-Content-Length \$content_length;
    }
    location \@hearth_quota {
        default_type text/plain;
        if (\$hearth_quota = over) { return 507 "Insufficient Storage: this folder is at its quota.\\n"; }
        return 403;
    }
    location /dav/ {
        auth_request /_hearth/drive_auth;
        auth_request_set \$hearth_account \$upstream_http_x_hearth_account;
        auth_request_set \$hearth_quota \$upstream_http_x_hearth_quota;
        error_page 403 = \@hearth_quota;
        alias $root/\$hearth_account/;
        dav_methods PUT DELETE MKCOL COPY MOVE;
        dav_ext_methods PROPFIND OPTIONS LOCK UNLOCK;
        dav_ext_lock zone=hearth_drive;
        dav_access user:rw group:rw;
        create_full_put_path on;
        autoindex on;
    }
EOT
    return ({ name => 'drive', host => 'drive', proxy => $self->listen, auth => 1, extra => $extra });
}

# Before the daemon starts: the user (in www-data), the root (setgid, group www-data),
# nginx's lock zone (an http-level snippet), a drop-in when the root is not the default
sub prepare ($self) {
    my @changed = $self->SUPER::prepare;
    my @m = eval { $self->migrate };               # no database yet: reconcile tries again, after the units
    $self->{migrated} = 1 unless $@;
    push @changed, @m;
    my $root = $self->root;
    my ($uid, $gid) = ((getpwnam($self->service_user))[2], (getgrnam('www-data'))[2]);
    if (!-d $root) {
        make_path($root) unless $self->dry_run;
        push @changed, "created $root";
    }
    if (-d $root && defined $uid && defined $gid) {
        my @st = stat $root;
        if ($st[4] != $uid || $st[5] != $gid || ($st[2] & 07777) != 02770) {
            unless ($self->dry_run) { chown $uid, $gid, $root; chmod 02770, $root }
            push @changed, "$root owned by " . $self->service_user . ":www-data, mode 2770 (setgid: both doors share the files)";
        }
    }
    my $snippet = "# Written by hearth (the drive feature): the lock table for WebDAV clients.\ndav_ext_lock_zone zone=hearth_drive:10m;\n";
    my $sp = nginx_snippet();
    if (!-f $sp || slurp($sp) ne $snippet) {
        spew_atomic($sp, $snippet, 0644) unless $self->dry_run;
        push @changed, "wrote $sp";
        $self->{nginx_changed} = 1;
    }
    # the unit may only write under the default root (ProtectSystem=strict); another root needs a drop-in
    my $dp = dropin_path();
    if ($root ne DEFAULT_ROOT) {
        my $want = "# Written by hearth: features.drive.root is not the default.\n[Service]\nReadWritePaths=$root\n";
        if (!-f $dp || slurp($dp) ne $want) {
            unless ($self->dry_run) { make_path($dp =~ s{/[^/]+$}{}r); spew_atomic($dp, $want, 0644); $self->_run('systemctl', 'daemon-reload') }
            push @changed, "wrote $dp (the daemon may write under $root)";
        }
    }
    elsif (-f $dp) {
        unless ($self->dry_run) { unlink $dp; $self->_run('systemctl', 'daemon-reload') }
        push @changed, "removed $dp (the root is the default again)";
    }
    return @changed;
}

sub reconcile ($self) {
    my @changed = delete $self->{migrated} ? () : $self->migrate;
    # a changed snippet with nginx already running: the web feature reloads nginx for its own
    # changes only, so check and reload here
    if (delete $self->{nginx_changed}) {
        my ($arc) = $self->runner->('systemctl', '--no-ask-password', 'is-active', '--', 'nginx.service');
        if ($arc == 0 && !$self->dry_run) {
            my ($rc, $out, $err) = $self->runner->('nginx', '-t');
            die "nginx rejected the configuration: " . errmsg($err || $out) . "\n" if $rc != 0;
            $self->_run('systemctl', '--no-ask-password', 'reload', '--', 'nginx.service');
            push @changed, 'reloaded nginx (the WebDAV lock table)';
        }
    }
    # every active account has its folder, so a WebDAV client finds something to mount
    my $made = eval { $self->ensure_folders };
    push @changed, "created the folder" . ($made == 1 ? '' : 's') . " of $made account" . ($made == 1 ? '' : 's') if $made;
    return (@changed, $self->SUPER::reconcile);
}

sub folder ($self, $id) { return $self->root . "/$id" }
sub ensure_folders ($self) {
    my $n = 0;
    my ($uid, $gid) = ((getpwnam($self->service_user))[2], (getgrnam('www-data'))[2]);
    for my $a (grep { $_->{status} eq 'active' } @{ $self->identity->list }) {
        my $dir = $self->folder($a->{account_id});
        next if -d $dir;
        next if $self->dry_run && ++$n;
        mkdir $dir or die "cannot create $dir: $!\n";
        chown $uid, $gid, $dir if defined $uid && defined $gid;
        chmod 02770, $dir;
        $n++;
    }
    return $n;
}

sub check ($self) {
    my $r = $self->SUPER::check;
    push @{ $r->{problems} }, "root must be an absolute path (got '" . $self->root . "')" unless $self->root =~ m{^/};
    push @{ $r->{problems} }, 'max_file_mb must be a whole number' if defined $self->fcfg->{max_file_mb} && $self->fcfg->{max_file_mb} !~ /^\d+$/;
    my $q = $self->fcfg->{quota};
    push @{ $r->{problems} }, "quota must be like 10G, 500M or 0 (got '$q')" if defined $q && $q !~ /^(0|unlimited|none)$/i && !defined parse_size($q);
    return $r;
}

# how much each account keeps: files and bytes under its folder (never a name)
sub usage ($self, $id) {
    my $dir = $self->folder($id);
    return { files => 0, bytes => 0 } unless -d $dir;
    my ($files, $bytes) = (0, 0);
    File::Find::find({ wanted => sub { return if -l $_; return unless -f $_; $files++; $bytes += -s _ }, no_chdir => 1 }, $dir);
    return { files => $files, bytes => $bytes };
}
sub cmd_accounts ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth drive accounts [--json]\n" if @args;
    my @rows;
    my $own = eval { $self->store->quotas } // {};
    for my $a (@{ $self->identity->list(all => 1) }) {
        next unless -d $self->folder($a->{account_id});
        my $u = $self->usage($a->{account_id});
        next unless $u->{files} || $a->{status} eq 'active';
        push @rows, { account_id => $a->{account_id} + 0, email => $a->{email}, status => $a->{status}, %$u, quota_mb => $own->{ $a->{account_id} } // $self->quota_mb };
    }
    if ($self->opt('json')) { $self->json(\@rows); return 0 }
    return $self->say('nobody has a drive folder yet') // 0 unless @rows;
    $self->say(table([ 'ACCOUNT', 'FILES', 'SIZE', 'QUOTA', 'STATUS' ], map { [ $_->{email}, $_->{files}, sprintf('%.1f MB', $_->{bytes} / 1048576), size_text($_->{quota_mb}), $_->{status} ] } @rows));
    return 0;
}

sub cmd_quota ($self, @args) {
    my ($email, $size) = @args;
    die "usage: hearth drive quota <email> [<size>|default]   (a size like 10G or 500M, 0 for unlimited)\n" if !defined $email || @args > 2 || $email !~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    my $a = $self->identity->find($email) or die "no account $email\n";
    die "the drive schema is not in place yet (sudo hearth apply)\n" unless $self->store->table_ok;
    if (defined $size) {
        if ($size eq 'default') {
            $self->store->clear_quota($a->{account_id}) unless $self->dry_run;
            $self->say("$email: back to the default quota (" . size_text($self->quota_mb) . ')');
        }
        else {
            my $mb = $size =~ /^(0|unlimited|none)$/i ? 0 : parse_size($size);
            die "size must be like 10G, 500M or 0 (unlimited), got '$size'\n" unless defined $mb;
            $self->store->set_quota($a->{account_id}, $mb) unless $self->dry_run;
            $self->say("$email: quota " . size_text($mb));
        }
    }
    my $own = $self->store->quota_for($a->{account_id});
    my $u = $self->usage($a->{account_id});
    $self->say(sprintf('%s: limit %s (%s), used %.1f MB in %d file%s', $email, size_text($own // $self->quota_mb), defined $own ? 'set for this account' : 'the default', $u->{bytes} / 1048576, $u->{files}, $u->{files} == 1 ? '' : 's'));
    return 0;
}

# hearth account deprovision: the account's folder
sub account_objects ($self, $email) {
    my $a = $self->identity->find($email) or return ();
    my $dir = $self->folder($a->{account_id});
    return () unless -d $dir;
    my $u = $self->usage($a->{account_id});
    return ({ what => 'files', path => $dir, detail => sprintf('%s (%d file%s, %.1f MB)', $dir, $u->{files}, $u->{files} == 1 ? '' : 's', $u->{bytes} / 1048576) });
}
sub account_purge ($self, $email) {
    my $a = $self->identity->find($email) or return ();
    my $dir = $self->folder($a->{account_id});
    return () unless -d $dir;
    my $u = $self->usage($a->{account_id});
    remove_tree($dir);
    die "could not remove $dir\n" if -d $dir;
    return (sprintf('removed the files %s (%d file%s, %.1f MB)', $dir, $u->{files}, $u->{files} == 1 ? '' : 's', $u->{bytes} / 1048576));
}

sub backup_paths ($self) { return ($self->root) }
sub data ($self) { return ({ what => 'the files (every account\'s folder)', path => $self->root }) }
sub forget ($self) {
    my @changed;
    for my $p (nginx_snippet(), dropin_path()) {
        next unless -f $p && slurp($p) =~ /^# Written by hearth/;
        unlink $p unless $self->dry_run;
        push @changed, "removed $p";
    }
    return @changed;
}

1;
