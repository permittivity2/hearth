package Hearth::Drive;
use v5.36;
use parent 'Hearth::Daemon';
use File::Path qw(make_path remove_tree);
use JSON::PP ();
use Hearth::DB::Client;
use Hearth::DB::Schema;
use Hearth::Identity::Store;
use Hearth::Drive::Store;
use Hearth::Drive::Trash;
use Hearth::Drive::Index;
use Hearth::Drive::Convert;
use POSIX ();
use Hearth::Storage;
use Hearth::VIP;
use Hearth::Util qw(slurp spew_atomic table errmsg parse_size size_text bool DEFAULT_QUOTA);

# Feature module `drive`: files, one folder per account, at drive.<base_domain>.
# Two doors to the same folder:
#   the page      https://drive.<bd>/        Hearth::Drive::App (hearth-drive.service): browse, upload,
#                                            download, folders, rename, move, delete (to a trash), several at
#                                            once (trash, move, share, download as one zip), share by link
#                                            or with another account (it sees it under "Shared with me",
#                                            read-only) -- behind the login (cookie)
#   WebDAV        https://drive.<bd>/dav/    nginx's own dav module (+ dav-ext for PROPFIND and locks) with
#                                            email + password the HTTP way: Finder, Explorer, GNOME Files,
#                                            Android file managers mount it; the login service checks the
#                                            password, nginx serves <root>/<account id>/ as the folder
#   a link        https://drive.<bd>/s/<token>   PUBLIC: a file or folder its owner shared, no account needed
# The folder is <root>/<account_id>/ (the id, never the address: stable, and safe in a path). Files
# are owned by whoever wrote them (hearth-drive or www-data) in group www-data, group-writable, in
# setgid directories, so both doors read and write everything. The backup feature archives the
# root, `hearth account deprovision --purge` removes the account's folder (its quota, links, usage
# row and grants -- what it shared and what was shared with it -- go with the account row, ON
# DELETE CASCADE).
#
#   features:
#     drive:
#       enabled: true
#       listen: http://127.0.0.1:8083   # where the page's daemon listens (loopback; nginx proxies to it)
#       root: /srv/hearth/drive          # where the files live (a drop-in lets the daemon write there)
#       max_file_mb: 2048                # the biggest single upload, either door
#       max_zip_mb: 2048                 # the most a Download of several items (one zip, streamed) may add up to
#       page_rows: 200                   # the rows of a folder on one page (a pager and Previous/Next beyond; the quick view still steps through the whole folder)
#       quota: 1T                        # everyone's folder limit (10G, 500M, 1T; 0 = unlimited; a terabyte unless set); drive.quotas overrides per account
#       trash_days: 30                   # what the page deleted is dropped from <folder>/.Trash/ after this many days
#       storage: auto                    # local | shared | auto: is the root on storage other nodes share (docs/drive.md,
#                                        # "Several drive nodes"; Hearth::Storage) -- auto looks at what is mounted there
#
#   hearth drive status | url
#   hearth drive accounts [--json]     who has files: how many, how much, the limit -- never the names
#   hearth drive quota <email> [<size>|default]   one account's limit and use
#   hearth drive recount [<email>]     count the folders again (the usage table is a running total)
#   hearth drive shares [<email>] [--json]   every public link;  hearth drive unshare <token>  take one back
#   hearth drive grants [<email>] [--json]   what is shared with whom;  hearth drive ungrant <id>  take one back
#   hearth drive purge                 drop what has sat in the trash longer than trash_days, and expired links (the timer)
#   hearth drive index [--account <email>] [--full] [--status] [--json]   the sweep over every account's files (the nightly timer):
#                                      what is new, changed or gone, and what the files say about themselves (camera, date, people,
#                                      tags, a document's title ...), into drive.items and drive.metadata (docs/drive.md, "Metadata and the index")
#   hearth drive convert [--account <email>] [--dry-run] [--back]   move the accounts' folders to the blobs-v1 layout (bytes under ids on
#                                      the disk, the names and the tree in drive.items; docs/drive.md "The layout on disk") -- or back
#   hearth drive maintenance on|off|status   while on, the page and the API answer 503 "back in a few minutes" (for the conversion)
#   hearth drive fsck [--fix] [--account <email>] [--json]   every file row has its blob and the size matches, every blob has a row;
#                                      --fix removes stale tmp/ writes and sets orphan blobs aside under lost/ (never deletes them)
#   hearth drive export <email> <dir>  the account's files as files, with their names, the trash under Trash/
#
# The quota holds for both doors: the page refuses an upload that would go over, and
# every WebDAV request is checked by the daemon first (nginx's auth_request goes to
# /dav-auth, which asks the login service who it is and, for a PUT, whether the bytes
# fit; over the limit the client gets 507 Insufficient Storage). What a folder uses is
# drive.usage, a running total the daemon keeps (Hearth::Drive::Store::fresh_usage).

sub init ($self, %o) { $self->SUPER::init(%o); $self->{connect} = $o{connect}; $self->{migrate} = $o{migrate} }
sub default_port   ($self) { return 8083 }
sub site_auth      ($self) { return 1 }
sub service_groups ($self) { return ('www-data') }
# who owns the root: the daemon's user, nginx's group (a test passes owner_ids => [uid, gid])
sub owner_ids ($self) { return @{ $self->{owner_ids} } if $self->{owner_ids}; return ((getpwnam($self->service_user))[2], (getgrnam('www-data'))[2]) }
# Inside an unprivileged container, root cannot change the owner of a bind-mounted network share it does not own
# (the server sees the container's root as an ordinary uid), so on shared storage the owner is set on the storage
# side -- the lab's first drive pool answered 500 to every upload until it was.
sub owner_fix ($self) {
    my ($uid, $gid) = $self->owner_ids;
    return 'on shared storage set it on the storage side: owner ' . $self->service_user . ' (uid ' . ($uid // '?') . '), group www-data (gid ' . ($gid // '?')
         . '), mode 2770 (a container adds its uid offset to both, 100000 by default)';
}
use constant DEFAULT_ROOT => '/srv/hearth/drive';
sub root ($self) { return $ENV{HEARTH_DRIVE_ROOT} // $self->fcfg->{root} // DEFAULT_ROOT }
sub max_file_mb ($self) { return $self->fcfg->{max_file_mb} // 2048 }
sub trash_days  ($self) { return $self->fcfg->{trash_days} // 30 }
sub quota_mb ($self) { my $q = $self->fcfg->{quota} // DEFAULT_QUOTA; return 0 if $q =~ /^(0|unlimited|none)$/i; return parse_size($q) // parse_size(DEFAULT_QUOTA) }   # a terabyte unless set
sub nginx_snippet { return $ENV{HEARTH_NGINX_CONFD} // '/etc/nginx/conf.d/hearth-drive.conf' }
sub dropin_path   { return ($ENV{HEARTH_SYSTEMD_DIR} // '/etc/systemd/system') . '/hearth-drive.service.d/hearth-root.conf' }

sub verbs ($self) {
    return (
        $self->SUPER::verbs,
        { name => 'accounts', args => '[--json]', summary => 'who has files: how many, how much, the limit (never the names)', code => 'cmd_accounts', root => 1, read => 1 },
        { name => 'quota', args => '<email> [<size>|default]', summary => 'a folder\'s limit and use; set one (10G, 500M, 1T, 0 = unlimited) or go back to the default', code => 'cmd_quota', root => 1 },
        { name => 'recount', args => '[<email>]', summary => 'count the folders again (what they use is kept as a running total)', code => 'cmd_recount', root => 1 },
        { name => 'shares', args => '[<email>] [--json]', summary => 'the public links: whose, what, until when, how often fetched', code => 'cmd_shares', root => 1, read => 1 },
        { name => 'unshare', args => '<token>', summary => 'take a public link back', code => 'cmd_unshare', root => 1 },
        { name => 'grants', args => '[<email>] [--json]', summary => 'what is shared with whom: whose, what, with which address, since when', code => 'cmd_grants', root => 1, read => 1 },
        { name => 'ungrant', args => '<id>', summary => 'take back what was shared with a person', code => 'cmd_ungrant', root => 1 },
        { name => 'index', args => '[--account <email>] [--full] [--status] [--json]', summary => 'sweep the files: index what is new or changed and read what the files say about themselves (what the nightly timer runs); --status shows it', code => 'cmd_index', root => 1 },
        { name => 'purge', summary => 'drop what has sat in the trash longer than trash_days, and expired links (what the timer runs)', code => 'cmd_purge', root => 1 },
        { name => 'import', args => '<email> <dir> [--into <subfolder>] [--replace] [--dry-run]', summary => 'copy a directory tree into the account\'s folder: paths and mtimes kept, owner and modes made the daemon\'s; what is there already is left alone', code => 'cmd_import', root => 1 },
        { name => 'convert', args => '[--account <email>] [--dry-run] [--back]', summary => 'move the folders to the blobs-v1 layout (the bytes under ids on the disk, the names and the tree in the database) -- or back with --back; one node at a time, resumable', code => 'cmd_convert', root => 1 },
        { name => 'maintenance', args => '<on|off|status>', summary => 'while on, the page and the API answer 503 "Drive is being upgraded, back in a few minutes" (for the conversion)', code => 'cmd_maintenance', root => 1 },
        { name => 'fsck', args => '[--fix] [--account <email>] [--json]', summary => 'the blobs against the rows: every file has its bytes and the size matches, every blob has a row; --fix drops stale tmp writes and sets orphan blobs aside under lost/', code => 'cmd_fsck', root => 1 },
        { name => 'export', args => '<email> <dir>', summary => 'write the account\'s files as files under <dir>, with their names, the trash under Trash/', code => 'cmd_export', root => 1 },
    );
}

sub dbh ($self) {
    return $self->{dbh} //= $self->{connect} ? $self->{connect}->($self->config->load) : Hearth::DB::Client->connect($self->config->load);
}
sub identity ($self) { return $self->{identity} //= Hearth::Identity::Store->new(dbh => $self->dbh) }
sub store    ($self) { return $self->{store}    //= Hearth::Drive::Store->new(dbh => $self->dbh, root => $self->root) }
sub index_store ($self) { return $self->{index}   //= Hearth::Drive::Index->new(dbh => $self->dbh) }

# the schema (drive.quotas, shares, usage): before the daemon first starts, and on every apply
sub migrate ($self) {
    return $self->{migrate}->($self) if $self->{migrate};
    my $schema = Hearth::DB::Schema->new(dbh => $self->dbh, cfg => $self->config->load);
    if ($self->dry_run) { my @p = $schema->pending('drive'); return @p ? ('would migrate drive to ' . sprintf('%03d', $p[-1]{version})) : () }
    $schema->ensure;
    my @d = $schema->apply('drive');
    return ((@d ? ('migrated drive to ' . sprintf('%03d', $d[-1]{version})) : ()), $self->record_default_quota);
}
# the effective default (features.drive.quota) recorded in drive.settings (Hearth::Quotas), so the admin page on a login node --
# which has no drive config -- can show it beside the per-account rows; every drive node writes the same value
sub record_default_quota ($self) {
    require Hearth::Quotas;
    my $r = eval { Hearth::Quotas->new(dbh => $self->dbh)->record_default('drive', $self->quota_mb) };
    return $r ? ('recorded the default folder quota (' . size_text($self->quota_mb) . ") in the suite's database") : ();
}

# the site: the page behind the login, under /dav/ WebDAV with email + password, and /s/ open to anyone with a link.
# /dav/ is the webdav feature's daemon when that feature is enabled on this node (Hearth::WebDAV, docs/webdav.md: the
# same share as webdav.<base_domain>, so what people mounted before keeps working; X-Hearth-Prefix puts /dav back on
# every href), else nginx's own dav module as before -- and features.drive.nginx_dav: true keeps nginx's module on a
# node for a release while the new door is tried.
sub webdav_here ($self) { return $self->config->is_enabled('webdav') && !bool($self->fcfg->{nginx_dav}) ? 1 : 0 }
sub http_sites ($self) {
    my ($root, $max) = ($self->root, int $self->max_file_mb);
    my $listen = $self->listen =~ s{/+$}{}r;
    my $dav = $self->webdav_here ? $self->dav_proxy_block($root) : $self->dav_nginx_block($root, $listen);
    # /s/ is public: no auth_request, the same proxy headers as the rest of the site, and the
    # identity headers emptied (nginx drops a header set to ""), so a visitor cannot forge one.
    # A converted account's bytes (docs/drive.md "The layout on disk") are served by nginx itself: the daemon answers a download
    # with the headers (Content-Type, Content-Disposition with the real name, ETag, the quick view's policy) and X-Accel-Redirect
    # to the internal location over the root, nginx does sendfile and the ranges. The daemon only does so when the request came
    # through nginx -- the site says so with X-Hearth-Accel: 1 (proxy_headers below, and in /s/); reached without nginx (tests) it
    # streams the file itself. add_header in a location replaces the server's, so the safety headers are said again; the ETag is
    # the daemon's (nginx's own is off), the policy and the no-store come from the daemon's answer ($upstream_http_*).
    # WebDAV on a converted account without the webdav feature here: nginx's dav module cannot serve blobs, so /dav-auth answers
    # 403 (X-Hearth-Dav: off, the words in its JSON) and nginx refuses the client with that 403; the page's Sync section says so.
    # (A 503 from an auth_request subrequest is a 500 to the client and an error line per request.) With the webdav feature
    # enabled, $dav proxies /dav/ to its daemon instead and every layout is served.
    my $extra = <<"EOT";
    client_max_body_size ${max}m;
    proxy_request_buffering off;
    location ^~ /_hearth/drive_blob/ {
        internal;
        alias $root/;
        etag off;
        add_header X-Content-Type-Options nosniff always;
        add_header X-Frame-Options SAMEORIGIN always;
        add_header Referrer-Policy strict-origin-when-cross-origin always;
        add_header ETag \$upstream_http_etag;
        add_header Content-Security-Policy \$upstream_http_content_security_policy;
        add_header Cache-Control \$upstream_http_cache_control;
    }
$dav    location /s/ {
        auth_request off;
        proxy_pass $listen;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header X-Forwarded-Host \$host;
        proxy_set_header X-Hearth-Accel "1";
        proxy_set_header X-Hearth-Account "";
        proxy_set_header X-Hearth-Email "";
        proxy_set_header X-Hearth-Roles "";
        proxy_set_header X-Remote-User "";
    }
EOT
    return ({ name => 'drive', host => 'drive', proxy => $self->listen, metrics => $self->listen, auth => 1, extra => $extra, proxy_headers => { 'X-Hearth-Accel' => '1' } });
}
# /dav/ to the webdav daemon (the request URI as it came, the daemon strips the prefix it is told of), /dav to /dav/, and the
# internal location the daemon hands downloads to (Hearth::WebDAV::blob_location)
sub dav_proxy_block ($self, $root) {
    require Hearth::WebDAV;
    my $wd = Hearth::WebDAV::listen_of($self->config->load);
    return <<"EOT" . Hearth::WebDAV::blob_location($root);
    location = /dav {
        return 301 /dav/;
    }
    location /dav/ {
        proxy_pass $wd;
        proxy_http_version 1.1;
        proxy_request_buffering off;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header X-Forwarded-Host \$host;
        proxy_set_header X-Hearth-Prefix /dav;
    }
EOT
}
# nginx's own WebDAV, as before the webdav feature: it asks the drive daemon first (/dav-auth): who is this (the login
# service decides, email + password the HTTP way) and, for a PUT, does it fit the quota (the daemon's 403 carries
# X-Hearth-Quota: over, and only that 403 becomes 507 Insufficient Storage).
sub dav_nginx_block ($self, $root, $listen) {
    return <<"EOT";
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
}

# Before the daemon starts: the user (in www-data), the root (setgid, group www-data),
# nginx's lock zone (an http-level snippet), a drop-in when the root is not the default, and on
# shared storage a RequiresMountsFor= on the unit. A root that is to be shared but has nothing
# mounted at it stops the apply here: the daemon must not start into an empty mountpoint.
sub prepare ($self) {
    my $root = $self->root;
    if (my $p = Hearth::Storage::mount_problem($self, $root)) { die "$p\n" }
    my $shared = Hearth::Storage::shared($self, $root);
    my @changed = $self->SUPER::prepare;
    my @m = eval { $self->migrate };               # no database yet: reconcile tries again, after the units
    $self->{migrated} = 1 unless $@;
    push @changed, @m;
    my ($uid, $gid) = $self->owner_ids;
    if (!-d $root) {
        make_path($root) unless $self->dry_run;
        push @changed, "created $root";
    }
    if (-d $root && defined $uid && defined $gid) {
        my @st = stat $root;
        if ($st[4] != $uid || $st[5] != $gid || ($st[2] & 07777) != 02770) {
            my $ok = 1;
            unless ($self->dry_run) { $ok = (chown($uid, $gid, $root) && chmod(02770, $root)) ? 1 : 0 }
            push @changed, $ok ? "$root owned by " . $self->service_user . ":www-data, mode 2770 (setgid: both doors share the files)"
                               : "$root is owned by $st[4]:$st[5] mode " . sprintf('%04o', $st[2] & 07777) . ' and could not be changed from here -- ' . $self->owner_fix;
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
    # shared storage: the unit waits for the mount and does not start without it
    push @changed, Hearth::Storage::requires_mounts($self, $self->unit, $root, $shared);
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
    push @{ $r->{problems} }, "$_ must be a whole number" for grep { defined $self->fcfg->{$_} && $self->fcfg->{$_} !~ /^\d+$/ } qw(max_file_mb max_zip_mb trash_days);
    push @{ $r->{problems} }, "page_rows must be a whole number of 1 or more (the rows of a folder on one page; got '$self->fcfg->{page_rows}')" if defined $self->fcfg->{page_rows} && $self->fcfg->{page_rows} !~ /^[1-9]\d*$/;
    my $q = $self->fcfg->{quota};
    push @{ $r->{problems} }, "quota must be like 10G, 500M, 1T or 0 (got '$q')" if defined $q && $q !~ /^(0|unlimited|none)$/i && !defined parse_size($q);
    my %s = Hearth::Storage::check($self, $self->root, $self->service_user);
    push @{ $r->{problems} }, @{ $s{problems} };
    if (-d $self->root) {
        my ($uid, $gid) = $self->owner_ids;
        my @st = stat $self->root;
        push @{ $r->{problems} }, 'root ' . $self->root . " has group $st[5] mode " . sprintf('%04o', $st[2] & 07777) . " -- nginx (www-data) cannot write there; wanted group www-data (gid $gid), mode 2770: " . $self->owner_fix
            if defined $gid && ($st[5] != $gid || ($st[2] & 07777) != 02770);
    }
    push @{ $r->{notes} }, @{ $s{notes} };
    push @{ $r->{notes} }, "features.drive.nginx_dav is on: /dav/ is still nginx's WebDAV module while the webdav feature runs here (docs/webdav.md)" if $self->config->is_enabled('webdav') && bool($self->fcfg->{nginx_dav});
    push @{ $r->{notes} }, 'the drive is in maintenance: the page and the API answer 503 until `hearth drive maintenance off`' if eval { $self->store->maintenance_on };
    my ($bad, $notes) = $self->index_health;
    push @{ $r->{problems} }, @$bad; push @{ $r->{notes} }, @$notes;
    push @{ $r->{notes} }, @{ $self->fsck_health };
    return $r;
}

# the layout of every account's folder (docs/drive.md "The layout on disk"): { tree => n, 'blobs-v1' => n }, over the accounts that
# have a folder (root reads the marker; on a shared root it reads nothing and every folder counts as a tree)
sub layouts ($self) {
    my %n = (tree => 0, 'blobs-v1' => 0);
    my $store = $self->store;
    for my $a (@{ $self->identity->list(all => 1) }) {
        next unless $store->has_root_row($a->{account_id}) || -d $self->folder($a->{account_id});    # a root row: converted, whatever root can read of a shared store
        $n{ eval { $store->layout_of($a->{account_id}) } // 'tree' }++;
    }
    $n{suite} = eval { $store->suite_layout } // 'tree';
    return \%n;
}
# a converted account has been checked by `hearth drive fsck` at some point (its counts feed the daemon's metrics); a note when never,
# and what the last check found when it found something
sub fsck_health ($self) {
    return [] unless eval { $self->store->tree_ok };
    my $l = eval { $self->layouts } // {};
    return [] unless $l->{'blobs-v1'};
    my $r = eval { $self->store->fsck_result };
    return [ sprintf('%d account%s in the blobs-v1 layout and no fsck yet (sudo hearth drive fsck checks the blobs against the rows; its counts feed hearth_drive_orphans)', $l->{'blobs-v1'}, $l->{'blobs-v1'} == 1 ? ' is' : 's are') ] unless $r;
    my @found = grep { $r->{$_} } qw(missing size_mismatch orphans tmp_stale strays);
    return [] unless @found;
    return [ 'the last hearth drive fsck (' . _stamp($r->{at}) . ') found ' . join(', ', map { "$r->{$_} " . ($_ =~ tr/_/ /r) } @found) . ' (sudo hearth drive fsck --fix)' ];
}

# the file index (hearth drive index): a sweep that failed is a problem, one that has never run or is late is a note.
# Counts only, never a name. (No database or no schema yet: nothing to say.)
sub index_health ($self) {
    my (@bad, @notes);
    my $st = eval { my $ix = $self->index_store; $ix->ok ? $ix->status : undef } or return ([], []);
    my %sw = map { $_->{account_id} => $_ } @{ $st->{sweeps} };
    my $with = 0; my $never = 0;
    # who has files: the usage total says (root cannot look inside a shared root); never a folder test here
    my $usage = eval { $self->store->usages } // {};
    my $accts = eval { $self->identity->list } // [];
    for my $a (grep { $_->{status} eq 'active' } @$accts) {
        next unless ($usage->{ $a->{account_id} }{files} // 0) > 0;
        $with++;
        my $w = $sw{ $a->{account_id} };
        if (!$w || !defined $w->{finished}) { $never++; next }
    }
    my @failed = grep { defined $_->{finished} && !$_->{ok} } values %sw;
    push @bad, sprintf('the last file sweep failed for %d account%s (hearth drive index --status; the reason is in the journal of hearth-drive-index.service)', scalar @failed, @failed == 1 ? '' : 's') if @failed;
    push @notes, sprintf('%d of %d accounts have never had their files indexed (sudo hearth drive index): search answers by walking until then', $never, $with) if $never;
    my $late = grep { defined $_->{finished} && time - $_->{finished} > Hearth::Drive::Index::FRESH_DAYS * 86400 + 86400 } values %sw;
    push @notes, sprintf('the file sweep is late for %d account%s (the timer hearth-drive-index.timer runs it nightly)', $late, $late == 1 ? '' : 's') if $late;
    return (\@bad, \@notes);
}

# how much each account keeps: files and bytes under its folder (never a name) -- the running
# total in drive.usage, recounted when missing, stale or old (force => 1: now); a count without the table
sub usage ($self, $id, %o) {
    my $dir = $self->folder($id);
    # a converted account is counted from its rows whatever root can read of a shared store (its folder may be invisible to root)
    return { files => 0, bytes => 0 } unless -d $dir || eval { $self->store->has_root_row($id) };
    return $self->store->fresh_usage($id, $dir, %o) if eval { $self->store->table_ok };
    my ($files, $bytes) = Hearth::Drive::Store::count_folder($dir);
    return { files => $files, bytes => $bytes };
}
sub _ago ($u) { return !defined $u->{age} ? 'now' : $u->{stale} ? 'stale' : $u->{age} < 90 ? 'just now' : $u->{age} < 5400 ? int($u->{age} / 60 + 0.5) . ' min ago' : $u->{age} < 90000 ? int($u->{age} / 3600 + 0.5) . ' h ago' : int($u->{age} / 86400 + 0.5) . ' d ago' }
sub cmd_accounts ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth drive accounts [--json]\n" if @args;
    my @rows;
    my $own = eval { $self->store->quotas } // {};
    for my $a (@{ $self->identity->list(all => 1) }) {
        next unless $self->store->has_root_row($a->{account_id}) || -d $self->folder($a->{account_id});    # a converted account counts even where root cannot read the store
        my $u = $self->usage($a->{account_id});
        next unless $u->{files} || $a->{status} eq 'active';
        # the trash: the rows of a converted account, the .Trash/ folder of one still in the tree layout
        my $layout = (eval { $self->store->layout_of($a->{account_id}) }) // 'tree';
        push @rows, { account_id => $a->{account_id} + 0, email => $a->{email}, status => $a->{status}, files => $u->{files}, bytes => $u->{bytes}, counted => _ago($u), layout => $layout,
                      trash => ($layout eq 'blobs-v1' ? $self->store->count_trash($a->{account_id}) : Hearth::Drive::Trash->new(home => $self->folder($a->{account_id}))->count), quota_mb => $own->{ $a->{account_id} } // $self->quota_mb };
    }
    if ($self->opt('json')) { $self->json(\@rows); return 0 }
    return $self->say('nobody has a drive folder yet') // 0 unless @rows;
    $self->say(table([ 'ACCOUNT', 'FILES', 'SIZE', 'QUOTA', 'TRASH', 'COUNTED', 'STATUS' ], map { [ $_->{email}, $_->{files}, sprintf('%.1f MB', $_->{bytes} / 1048576), size_text($_->{quota_mb}), $_->{trash}, $_->{counted}, $_->{status} ] } @rows));
    return 0;
}

sub cmd_quota ($self, @args) {
    my ($email, $size) = @args;
    die "usage: hearth drive quota <email> [<size>|default]   (a size like 10G, 500M or 1T; 0 for unlimited)\n" if !defined $email || @args > 2 || $email !~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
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


# hearth drive status: the daemon (Hearth::Daemon) and the file index
sub cmd_status ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth drive status [--json]\n" if @args;
    my $h = $self->health;
    my $st = eval { my $ix = $self->index_store; $ix->ok ? $ix->status : undef };
    # the layouts (docs/drive.md "The layout on disk") and the last fsck, once the row model is in the database
    my $tree_ok = eval { $self->store->tree_ok } ? 1 : 0;
    my $layouts = $tree_ok ? (eval { $self->layouts } // undef) : undef;
    my $fsck = $tree_ok ? eval { $self->store->fsck_result } : undef;
    if ($self->opt('json')) { $self->json({ %$h, index => $st, layouts => $layouts, fsck => $fsck }); return $h->{up} ? 0 : 1 }
    $self->say($h->{up} ? sprintf('drive: answering on %s (hearthd %s, db %s)', $self->listen, $h->{hearthd} // '?', $h->{db} // '?')
                        : "drive: not answering on " . $self->listen . " ($h->{error})");
    $self->say('  ' . $self->url_label . ' ' . $self->url . '/');
    if ($st) {
        my @last = sort { ($b->{finished} // 0) <=> ($a->{finished} // 0) } @{ $st->{sweeps} };
        $self->say(sprintf('  index: %s file%s in %d account%s, %s read, %s waiting; last sweep %s', _n($st->{files}), $st->{files} == 1 ? '' : 's', $st->{accounts}, $st->{accounts} == 1 ? '' : 's',
                           _n($st->{extracted}), _n($st->{pending}), @last && defined $last[0]{finished} ? _stamp($last[0]{finished}) . ($last[0]{ok} ? '' : ' (FAILED)') : 'never'));
    }
    if ($layouts) {
        $self->say(sprintf('  layout: %d account%s in the tree layout, %d in blobs-v1%s', $layouts->{tree}, $layouts->{tree} == 1 ? '' : 's', $layouts->{'blobs-v1'},
                           $layouts->{'blobs-v1'} ? ($fsck ? sprintf('; last fsck %s: %d orphan blob%s, %d stale tmp write%s, %d missing', _stamp($fsck->{at}), $fsck->{orphans} // 0, ($fsck->{orphans} // 0) == 1 ? '' : 's', $fsck->{tmp_stale} // 0, ($fsck->{tmp_stale} // 0) == 1 ? '' : 's', $fsck->{missing} // 0) : '; no fsck yet (sudo hearth drive fsck)') : ''));
    }
    return $h->{up} ? 0 : 1;
}
sub _n ($n) { my $t = reverse int($n // 0); $t =~ s/(\d{3})(?=\d)/$1,/g; return scalar reverse $t }

# ---- the sweep (hearth drive index) --------------------------------------------------------------------------------------------------
# Every account's folder is read AS ITS OWNER -- the daemon's user, hearth-drive: on shared (NFS, manage-gids) storage root is no
# one special, and the files' group is not honoured by the server. So the verb connects to the database as root (it holds
# the credentials), and for each account forks a child that opens its own connection (still root, the password file is
# root's), then drops to hearth-drive:www-data and sweeps; the parent's connection is not shared (a TLS connection cannot be
# used by two processes) and holds the advisory lock meanwhile.
# The result comes back over a pipe as one JSON line. Not root (a test, a lab): the sweep runs here. One sweeper per account at
# a time across the pool: a session advisory lock on the shared database, so two drive nodes never sweep the same folder.
sub new_dbh ($self) { return $self->{connect} ? $self->{connect}->($self->config->load) : Hearth::DB::Client->connect($self->config->load) }
# fresh => 1: the work gets a connection of its own even in-process (the caller's handle holds a transaction -- the convert's lock)
sub _as_owner ($self, $code, %o) {
    my ($uid, $gid) = $self->owner_ids;
    if ($> != 0 || !defined $uid || !defined $gid || $uid == 0) {
        return $code->($self->dbh) unless $o{fresh};
        my $dbh = $self->new_dbh;
        my $r = $code->($dbh);
        eval { $dbh->disconnect } unless $dbh == $self->dbh;
        return $r;
    }
    pipe(my $rd, my $wr) or die "pipe: $!\n";
    my $pid = fork // die "fork: $!\n";
    if (!$pid) {
        close $rd;
        my $out = eval {
            my $dbh = $self->new_dbh;                   # its own connection, made while still root (the password file is root's); the parent's is not shared:
                                                        # a TLS connection cannot be used by two processes
            $) = "$gid $gid";
            POSIX::setgid($gid) or die "setgid $gid: $!\n";
            POSIX::setuid($uid) or die "setuid $uid: $!\n";
            die "still uid $> after setuid $uid\n" unless $> == $uid && $< == $uid;
            my $r = $code->($dbh);
            eval { $dbh->disconnect };
            $r;
        };
        print {$wr} JSON::PP->new->canonical->encode(ref $out eq 'HASH' ? $out : { ok => 0, error => errmsg($@ || 'no answer') }), "\n";
        close $wr;
        POSIX::_exit(0);
    }
    close $wr;
    my $line = <$rd>;
    close $rd;
    waitpid $pid, 0;
    my $r = eval { JSON::PP::decode_json($line // '') };
    return ref $r eq 'HASH' ? $r : { ok => 0, error => 'the sweep ended without an answer' };
}

sub cmd_index ($self, @args) {
    my $o = $self->getopts(\@args, 'account=s', 'full', 'status');
    die "usage: hearth drive index [--account <email>] [--full] [--status] [--json]\n" if @args;
    my $ix = $self->index_store;
    die "the drive schema is not in place yet (sudo hearth apply)\n" unless $ix->ok;
    my @accounts = defined $o->{account} ? ($self->identity->find($o->{account}) // die "no account $o->{account}\n") : grep { $_->{status} ne 'deleted' } @{ $self->identity->list(all => 1) };
    # (no folder test here: on shared storage root is nobody and cannot even see the account folders -- the owner's child does)
    if ($o->{status}) {
        my %sw = map { $_->{account_id} => $_ } @{ $ix->status->{sweeps} };
        my @rows;
        for my $a (@accounts) {
            my $st = $ix->status($a->{account_id});
            my $w = $sw{ $a->{account_id} };
            next unless $st->{items} || ($w && defined $w->{finished});
            push @rows, { email => $a->{email}, account_id => $a->{account_id} + 0, items => $st->{items}, files => $st->{files}, read => $st->{extracted}, waiting => $st->{pending}, gone => $st->{gone},
                          swept => ($w && defined $w->{finished} ? $w->{finished} + 0 : undef), ok => ($w && defined $w->{finished} ? ($w->{ok} ? \1 : \0) : undef), error => $w ? $w->{error} : undef };
        }
        if ($self->opt('json')) { $self->json({ extractor_version => Hearth::Drive::Extract::EXTRACTOR_VERSION, accounts => \@rows }); return 0 }
        return $self->say('nothing is indexed yet (sudo hearth drive index)') // 0 unless @rows;
        $self->say(table([ 'ACCOUNT', 'FILES', 'READ', 'WAITING', 'GONE', 'LAST SWEEP' ], map { [ $_->{email}, _n($_->{files}), _n($_->{read}), _n($_->{waiting}), _n($_->{gone}), defined $_->{swept} ? _stamp($_->{swept}) . ($_->{ok} ? '' : ' FAILED') : 'never' ] } @rows));
        return 0;
    }
    unless (Hearth::VIP::held($self)) { $self->say('drive: this node does not hold the drive vip ' . Hearth::VIP::of($self) . '; the node that does sweeps'); return 0 }
    if ($self->dry_run) { $self->say(sprintf('would sweep %d account%s%s', scalar @accounts, @accounts == 1 ? '' : 's', $o->{full} ? ' (reading every file again)' : '')); return 0 }
    my ($bad, $none, @rows) = (0, 0);
    for my $a (@accounts) {
        my $id = $a->{account_id};
        my $lock = (0x6472 << 32) + $id;
        my ($got) = $self->dbh->selectrow_array('SELECT pg_try_advisory_lock(?::bigint)', undef, $lock);
        unless ($got) { $self->say("$a->{email}: another node is sweeping it"); next }
        my $home = $self->folder($id);
        # (the layout is read in the child: on shared storage only the owner can see the marker) -- a converted account has no
        # tree to walk; its rows are the tree, and what is left for the sweep is the extractor over them (Index::sweep_rows)
        my $r = eval { $self->_as_owner(sub ($dbh) {
            my $ix = Hearth::Drive::Index->new(dbh => $dbh);
            my $store = Hearth::Drive::Store->new(dbh => $dbh, root => $self->root);
            return $store->layout_of($id) eq 'blobs-v1' ? $ix->sweep_rows($id, $store, full => ($o->{full} ? 1 : 0), log => sub { $self->say("$a->{email}: $_[0]") })
                                                        : $ix->sweep($id, $home, full => ($o->{full} ? 1 : 0), log => sub { $self->say("$a->{email}: $_[0]") });
        }) } // { ok => 0, error => errmsg($@) };
        $self->dbh->do('SELECT pg_advisory_unlock(?::bigint)', undef, $lock);
        push @rows, { email => $a->{email}, %$r };
        if ($r->{ok} && $r->{skipped}) { $none++ }
        elsif ($r->{ok} && ($r->{layout} // '') eq 'blobs-v1') {
            $self->say(sprintf('%s: %s file%s and folder%s in the rows (blobs-v1: nothing to walk), %s read%s', $a->{email}, _n($r->{seen}), $r->{seen} == 1 ? '' : 's', $r->{seen} == 1 ? '' : 's', _n($r->{extracted}), $r->{pending} ? ", $r->{pending} waiting" : ''));
        }
        elsif ($r->{ok}) {
            $self->say(sprintf('%s: %s file%s and folder%s seen, %s new, %s changed, %s gone, %s read%s', $a->{email}, _n($r->{seen}), $r->{seen} == 1 ? '' : 's', $r->{seen} == 1 ? '' : 's', _n($r->{new}), _n($r->{changed}), _n($r->{gone}), _n($r->{extracted}), $r->{pending} ? ", $r->{pending} waiting" : ''));
        }
        else { $bad++; $self->say_err("$a->{email}: the sweep failed: " . ($r->{error} // 'unknown')) }
    }
    $self->say("$none account" . ($none == 1 ? ' has' : 's have') . ' no folder yet') if $none;
    if ($self->opt('json')) { $self->json(\@rows) }
    return $bad ? 1 : 0;
}

# the running total, counted again now: one account or everyone with a folder
sub cmd_recount ($self, @args) {
    $self->getopts(\@args);
    my ($email) = @args;
    die "usage: hearth drive recount [<email>]\n" if @args > 1 || (defined $email && $email !~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/);
    die "the drive schema is not in place yet (sudo hearth apply)\n" unless $self->store->table_ok;
    my @accounts = defined $email ? ($self->identity->find($email) // die "no account $email\n") : grep { -d $self->folder($_->{account_id}) } @{ $self->identity->list(all => 1) };
    my @rows;
    for my $a (@accounts) {
        my $before = $self->store->usage_for($a->{account_id});
        my $u = $self->dry_run ? do { my ($f, $b) = Hearth::Drive::Store::count_folder($self->folder($a->{account_id})); { files => $f, bytes => $b } } : $self->usage($a->{account_id}, force => 1);
        push @rows, { email => $a->{email}, account_id => $a->{account_id} + 0, files => $u->{files}, bytes => $u->{bytes}, was_bytes => $before ? $before->{bytes} : undef, was_files => $before ? $before->{files} : undef };
    }
    if ($self->opt('json')) { $self->json(\@rows); return 0 }
    $self->say(sprintf('%s: %d file%s, %.1f MB%s', $_->{email}, $_->{files}, $_->{files} == 1 ? '' : 's', $_->{bytes} / 1048576,
                       !defined $_->{was_bytes} ? ' (not counted before)' : $_->{was_bytes} == $_->{bytes} && $_->{was_files} == $_->{files} ? ' (as recorded)' : sprintf(' (the total said %d file%s, %.1f MB)', $_->{was_files}, $_->{was_files} == 1 ? '' : 's', $_->{was_bytes} / 1048576))) for @rows;
    $self->say('nobody has a drive folder yet') unless @rows;
    return 0;
}

sub _stamp ($t) { return '' unless defined $t; return substr("$t", 0, 16) unless $t =~ /^\d+$/; my @t = localtime $t; return sprintf('%04d-%02d-%02d %02d:%02d', $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1]) }   # the database's text, or an epoch (tests)
sub cmd_shares ($self, @args) {
    $self->getopts(\@args);
    my ($email) = @args;
    die "usage: hearth drive shares [<email>] [--json]\n" if @args > 1 || (defined $email && $email !~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/);
    die "the drive schema is not in place yet (sudo hearth apply)\n" unless $self->store->table_ok;
    my $a = defined $email ? ($self->identity->find($email) // die "no account $email\n") : undef;
    my @rows = @{ $self->store->all_shares($a ? $a->{account_id} : undef) };
    if ($self->opt('json')) { $self->json([ map { { %$_, account_id => $_->{account_id} + 0, downloads => $_->{downloads} + 0, expired => ($_->{expired} ? JSON::PP::true() : JSON::PP::false()), created_at => "$_->{created_at}", expires_at => (defined $_->{expires_at} ? "$_->{expires_at}" : undef), url => $self->url . "/s/$_->{token}" } } @rows ]); return 0 }
    return $self->say(defined $email ? "$email has no public links" : 'no public links') // 0 unless @rows;
    $self->say(table([ 'ACCOUNT', 'PATH', 'KIND', 'MADE', 'EXPIRES', 'FETCHED', 'TOKEN' ], map { [ $_->{email}, $_->{rel}, $_->{kind}, _stamp($_->{created_at}), ($_->{expired} ? 'expired ' : '') . (defined $_->{expires_at} ? _stamp($_->{expires_at}) : 'never'), $_->{downloads}, $_->{token} ] } @rows));
    return 0;
}
sub cmd_unshare ($self, @args) {
    my ($token) = @args;
    die "usage: hearth drive unshare <token>\n" if @args != 1 || $token !~ /^[A-Za-z0-9_-]{22,128}$/;
    die "the drive schema is not in place yet (sudo hearth apply)\n" unless $self->store->table_ok;
    my $n = $self->dry_run ? 1 : $self->store->revoke_share($token);
    die "no such link\n" unless $n;
    $self->say(($self->dry_run ? 'would take back' : 'took back') . " the link $token");
    return 0;
}
# what is shared with people: the owner, the path, the address the owner named (never whose alias
# it is -- though the operator's JSON has the account behind it), since when; and taking one back
sub cmd_grants ($self, @args) {
    $self->getopts(\@args);
    my ($email) = @args;
    die "usage: hearth drive grants [<email>] [--json]\n" if @args > 1 || (defined $email && $email !~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/);
    die "the drive schema is not in place yet (sudo hearth apply)\n" unless $self->store->table_ok;
    my $a = defined $email ? ($self->identity->find($email) // die "no account $email\n") : undef;
    my @rows = @{ $self->store->all_grants($a ? $a->{account_id} : undef) };
    if ($self->opt('json')) { $self->json([ map { { %$_, grant_id => $_->{grant_id} + 0, account_id => $_->{account_id} + 0, grantee_id => $_->{grantee_id} + 0, created_at => "$_->{created_at}" } } @rows ]); return 0 }
    return $self->say(defined $email ? "$email shares nothing with anyone" : 'nothing is shared with anyone') // 0 unless @rows;
    $self->say(table([ 'ACCOUNT', 'PATH', 'KIND', 'WITH', 'SINCE', 'ID' ], map { [ $_->{email}, $_->{rel}, $_->{kind}, $_->{address}, _stamp($_->{created_at}), $_->{grant_id} ] } @rows));
    return 0;
}
sub cmd_ungrant ($self, @args) {
    my ($id) = @args;
    die "usage: hearth drive ungrant <id>   (the ID from hearth drive grants)\n" if @args != 1 || $id !~ /^\d{1,18}$/;
    die "the drive schema is not in place yet (sudo hearth apply)\n" unless $self->store->table_ok;
    my $g = $self->store->all_grants;
    my ($row) = grep { $_->{grant_id} == $id } @$g;
    die "no such grant\n" unless $row;
    $self->store->revoke_grant($id) unless $self->dry_run;
    $self->say(($self->dry_run ? 'would take back' : 'took back') . " $row->{rel} from $row->{address} ($row->{email} shared it)");
    return 0;
}

# the timer's work: every folder's trash loses what has sat there longer than trash_days
# (the usage total loses it too), and expired links go from the table. Once per pool: with a
# vip on the feature only the node that holds it works (the pool of one always does).
sub cmd_purge ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth drive purge\n" if @args;
    unless (Hearth::VIP::held($self)) { $self->say('drive: this node does not hold the drive vip ' . Hearth::VIP::of($self) . '; the node that does purges'); return 0 }
    my $days = $self->trash_days;
    my ($items, $bytes, $folders) = (0, 0, 0);
    my $table_ok = eval { $self->store->table_ok };
    for my $a (@{ $self->identity->list(all => 1) }) {
        my $dir = $self->folder($a->{account_id});
        next unless -d "$dir/.Trash";
        my ($i, $f, $b) = Hearth::Drive::Trash->new(home => $dir)->purge($days, dry_run => $self->dry_run);
        next unless $i;
        ($items, $bytes, $folders) = ($items + $i, $bytes + $b, $folders + 1);
        $self->store->add_usage($a->{account_id}, -$b, -$f) if $table_ok && !$self->dry_run;
    }
    # a converted account's trash is rows (007): what is older goes with its blobs, as the owner (only the owner may unlink on shared storage)
    if ($table_ok && eval { $self->store->tree_ok }) {
        my %email = map { $_->{account_id} => $_->{email} } @{ $self->identity->list(all => 1) };
        for my $id (@{ $self->store->accounts_with_old_trash($days) }) {
            my $dry = $self->dry_run;
            my $r = eval { $self->_as_owner(sub ($dbh) { my ($i, $f, $b) = Hearth::Drive::Store->new(dbh => $dbh, root => $self->root)->purge_trash($id, $days, dry_run => $dry); return { ok => 1, items => $i, files => $f, bytes => $b } }) } // { ok => 0, error => errmsg($@) };
            unless ($r->{ok}) { $self->say_err(($email{$id} // "account $id") . ': the trash purge failed: ' . ($r->{error} // 'unknown')); next }
            next unless $r->{items};
            ($items, $bytes, $folders) = ($items + $r->{items}, $bytes + $r->{bytes}, $folders + 1);
            $self->store->add_usage($id, -$r->{bytes}, -$r->{files}) unless $dry;
        }
    }
    my $links = $table_ok ? ($self->dry_run ? scalar grep { $_->{expired} } @{ $self->store->all_shares } : $self->store->drop_expired_shares) : 0;
    $self->say(sprintf('%s %d item%s (%.1f MB) from the trash of %d account%s (older than %d day%s), and %d expired link%s', $self->dry_run ? 'would drop' : 'dropped',
                       $items, $items == 1 ? '' : 's', $bytes / 1048576, $folders, $folders == 1 ? '' : 's', $days, $days == 1 ? '' : 's', $links, $links == 1 ? '' : 's'));
    return 0;
}

# ---- import: a directory tree from another system into the account's folder -------------------
# Relative paths and mtimes are kept; owner and modes become what the daemon would have made
# (hearth-drive:www-data, folders 2770, files 0660), so both doors read and write what came over.
# A symlink is neither followed nor copied (it may lead anywhere), a name starting with .Trash is
# the page's and is skipped, and a file that is there already stays unless --replace -- so an
# import can be run again after a partial one. Then the account's usage total is counted afresh.
sub cmd_import ($self, @args) {
    my $o = $self->getopts(\@args, 'into=s', 'replace');
    my ($email, $src) = @args;
    die "usage: hearth drive import <email> <dir> [--into <subfolder>] [--replace] [--dry-run]\n" if @args != 2 || $email !~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    die "$src is not a directory\n" unless -d $src && !-l $src;
    my @into = grep { length } split m{/+}, $o->{into} // '';
    die "usage: hearth drive import: --into must name a folder inside the account's folder (no '..', no dot names)\n" if grep { !Hearth::Drive::Trash::ok_name($_) } @into;
    my $a = $self->identity->find($email) or die "no account $email\n";
    die "$email is deleted; only an active or disabled account takes files\n" if $a->{status} eq 'deleted';
    my $dry = $self->dry_run;
    my ($uid, $gid) = ((getpwnam($self->service_user))[2], (getgrnam('www-data'))[2]);
    my $mkdir = sub ($dir) {           # a folder as the daemon makes one: setgid, group-writable, the daemon's
        return 0 if -d $dir;
        return 1 if $dry;
        mkdir $dir, 0770 or die "cannot create $dir: $!\n";
        chown $uid, $gid, $dir if defined $uid && defined $gid;
        chmod 02770, $dir;
        return 1;
    };
    my $dest = $self->folder($a->{account_id});
    my %n = (files => 0, bytes => 0, dirs => 0, existed => 0, skipped => 0);
    $n{dirs} += $mkdir->($dest);
    for (@into) { $dest .= "/$_"; $n{dirs} += $mkdir->($dest) }
    $src =~ s{/+$}{};
    require File::Find;
    require File::Copy;
    my $skip = sub ($rel, $why) { $n{skipped}++; $self->say("skipped $rel ($why)") };
    File::Find::find({ no_chdir => 1, preprocess => sub { sort @_ }, wanted => sub {
        my $p = $File::Find::name;
        return if $p eq $src;
        my $rel = substr($p, length($src) + 1);
        my $name = $rel =~ s{.*/}{}r;
        if ($name =~ /^\.Trash/) { $File::Find::prune = 1; return $skip->($rel, "the page's trash") }
        if (-l $p) { return $skip->($rel, 'a symlink: not followed') }
        my @st = stat $p or return $skip->($rel, "cannot read: $!");
        my $to = "$dest/$rel";
        if (-d _) { $n{dirs} += $mkdir->($to); return }
        return $skip->($rel, 'not a file') unless -f _;
        if (-e $to && !$o->{replace}) { $n{existed}++; $self->say("left alone $rel (there already; --replace overwrites)"); return }
        unless ($dry) {
            my $tmp = "$dest/" . ($rel =~ s{[^/]+$}{}r) . ".hearth-import.$$";
            my $ok = eval {
                File::Copy::copy($p, $tmp) or die "$!\n";
                chmod 0660, $tmp;
                chown $uid, $gid, $tmp if defined $uid && defined $gid;
                utime $st[8], $st[9], $tmp;                      # the file's own dates, not today's
                rename $tmp, $to or die "rename: $!\n";
                1;
            };
            unless ($ok) { my $e = errmsg($@); unlink $tmp; return $skip->($rel, "copy failed: $e") }
        }
        $n{files}++; $n{bytes} += $st[7];
        $self->say(($dry ? 'would copy ' : 'copied ') . $rel) if $self->opt('verbose');
    } }, $src);
    my $where = $email . "'s folder" . (@into ? ' (' . join('/', @into) . ')' : '');
    $self->say(sprintf('%s %d file%s (%.1f MB) and %d folder%s from %s into %s%s%s', $dry ? 'would copy' : 'copied', $n{files}, $n{files} == 1 ? '' : 's', $n{bytes} / 1048576, $n{dirs}, $n{dirs} == 1 ? '' : 's', $src, $where,
                       $n{existed} ? ", $n{existed} left alone" : '', $n{skipped} ? ", $n{skipped} skipped" : ''));
    unless ($dry) {
        my $u = $self->usage($a->{account_id}, force => 1);
        my $limit = (eval { $self->store->quota_for($a->{account_id}) }) // $self->quota_mb;
        $self->say(sprintf('%s: now using %.1f MB%s in %d file%s%s', $email, $u->{bytes} / 1048576, $limit ? ' of ' . size_text($limit) : '', $u->{files}, $u->{files} == 1 ? '' : 's',
                           $limit && $u->{bytes} > $limit * 1048576 ? ' -- OVER THE QUOTA: uploads are refused until room is made or the quota raised' : ''));
    }
    return $n{skipped} ? 1 : 0;
}

# ---- the layout on disk: convert | maintenance | fsck | export (docs/drive.md, "The layout on disk") -----------------------------
# Hearth::Drive::Convert does the work, one account at a time, AS THE FOLDER'S OWNER (the fork above: on shared storage root
# reads nothing). One conversion per suite at a time: the parent holds pg_advisory_xact_lock(hashtext('hearth.drive.convert'))
# in a transaction of its own for the whole run (PostgreSQL drops it when the connection ends, so a killed run holds nothing);
# a second node's convert waits features.db.lock_wait_seconds at it and then says who holds it. Reports are counts; the one
# exception is the renames (a name that differed only by case from another in its folder), which the operator must know.
sub _accounts_arg ($self, $email) {
    return defined $email ? ($self->identity->find($email) // die "no account $email\n") : grep { $_->{status} ne 'deleted' } @{ $self->identity->list(all => 1) };
}
sub _convert_lock ($self) {
    my $dbh = $self->dbh;
    my $wait = Hearth::DB::Schema::lock_wait_seconds($self->config->load);
    $dbh->begin_work;
    $dbh->do("SET LOCAL lock_timeout = '${wait}s'");
    eval { $dbh->do("SELECT pg_advisory_xact_lock(hashtext('hearth.drive.convert'))"); 1 }
        or do { my $e = $@; eval { $dbh->rollback }; die "waited $wait s: another node's hearth drive convert holds the lock -- let it finish, or raise features.db.lock_wait_seconds\n" if Hearth::DB::Schema::lock_timed_out($e); die $e };
    return 1;
}
sub _convert_unlock ($self) { eval { $self->dbh->commit }; return 1 }
sub _report_line ($email, $r, $back = 0, $dry = 0) {
    return "$email: $r->{skipped}" if $r->{skipped};
    my $verb = $dry ? ($back ? 'would move back' : 'would convert') : ($back ? 'moved back' : 'converted');
    my $line = sprintf('%s: %s %s folder%s, %s file%s (%s), %s trash entr%s', $email, $verb, _n($r->{folders}), $r->{folders} == 1 ? '' : 's', _n($r->{files}), $r->{files} == 1 ? '' : 's', sprintf('%.1f MB', $r->{bytes} / 1048576), _n($r->{trash}), $r->{trash} == 1 ? 'y' : 'ies');
    $line .= sprintf(', %d rename%s', scalar @{ $r->{renames} }, @{ $r->{renames} } == 1 ? '' : 's') if $r->{renames} && @{ $r->{renames} };
    $line .= ", $r->{set_aside} set aside under lost/" if $r->{set_aside};
    $line .= ", $r->{missing} missing" if $r->{missing};
    $line .= ", $r->{shares_dropped} link" . ($r->{shares_dropped} == 1 ? '' : 's') . ' dropped' if $r->{shares_dropped};
    $line .= ", $r->{grants_dropped} grant" . ($r->{grants_dropped} == 1 ? '' : 's') . ' dropped' if $r->{grants_dropped};
    $line .= ", $r->{leftovers} entr" . ($r->{leftovers} == 1 ? 'y' : 'ies') . ' could not be removed' if $r->{leftovers};
    $line .= $dry ? '' : ", $r->{seconds} s";
    return $line;
}
sub cmd_convert ($self, @args) {
    my $o = $self->getopts(\@args, 'account=s', 'back');
    die "usage: hearth drive convert [--account <email>] [--dry-run] [--back]\n" if @args;
    die "the drive schema is not in place yet (sudo hearth apply)\n" unless $self->store->tree_ok;
    my @accounts = $self->_accounts_arg($o->{account});
    my $dry = $self->dry_run;
    $self->say('maintenance is off: the page and WebDAV are answering while the files move (sudo hearth drive maintenance on first, unless this is a quiet hour)') if !$dry && !$self->store->maintenance_on;
    $self->_convert_lock;
    my ($bad, @rows) = (0);
    my %sum = (folders => 0, files => 0, bytes => 0, trash => 0, renames => 0, accounts => 0);
    for my $a (@accounts) {
        my $id = $a->{account_id};
        my $r = eval { $self->_as_owner(sub ($dbh) {
            my $store = Hearth::Drive::Store->new(dbh => $dbh, root => $self->root);
            return $o->{back} ? Hearth::Drive::Convert::back($store, $id, dry_run => $dry) : Hearth::Drive::Convert::convert($store, $id, dry_run => $dry);
        }, fresh => 1) } // { ok => 0, error => errmsg($@) };
        push @rows, { email => $a->{email}, account_id => $id + 0, %$r };
        unless ($r->{ok}) { $bad++; $self->say_err("$a->{email}: the conversion stopped: " . ($r->{error} // 'unknown') . ($o->{back} ? '' : ' -- run it again: it goes on where it stopped')); next }
        $self->say(_report_line($a->{email}, $r, $o->{back}, $dry));
        $self->say(sprintf('  %s %s -> %s (%s)', $dry ? 'would rename' : 'renamed', $_->[0], $_->[1], $_->[2])) for @{ $r->{renames} // [] };
        next if $r->{skipped};
        $sum{accounts}++; $sum{$_} += $r->{$_} for qw(folders files bytes trash); $sum{renames} += @{ $r->{renames} // [] };
    }
    $self->_convert_unlock;
    $self->say(sprintf('%d account%s: %s folder%s, %s file%s (%.1f MB), %s trash entr%s%s', $sum{accounts}, $sum{accounts} == 1 ? '' : 's', _n($sum{folders}), $sum{folders} == 1 ? '' : 's', _n($sum{files}), $sum{files} == 1 ? '' : 's', $sum{bytes} / 1048576, _n($sum{trash}), $sum{trash} == 1 ? 'y' : 'ies', $sum{renames} ? ", $sum{renames} rename" . ($sum{renames} == 1 ? '' : 's') : '')) if @rows > 1;
    # a full run records the suite's layout: an account made from now on is born in it (Store::suite_layout)
    if (!$dry && !$o->{account}) { eval { $self->store->set_suite_layout($o->{back} ? 'tree' : 'blobs-v1') }; $self->say($@ ? "could not record the suite's layout: " . errmsg($@) : ($o->{back} ? "the suite's layout is tree again" : "the suite's layout is blobs-v1 from now on: a new account's folder is born converted")) }
    $self->say('next: hearth drive fsck, then hearth drive maintenance off') if !$dry && !$o->{back} && $sum{accounts};
    $self->json(\@rows) if $self->opt('json');
    return $bad ? 1 : 0;
}

sub cmd_maintenance ($self, @args) {
    $self->getopts(\@args);
    my ($what) = @args;
    die "usage: hearth drive maintenance on|off|status\n" if @args != 1 || $what !~ /^(?:on|off|status)$/;
    die "the drive schema is not in place yet (sudo hearth apply)\n" unless $self->store->table_ok;
    if ($what ne 'status') { $self->store->set_maintenance($what eq 'on' ? 1 : 0) unless $self->dry_run }
    my $on = $self->dry_run && $what ne 'status' ? ($what eq 'on' ? 1 : 0) : $self->store->maintenance_on;
    if ($self->opt('json')) { $self->json({ maintenance => ($on ? JSON::PP::true() : JSON::PP::false()) }); return 0 }
    $self->say($on ? 'drive maintenance is on: the page and the API answer 503 "' . Hearth::Drive::Store::MAINTENANCE_TEXT . '" (Retry-After ' . Hearth::Drive::Store::MAINTENANCE_RETRY . ' s) on every drive node within five seconds'
                   : 'drive maintenance is off');
    return 0;
}

sub cmd_fsck ($self, @args) {
    my $o = $self->getopts(\@args, 'fix', 'account=s');
    die "usage: hearth drive fsck [--fix] [--account <email>] [--json]\n" if @args;
    die "the drive schema is not in place yet (sudo hearth apply)\n" unless $self->store->tree_ok;
    my @accounts = $self->_accounts_arg($o->{account});
    my $fix = ($o->{fix} && !$self->dry_run) ? 1 : 0;
    my ($bad, @rows) = (0);
    for my $a (@accounts) {
        my $id = $a->{account_id};
        my $r = eval { $self->_as_owner(sub ($dbh) { my $f = Hearth::Drive::Convert::fsck(Hearth::Drive::Store->new(dbh => $dbh, root => $self->root), $id, fix => $fix); $f->{ok} //= 1; $f }) } // { ok => 0, error => errmsg($@) };
        push @rows, { email => $a->{email}, account_id => $id + 0, %$r };
        if (defined $r->{error}) { $bad++; $self->say_err("$a->{email}: the check failed: $r->{error}"); next }
        next if ($r->{layout} // '') eq 'none';
        if ($r->{layout} ne 'blobs-v1') { $self->say("$a->{email}: the tree layout, nothing to check") if $o->{account}; next }
        $bad++ unless $r->{ok};
        $self->say(sprintf('%s: %s file%s checked, %d missing, %d size mismatch%s, %d orphan blob%s, %d stale tmp write%s, %d stray entr%s%s%s%s', $a->{email}, _n($r->{files}), $r->{files} == 1 ? '' : 's', $r->{missing}, $r->{size_mismatch}, $r->{size_mismatch} == 1 ? '' : 'es',
                           $r->{orphans}, $r->{orphans} == 1 ? '' : 's', $r->{tmp_old}, $r->{tmp_old} == 1 ? '' : 's', $r->{strays}, $r->{strays} == 1 ? 'y' : 'ies', $r->{lost} ? ", $r->{lost} under lost/" : '', $r->{fixed} ? ", $r->{fixed} fixed" : '', $r->{ok} ? ' -- ok' : ($fix ? '' : ' -- --fix sets orphans aside and drops stale writes')));
    }
    my @checked = grep { ($_->{layout} // '') eq 'blobs-v1' && !defined $_->{error} } @rows;
    $self->say('nothing to check: no account is in the blobs-v1 layout yet (hearth drive convert)') unless grep { ($_->{layout} // '') eq 'blobs-v1' } @rows;
    # the counts of a whole run (every account, not --account) are kept in drive.settings for the daemon's metrics (hearth_drive_orphans,
    # hearth_drive_tmp_stale) and the doctor; what --fix fixed is gone from the counts, so a run after --fix records what is left
    if (@checked && !defined $o->{account} && !$self->dry_run) {
        my %sum = (accounts => scalar @checked, ok => ((grep { !$_->{ok} } @checked) ? 0 : 1));
        for my $k (qw(files missing size_mismatch orphans strays lost fixed)) { $sum{$k} = 0; $sum{$k} += $_->{$k} // 0 for @checked }
        $sum{tmp_stale} = 0; $sum{tmp_stale} += $_->{tmp_old} // 0 for @checked;
        $sum{$_} = $sum{$_} - ($fix ? 0 : 0) for qw(orphans tmp_stale);
        if ($fix) { $sum{orphans} = 0; $sum{tmp_stale} = 0 }      # --fix set the orphans aside and dropped the stale writes: none are left
        eval { $self->store->set_fsck_result(\%sum); 1 } or $self->say_err('the fsck counts could not be recorded: ' . errmsg($@));
    }
    $self->json(\@rows) if $self->opt('json');
    return $bad ? 1 : 0;
}

sub cmd_export ($self, @args) {
    $self->getopts(\@args);
    my ($email, $dest) = @args;
    die "usage: hearth drive export <email> <dir>\n" if @args != 2 || $email !~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/ || $dest !~ m{^/};
    my $a = $self->identity->find($email) or die "no account $email\n";
    die "$dest exists and is not a directory\n" if -e $dest && !-d $dest;
    if (-d $dest) { opendir my $dh, $dest or die "cannot read $dest: $!\n"; my @e = grep { $_ ne '.' && $_ ne '..' } readdir $dh; closedir $dh; die "$dest is not empty\n" if @e }
    if ($self->dry_run) { $self->say("would write the files of $email under $dest"); return 0 }
    unless (-d $dest) { make_path($dest); chmod 0700, $dest }
    # the owner does the reading and so the writing: the directory is made over to it
    my ($uid, $gid) = $self->owner_ids;
    chown $uid, $gid, $dest if $> == 0 && defined $uid && defined $gid && $uid != 0;
    my $id = $a->{account_id};
    my $r = eval { $self->_as_owner(sub ($dbh) { my $e = Hearth::Drive::Convert::export(Hearth::Drive::Store->new(dbh => $dbh, root => $self->root), $id, $dest); $e->{ok} = 1; $e }) } // { ok => 0, error => errmsg($@) };
    die "the export failed: " . ($r->{error} // 'unknown') . "\n" unless $r->{ok};
    if ($self->opt('json')) { $self->json({ email => $email, dir => $dest, %$r }); return 0 }
    $self->say(sprintf('exported %s file%s (%.1f MB) in %s folder%s and %s trash entr%s from %s (%s layout) to %s%s', _n($r->{files}), $r->{files} == 1 ? '' : 's', $r->{bytes} / 1048576, _n($r->{folders}), $r->{folders} == 1 ? '' : 's', _n($r->{trash}), $r->{trash} == 1 ? 'y' : 'ies', $email, $r->{layout}, $dest,
                       $r->{missing} ? " -- $r->{missing} file" . ($r->{missing} == 1 ? ' has' : 's have') . ' no bytes in the store (hearth drive fsck)' : ''));
    return $r->{missing} ? 1 : 0;
}

# ---- hearth account deprovision --purge, and the admin page's drive.purge-account: the account's folder --------------------
# The folder is named by the account id (the quota, links, grants and usage rows go by cascade from the account row), so the
# row is looked up by the address -- and when it is gone already (the admin page deletes the account first and queues the
# purge for the drive nodes), %o{account_id} names the folder. On a shared store root cannot read (hearth-drive:www-data
# 2770, root squashed by the server) the looks and the removal go through the daemon's user (Hearth::Storage::dir_exists /
# dir_kb / remove_dir: runuser when we are root and the user exists, in-process otherwise). Only <root>/<id> is ever removed.
sub _account_id ($self, $email, %o) {
    my $a = eval { $self->identity->find($email) };
    return ($a->{account_id}, $a) if $a;
    return ($o{account_id} + 0, undef) if defined $o{account_id} && $o{account_id} =~ /^\d+$/;
    return ();
}
sub account_objects ($self, $email, %o) {
    my ($id, $a) = $self->_account_id($email, %o) or return ();
    my $dir = $self->folder($id);
    return () unless Hearth::Storage::dir_exists($self, $self->service_user, $dir, %o);
    if ($a) {   # the running total (counted when missing or stale)
        my $u = $self->usage($id);
        return ({ what => 'files', path => $dir, detail => sprintf('%s (%d file%s, %.1f MB)', $dir, $u->{files}, $u->{files} == 1 ? '' : 's', $u->{bytes} / 1048576) });
    }
    my $kb = Hearth::Storage::dir_kb($self, $self->service_user, $dir, %o);   # no row to count into for an account that is gone: the folder itself
    return ({ what => 'files', path => $dir, detail => sprintf('%s (%s, the account row is gone)', $dir, defined $kb ? sprintf('%.1f MB', $kb / 1024) : 'size unknown') });
}
sub account_purge ($self, $email, %o) {
    my ($id, $a) = $self->_account_id($email, %o) or return ();
    my ($obj) = $self->account_objects($email, %o) or return ();
    my $dir = $obj->{path};
    die "refusing to remove $dir: not an account's folder under " . $self->root . "\n" unless $dir =~ m{^\Q${\ $self->root}\E/\d+$};
    Hearth::Storage::remove_dir($self, $self->service_user, $dir, %o);
    eval { $self->store->forget_usage($id) };    # the row says 0 either way; the account row takes it along (or took it already)
    return ("removed the $obj->{what} $obj->{detail}");
}
# the admin page (docs/login.md "Features"; the worker is hearth fleet requests, docs/fleet.md): drive.purge-account { email, account_id }
sub admin_requests ($self) {
    return ('drive.purge-account' => { summary => "remove a deleted account's folder from the drive", code => 'request_purge_account' });
}
sub request_purge_account ($self, $args = {}) {
    my $email = $args->{email} // die "drive.purge-account: no email given\n";
    die "drive.purge-account: '$email' is not an email address\n" unless $email =~ /^[^\s@\/]+@[^\s@\/]+$/;
    my @gone = $self->account_purge($email, account_id => $args->{account_id});
    return @gone if @gone;
    my ($id) = $self->_account_id($email, account_id => $args->{account_id});
    die "drive.purge-account: $email has no account row any more and no account_id was given: the folder cannot be named\n" unless defined $id;
    return ("no folder for $email under " . $self->root . ' on this node');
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
    push @changed, Hearth::Storage::requires_mounts($self, $self->unit, $self->root, 0);
    return @changed;
}

1;
