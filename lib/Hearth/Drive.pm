package Hearth::Drive;
use v5.36;
use parent 'Hearth::Daemon';
use File::Path qw(make_path);
use JSON::PP ();
use Hearth::DB::Client;
use Hearth::DB::Schema;
use Hearth::Identity::Store;
use Hearth::Drive::Store;
use Hearth::Drive::Index;
use Hearth::Drive::Convert;
use POSIX ();
use Hearth::Storage;
use Hearth::VIP;
use Hearth::Util qw(slurp spew_atomic write_secret table errmsg parse_size size_text bool DEFAULT_QUOTA);
use Hearth::Drive::Crypt;

# Feature module `drive`: files, one folder per account, at drive.<base_domain>.
#   the page      https://drive.<bd>/        Hearth::Drive::App (hearth-drive.service): browse, upload,
#                                            download, folders, rename, move, delete (to a trash), several at
#                                            once (trash, move, share, download as one zip), share by link
#                                            or with another account (it sees it under "Shared with me",
#                                            read-only) -- behind the login (cookie)
#   WebDAV        https://webdav.<bd>/       the webdav feature's daemon (docs/webdav.md), on the same rows and
#                                            blobs; this site's /dav/ is proxied to it when the feature is on
#                                            the node (what people mounted before keeps working) and answers
#                                            503 with the words to enable it when it is not
#   a link        https://drive.<bd>/s/<token>   PUBLIC: a file or folder its owner shared, no account needed
# The names and the tree are rows of drive.items in the suite's database; the bytes are blobs under
# <root>/<account_id>/blobs/ (the id, never the address: stable, and safe in a path; docs/drive.md "The layout on
# disk"). The daemons (hearth-drive, hearth-webdav) run as hearth-drive and own everything under the root; nginx
# (group www-data) reads the blobs to serve downloads by X-Accel-Redirect and writes nothing: the root is 2750, the
# directories 2750, the blobs 0640, tmp/ and lost/ the daemon's alone (Hearth::Drive::Store). The backup feature
# archives the root, `hearth account deprovision --purge` removes the account's folder (its quota, links, rows and
# grants -- what it shared and what was shared with it -- go with the account row, ON DELETE CASCADE).
#
#   features:
#     drive:
#       enabled: true
#       listen: http://127.0.0.1:8083   # where the page's daemon listens (loopback; nginx proxies to it)
#       root: /srv/hearth/drive          # where the blobs live (a drop-in lets the daemon write there)
#       max_file_mb: 2048                # the biggest single upload, either door
#       max_zip_mb: 2048                 # the most a Download of several items (one zip, streamed) may add up to
#       page_rows: 200                   # the rows of a folder on one page (a pager and Previous/Next beyond; the quick view still steps through the whole folder)
#       quota: 1T                        # everyone's folder limit (10G, 500M, 1T; 0 = unlimited; a terabyte unless set); drive.quotas overrides per account
#       trash_days: 30                   # what was deleted is dropped from the trash after this many days
#       upload_part_mb: 32               # a part of an upload in parts (the API's drive-upload-start: a file too big for one request)
#       encrypt: false                   # true: new files are written encrypted at rest (docs/drive.md "Encryption at rest"); the
#                                        # apply makes /etc/hearth/secrets/drive.key (0640 root:hearth-drive), hearth export carries it,
#                                        # and `hearth drive encrypt` turns the files already there over
#       storage: auto                    # local | shared | auto: is the root on storage other nodes share (docs/drive.md,
#                                        # "Several drive nodes"; Hearth::Storage) -- auto looks at what is mounted there
#
#   hearth drive status | url
#   hearth drive accounts [--json]     who has files: how many, how much, the limit, the trash, the layout -- never the names
#   hearth drive quota <email> [<size>|default]   one account's limit and use
#   hearth drive shares [<email>] [--json]   every public link;  hearth drive unshare <token>  take one back
#   hearth drive grants [<email>] [--json]   what is shared with whom;  hearth drive ungrant <id>  take one back
#   hearth drive purge                 drop what has sat in the trash longer than trash_days, expired links, and uploads in parts left unfinished for a day (the timer)
#   hearth drive index [--account <email>] [--full] [--status] [--json]   read what the files say about themselves (camera, date, people,
#                                      tags, a document's title ...) into drive.metadata, for every file row the extractor has not
#                                      reached yet (the nightly timer; docs/drive.md, "Metadata and the index")
#   hearth drive import <email> <dir> [--into <subfolder>] [--replace] [--dry-run]   a directory tree from another system into the account's drive (rows + blobs)
#   hearth drive convert [--account <email>] [--dry-run]   a folder still in the old tree layout (a suite upgraded from 0.98) -> blobs-v1 (docs/drive.md)
#   hearth drive maintenance on|off|status   while on, the page, WebDAV and the API answer 503 "back in a few minutes" (for the conversion)
#   hearth drive fsck [--fix] [--account <email>] [--json]   every file row has its blob and the size matches, every blob has a row, the modes
#                                      are the store's; --fix removes stale tmp/ writes, sets orphan blobs aside under lost/ (never deletes them), tightens the modes
#   hearth drive export <email> <dir>  the account's files as files, with their names, the trash under Trash/
#   hearth drive encrypt [--account <email>] [--back] [--dry-run]   every blob of the account(s) encrypted with the suite's key (or,
#                                      --back, decrypted), in place, resumable; under maintenance (docs/drive.md "Encryption at rest")
#
# What a folder uses is the sum of its file rows, the trash included (Hearth::Drive::Store::usage; Hearth::Quotas::usage_source
# for the login nodes and the API), so every reader agrees without a running total. Every verb that reads the store itself
# (convert, fsck, export, import, index) does so AS THE FOLDER'S OWNER (_as_owner: on shared storage root reads nothing);
# accounts, status and quota read rows alone.

sub init ($self, %o) { $self->SUPER::init(%o); $self->{connect} = $o{connect}; $self->{migrate} = $o{migrate} }
sub default_port   ($self) { return 8083 }
sub site_auth      ($self) { return 1 }
sub service_groups ($self) { return ('www-data', 'hearth-drive') }      # www-data: nginx reads the blobs; hearth-drive: the drive key
# who owns the root: the daemon's user, nginx's group (a test passes owner_ids => [uid, gid])
sub owner_ids ($self) { return @{ $self->{owner_ids} } if $self->{owner_ids}; return ((getpwnam($self->service_user))[2], (getgrnam('www-data'))[2]) }
# Inside an unprivileged container, root cannot change the owner of a bind-mounted network share it does not own
# (the server sees the container's root as an ordinary uid), so on shared storage the owner is set on the storage
# side -- the lab's first drive pool answered 500 to every upload until it was.
sub owner_fix ($self) {
    my ($uid, $gid) = $self->owner_ids;
    return 'on shared storage set it on the storage side: owner ' . $self->service_user . ' (uid ' . ($uid // '?') . '), group www-data (gid ' . ($gid // '?')
         . '), mode 2750 (a container adds its uid offset to both, 100000 by default)';
}
use constant DEFAULT_ROOT => '/srv/hearth/drive';
use constant ROOT_MODE => Hearth::Drive::Store::MODE_ROOT;     # 2750: the daemon's, read by nginx, written by nobody else
sub root ($self) { return $ENV{HEARTH_DRIVE_ROOT} // $self->fcfg->{root} // DEFAULT_ROOT }
sub max_file_mb ($self) { return $self->fcfg->{max_file_mb} // 2048 }
sub trash_days  ($self) { return $self->fcfg->{trash_days} // 30 }
sub quota_mb ($self) { my $q = $self->fcfg->{quota} // DEFAULT_QUOTA; return 0 if $q =~ /^(0|unlimited|none)$/i; return parse_size($q) // parse_size(DEFAULT_QUOTA) }   # a terabyte unless set
sub nginx_snippet { return $ENV{HEARTH_NGINX_CONFD} // '/etc/nginx/conf.d/hearth-drive.conf' }     # what 0.98 and before wrote (nginx's dav lock table); removed on apply
sub dropin_path   { return ($ENV{HEARTH_SYSTEMD_DIR} // '/etc/systemd/system') . '/hearth-drive.service.d/hearth-root.conf' }

sub verbs ($self) {
    return (
        $self->SUPER::verbs,
        { name => 'accounts', args => '[--json]', summary => 'who has files: how many, how much, the limit, the trash, the layout (never the names)', code => 'cmd_accounts', root => 1, read => 1 },
        { name => 'quota', args => '<email> [<size>|default]', summary => 'a folder\'s limit and use; set one (10G, 500M, 1T, 0 = unlimited) or go back to the default', code => 'cmd_quota', root => 1 },
        { name => 'shares', args => '[<email>] [--json]', summary => 'the public links: whose, what, until when, how often fetched', code => 'cmd_shares', root => 1, read => 1 },
        { name => 'unshare', args => '<token>', summary => 'take a public link back', code => 'cmd_unshare', root => 1 },
        { name => 'grants', args => '[<email>] [--json]', summary => 'what is shared with whom: whose, what, with which address, since when', code => 'cmd_grants', root => 1, read => 1 },
        { name => 'ungrant', args => '<id>', summary => 'take back what was shared with a person', code => 'cmd_ungrant', root => 1 },
        { name => 'index', args => '[--account <email>] [--full] [--status] [--json]', summary => 'read what the files say about themselves into the index, for every file the extractor has not reached (what the nightly timer runs); --status shows it', code => 'cmd_index', root => 1 },
        { name => 'purge', summary => 'drop what has sat in the trash longer than trash_days, expired links, and uploads in parts left unfinished for a day (what the timer runs)', code => 'cmd_purge', root => 1 },
        { name => 'import', args => '<email> <dir> [--into <subfolder>] [--replace] [--dry-run]', summary => 'copy a directory tree into the account\'s drive: paths and mtimes kept; what is there already is left alone', code => 'cmd_import', root => 1 },
        { name => 'convert', args => '[--account <email>] [--dry-run]', summary => 'move a folder still in the old tree layout (a suite upgraded from 0.98) to blobs-v1: the bytes under ids on the disk, the names in the database; one node at a time, resumable', code => 'cmd_convert', root => 1 },
        { name => 'maintenance', args => '<on|off|status>', summary => 'while on, the page, WebDAV and the API answer 503 "Drive is being upgraded, back in a few minutes" (for the conversion)', code => 'cmd_maintenance', root => 1 },
        { name => 'fsck', args => '[--fix] [--verify] [--account <email>] [--json]', summary => 'the blobs against the rows: every file has its bytes and the size matches (an encrypted one by its header and the arithmetic), every blob has a row, the modes are the store\'s; --fix drops stale tmp writes, sets orphan blobs aside under lost/ and tightens the modes; --verify reads every byte back (decrypting) and compares the sha256 where one is kept', code => 'cmd_fsck', root => 1 },
        { name => 'encrypt', args => '[--account <email>] [--back] [--dry-run]', summary => 'encrypt every blob already on the disk with the suite\'s drive key (features.drive.encrypt), in place and resumable, under hearth drive maintenance on; --back decrypts them again', code => 'cmd_encrypt', root => 1 },
        { name => 'export', args => '<email> <dir>', summary => 'write the account\'s files as files under <dir>, with their names, the trash under Trash/', code => 'cmd_export', root => 1 },
    );
}

sub dbh ($self) {
    return $self->{dbh} //= $self->{connect} ? $self->{connect}->($self->config->load) : Hearth::DB::Client->connect($self->config->load);
}
sub identity ($self) { return $self->{identity} //= Hearth::Identity::Store->new(dbh => $self->dbh) }
sub store    ($self) { return $self->{store}    //= $self->new_store($self->dbh) }
sub index_store ($self) { return $self->{index}   //= Hearth::Drive::Index->new(dbh => $self->dbh) }
# a store for a verb's work (in the child that became hearth-drive: the suite key read as root before the fork rides along)
sub new_store ($self, $dbh) { return Hearth::Drive::Store->new(dbh => $dbh, root => $self->root, encrypt => $self->encrypting, key => $self->suite_key) }

# ---- the drive key (encryption at rest: docs/drive.md; Hearth::Drive::Crypt has the format) -----------------------------------------
# /etc/hearth/secrets/drive.key, 64 hexadecimal characters (32 random bytes), 0640 root:hearth-drive: the group the drive and the
# webdav daemons' user is in, so they read it and no other daemon of Hearth does. Made on the first apply with features.drive.encrypt
# on -- but never where the suite's database holds account keys already: those were wrapped by the suite's key, which a new one
# would not open; the key comes from another node then (hearth export | hearth import) or from the backup of /etc/hearth.
use constant KEY_GROUP => 'hearth-drive';
sub key_path { return Hearth::Daemon::secrets_dir() . '/drive.key' }
sub encrypting ($self) { return bool($self->fcfg->{encrypt}) ? 1 : 0 }
# the key's 32 bytes as root reads them (cached; undef when there is none)
sub suite_key ($self) { return $self->{suite_key} //= eval { Hearth::Drive::Crypt::key_from_text(slurp(key_path())) } }
# the group, before the user is made or brought up to date (the webdav feature calls it too)
sub ensure_key_group ($mod) {
    return () if defined getgrnam(KEY_GROUP);
    $mod->_run('groupadd', '--system', Hearth::Storage::gid_args(KEY_GROUP), KEY_GROUP) unless $mod->dry_run;
    return ('created group ' . KEY_GROUP . ' (its members read the drive key)');
}
# the key file when encryption is on (made if missing and the database holds no account key), its owner and mode either way
sub ensure_key ($mod, $on, $count_keys) {
    my @changed;
    my $f = key_path();
    if (!-f $f && $on) {
        my $n = eval { $count_keys->() };
        if (!defined $n) { push @changed, "features.drive.encrypt is on but the suite's database did not answer: the drive key is made on the next apply" }
        elsif ($n > 0) { push @changed, "features.drive.encrypt is on and $f is MISSING, while $n account key" . ($n == 1 ? ' was' : 's were') . " made with the suite's drive key: not making a new one (it would open nothing) -- bring it here: hearth export on a drive node | sudo hearth import here, or restore /etc/hearth from the backup" }
        else {
            unless ($mod->dry_run) { require Hearth::Drive::Crypt; write_secret($f, Hearth::Drive::Crypt::key_to_text(Hearth::Drive::Crypt::random_key())) }
            push @changed, "made the drive key ($f; hearth export carries it to the other drive and webdav nodes -- keep an export in the password manager: without the key the encrypted files are lost)";
        }
    }
    my $gid = (getgrnam(KEY_GROUP))[2];
    if (-f $f && defined $gid) {
        my @st = stat $f;
        if (($st[2] & 07777) != 0640 || $st[5] != $gid || $st[4] != 0) {
            unless ($mod->dry_run) { chown 0, $gid, $f; chmod 0640, $f }
            push @changed, 'the drive key readable by the drive daemons (0640 root:' . KEY_GROUP . ')';
        }
    }
    return @changed;
}
# what the doctor says about the key: problems (a list) -- with encryption on, or with account keys in the database (encrypted
# files somewhere in the suite), a key that is missing, loose, or not the one the account keys were wrapped with
sub key_problems ($self) {
    my $counts = eval { $self->store->encryption_counts } // { keys => 0, accounts => 0 };
    return [] unless $self->encrypting || $counts->{keys};
    my $f = key_path();
    my $why = $self->encrypting ? 'features.drive.encrypt is on' : "$counts->{keys} account" . ($counts->{keys} == 1 ? ' has' : 's have') . ' encrypted files';
    return [ "$why but the drive key $f is missing: the encrypted files cannot be read (nor new files written) until it is back -- hearth export on a drive node | sudo hearth import here, or restore /etc/hearth from the backup (docs/drive.md \"Encryption at rest\")" ] unless -f $f;
    my @st = stat $f;
    my $gid = (getgrnam(KEY_GROUP))[2];
    my @p;
    push @p, sprintf('the drive key %s is mode %04o owner %d group %d, not 0640 root:%s: the daemons cannot read it or others can (sudo hearth apply sets it)', $f, $st[2] & 07777, $st[4], $st[5], KEY_GROUP)
        if ($st[2] & 07777) != 0640 || $st[4] != 0 || !defined $gid || $st[5] != $gid;
    my $key = eval { Hearth::Drive::Crypt::key_from_text(slurp($f)) };
    return [ @p, "the drive key $f is not a key (64 hexadecimal characters): the encrypted files cannot be read until the suite's key is back (hearth export | hearth import)" ] unless $key;
    if ($counts->{keys}) {
        my $row = eval { $self->dbh->selectrow_arrayref('SELECT account_id, wrapped FROM drive.keys ORDER BY key_id LIMIT 1') };
        push @p, "the drive key $f is not the one the suite's account keys were made with: the encrypted files cannot be read until the suite's key is back (hearth export | hearth import from a node that reads them)"
            if $row && !eval { Hearth::Drive::Crypt::unwrap($key, $row->[0], $row->[1]); 1 };
    }
    return \@p;
}

# the schema (drive.quotas, shares, grants, the index, the settings, the tree): before the daemon first starts, and on every apply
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

# the site: the page behind the login, /dav/ for what was mounted before the webdav feature, /s/ open to anyone with a link,
# and the one internal location nginx serves the blobs from. /dav/ goes to the webdav feature's daemon when that feature is
# enabled on this node (Hearth::WebDAV, docs/webdav.md: the same share as webdav.<base_domain>; X-Hearth-Prefix puts /dav back
# on every href), else answers 503 with the words to enable it -- nginx's own dav module served names on the disk, and there
# are none any more.
sub http_sites ($self) {
    my ($root, $max) = ($self->root, int $self->max_file_mb);
    my $listen = $self->listen =~ s{/+$}{}r;
    my $dav = $self->config->is_enabled('webdav') ? $self->dav_proxy_block : $self->dav_off_block;
    # /s/ is public: no auth_request, the same proxy headers as the rest of the site, and the identity headers emptied (nginx
    # drops a header set to ""), so a visitor cannot forge one.
    # A download is served by nginx itself: the daemon answers with the headers (Content-Type, Content-Disposition with the real
    # name, ETag, the quick view's policy) and X-Accel-Redirect to the internal location over the root (Hearth::Drive::Store::
    # blob_location: the webdav site carries the same one), nginx does sendfile and the ranges. The daemon only does so when the
    # request came through nginx -- the site says so with X-Hearth-Accel: 1 (proxy_headers below, and in /s/); reached without
    # nginx (tests) it streams the file itself. add_header in a location replaces the server's, so the safety headers are said
    # again there; the ETag is the daemon's (nginx's own is off), the policy and the no-store come from the daemon's answer.
    my $extra = <<"EOT";
    client_max_body_size ${max}m;
    proxy_request_buffering off;
EOT
    $extra .= Hearth::Drive::Store::blob_location($root) . $dav . <<"EOT";
    location /s/ {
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
# /dav/ to the webdav daemon (the request URI as it came, the daemon strips the prefix it is told of), /dav to /dav/
sub dav_proxy_block ($self) {
    require Hearth::WebDAV;
    my $wd = Hearth::WebDAV::listen_of($self->config->load);
    return <<"EOT";
    location = /dav {
        return 301 /dav/;
    }
    location /dav/ {
        auth_request off;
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
# no webdav feature on this node: the old door says in one line what serves it now (no auth_request: a client that mounted
# this address must read the words, not a login redirect)
use constant DAV_OFF_TEXT => 'WebDAV is served by the webdav feature: sudo hearth enable webdav';
sub dav_off_block ($self) {
    my $text = DAV_OFF_TEXT;
    return <<"EOT";
    location /dav {
        auth_request off;
        default_type text/plain;
        return 503 "$text\\n";
    }
EOT
}

# Before the daemon starts: the user (in www-data), the root (2750 hearth-drive:www-data, tightened from the 2770 of
# the tree layout -- as the owner when root cannot, on a share that squashes root), the snippet an older hearthd wrote for
# nginx's dav module removed, a drop-in when the root is not the default, and on shared storage a RequiresMountsFor= on
# the unit. A root that is to be shared but has nothing mounted at it stops the apply here: the daemon must not start
# into an empty mountpoint.
sub prepare ($self) {
    my $root = $self->root;
    if (my $p = Hearth::Storage::mount_problem($self, $root)) { die "$p\n" }
    my $shared = Hearth::Storage::shared($self, $root);
    my @changed = ensure_key_group($self);         # before the user: it joins the group the drive key is read through
    push @changed, $self->SUPER::prepare;
    my @m = eval { $self->migrate };               # no database yet: reconcile tries again, after the units
    $self->{migrated} = 1 unless $@;
    push @changed, @m;
    push @changed, ensure_key($self, $self->encrypting, sub { $self->store->keys_ok ? $self->store->encryption_counts->{keys} : 0 });
    my ($uid, $gid) = $self->owner_ids;
    if (!-d $root) {
        make_path($root) unless $self->dry_run;
        push @changed, "created $root";
    }
    if (-d $root && defined $uid && defined $gid) {
        my @st = stat $root;
        if ($st[4] != $uid || $st[5] != $gid || ($st[2] & 07777) != ROOT_MODE) {
            my $ok = 1;
            unless ($self->dry_run) {
                $ok = (($st[4] == $uid && $st[5] == $gid) || chown($uid, $gid, $root)) && chmod(ROOT_MODE, $root) ? 1 : 0;
                # root cannot chmod a share that squashes it; the owner can (the uid is the same everywhere: pinned)
                $ok = $self->_as_owner(sub ($dbh) { return { ok => (chmod(ROOT_MODE, $root) ? 1 : 0) } }, nodb => 1)->{ok} if !$ok && $st[4] == $uid && $st[5] == $gid;
            }
            push @changed, $ok ? "$root owned by " . $self->service_user . ':www-data, mode ' . sprintf('%04o', ROOT_MODE) . ' (the daemon\'s; nginx reads the blobs, writes nothing)'
                               : "$root is owned by $st[4]:$st[5] mode " . sprintf('%04o', $st[2] & 07777) . ' and could not be changed from here -- ' . $self->owner_fix;
        }
    }
    # 0.98 and before wrote nginx's dav lock table here; the module is not used any more and may be gone, so the directive must go.
    # The drive site that used the zone is re-rendered by the web feature in this same apply (its locations changed too), which
    # tests and reloads nginx then -- the zone and its one user leave together; a check here would see the old site still naming it
    my $sp = nginx_snippet();
    if (-f $sp && slurp($sp) =~ /^# Written by hearth/) {
        unlink $sp unless $self->dry_run;
        push @changed, "removed $sp (nginx's dav module is not used any more: WebDAV is the webdav feature's)";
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
    return (@changed, $self->SUPER::reconcile);
}

sub folder ($self, $id) { return $self->root . "/$id" }

sub check ($self) {
    my $r = $self->SUPER::check;
    push @{ $r->{problems} }, "root must be an absolute path (got '" . $self->root . "')" unless $self->root =~ m{^/};
    push @{ $r->{problems} }, "$_ must be a whole number" for grep { defined $self->fcfg->{$_} && $self->fcfg->{$_} !~ /^\d+$/ } qw(max_file_mb max_zip_mb trash_days);
    push @{ $r->{problems} }, 'features.drive.upload_part_mb must be a whole number of megabytes, 1 or more' if defined $self->fcfg->{upload_part_mb} && (ref $self->fcfg->{upload_part_mb} || $self->fcfg->{upload_part_mb} !~ /^[1-9]\d*$/);
    push @{ $r->{problems} }, "page_rows must be a whole number of 1 or more (the rows of a folder on one page; got '$self->fcfg->{page_rows}')" if defined $self->fcfg->{page_rows} && $self->fcfg->{page_rows} !~ /^[1-9]\d*$/;
    my $q = $self->fcfg->{quota};
    push @{ $r->{problems} }, "quota must be like 10G, 500M, 1T or 0 (got '$q')" if defined $q && $q !~ /^(0|unlimited|none)$/i && !defined parse_size($q);
    my %s = Hearth::Storage::check($self, $self->root, $self->service_user);
    push @{ $r->{problems} }, @{ $s{problems} };
    if (-d $self->root) {
        my ($uid, $gid) = $self->owner_ids;
        my @st = stat $self->root;
        push @{ $r->{problems} }, 'root ' . $self->root . " has group $st[5] mode " . sprintf('%04o', $st[2] & 07777) . " -- nginx (www-data) cannot read the blobs there; wanted group www-data (gid $gid), mode " . sprintf('%04o', ROOT_MODE) . ': ' . $self->owner_fix
            if defined $gid && ($st[5] != $gid || ($st[2] & 07777) != ROOT_MODE);
    }
    push @{ $r->{notes} }, @{ $s{notes} };
    push @{ $r->{notes} }, 'the drive is in maintenance: the page and the API answer 503 until `hearth drive maintenance off`' if eval { $self->store->maintenance_on };
    push @{ $r->{problems} }, @{ $self->key_problems };
    push @{ $r->{problems} }, "features.drive.encrypt must be true or false (got '" . $self->fcfg->{encrypt} . "')" if defined $self->fcfg->{encrypt} && !ref $self->fcfg->{encrypt} && $self->fcfg->{encrypt} !~ /^\s*(?:1|0|true|false|yes|no|on|off)\s*$/i;
    my ($bad, $notes) = $self->index_health;
    push @{ $r->{problems} }, @$bad; push @{ $r->{notes} }, @$notes;
    push @{ $r->{notes} }, @{ $self->fsck_health };
    push @{ $r->{notes} }, @{ $self->layout_health };
    return $r;
}

# the layout of every account's folder (docs/drive.md "The layout on disk"): { tree => n, 'blobs-v1' => n }, over the accounts that
# have a folder (a root row says converted whatever root can read of a shared store; a folder root can see without one is a tree)
sub layouts ($self) {
    my %n = (tree => 0, 'blobs-v1' => 0);
    my $store = $self->store;
    for my $a (@{ $self->identity->list(all => 1) }) {
        next unless $store->has_root_row($a->{account_id}) || -d $self->folder($a->{account_id});
        $n{ eval { $store->layout_of($a->{account_id}) } // 'tree' }++;
    }
    return \%n;
}
# a folder still in the tree layout serves nothing (the page, WebDAV and the API answer 503 for it): the doctor says so
sub layout_health ($self) {
    return [] unless eval { $self->store->tree_ok };
    my $l = eval { $self->layouts } // {};
    return [] unless $l->{tree};
    return [ sprintf('%d account%s still in the old tree layout: the page, WebDAV and the API answer 503 for %s until sudo hearth drive convert runs (docs/drive.md)', $l->{tree}, $l->{tree} == 1 ? ' is' : 's are', $l->{tree} == 1 ? 'it' : 'them') ];
}
# a converted account has been checked by `hearth drive fsck` at some point (its counts feed the daemon's metrics); a note when never,
# and what the last check found when it found something
sub fsck_health ($self) {
    return [] unless eval { $self->store->tree_ok };
    my $l = eval { $self->layouts } // {};
    return [] unless $l->{'blobs-v1'};
    my $r = eval { $self->store->fsck_result };
    return [ sprintf('%d account%s in the blobs-v1 layout and no fsck yet (sudo hearth drive fsck checks the blobs against the rows; its counts feed hearth_drive_orphans)', $l->{'blobs-v1'}, $l->{'blobs-v1'} == 1 ? ' is' : 's are') ] unless $r;
    my @found = grep { $r->{$_} } qw(missing size_mismatch orphans tmp_stale strays modes);
    return [] unless @found;
    return [ 'the last hearth drive fsck (' . _stamp($r->{at}) . ') found ' . join(', ', map { "$r->{$_} " . ($_ eq 'modes' ? 'loose modes' : $_ =~ tr/_/ /r) } @found) . ' (sudo hearth drive fsck --fix)' ];
}

# the file index (hearth drive index): a sweep that failed is a problem, one that has never run or is late is a note.
# Counts only, never a name. (No database or no schema yet: nothing to say.)
sub index_health ($self) {
    my (@bad, @notes);
    my $st = eval { my $ix = $self->index_store; $ix->ok ? $ix->status : undef } or return ([], []);
    my %sw = map { $_->{account_id} => $_ } @{ $st->{sweeps} };
    my $with = 0; my $never = 0;
    # who has files: the rows say (never a folder test here: root cannot look inside a shared root)
    my $files = eval { $self->store->file_counts } // {};
    my $accts = eval { $self->identity->list } // [];
    for my $a (grep { $_->{status} eq 'active' } @$accts) {
        next unless ($files->{ $a->{account_id} } // 0) > 0;
        $with++;
        my $w = $sw{ $a->{account_id} };
        if (!$w || !defined $w->{finished}) { $never++; next }
    }
    my @failed = grep { defined $_->{finished} && !$_->{ok} } values %sw;
    push @bad, sprintf('the last file sweep failed for %d account%s (hearth drive index --status; the reason is in the journal of hearth-drive-index.service)', scalar @failed, @failed == 1 ? '' : 's') if @failed;
    push @notes, sprintf('%d of %d accounts have never had their files read by the extractor (sudo hearth drive index): search matches names alone until then', $never, $with) if $never;
    my $late = grep { defined $_->{finished} && time - $_->{finished} > Hearth::Drive::Index::FRESH_DAYS * 86400 + 86400 } values %sw;
    push @notes, sprintf('the file sweep is late for %d account%s (the timer hearth-drive-index.timer runs it nightly)', $late, $late == 1 ? '' : 's') if $late;
    return (\@bad, \@notes);
}

# how much each account keeps: files and bytes, from its rows (the trash included; never a name, nothing read from the disk).
# An account without a root row has no files here (a folder still in the tree layout serves nothing until it is converted).
sub usage ($self, $id) {
    return { files => 0, bytes => 0 } unless eval { $self->store->has_root_row($id) };
    my ($bytes, $files) = $self->store->usage($id);
    return { files => $files, bytes => $bytes };
}
sub cmd_accounts ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth drive accounts [--json]\n" if @args;
    die "the drive schema is not in place yet (sudo hearth apply)\n" unless $self->store->tree_ok;
    my @rows;
    my $own = eval { $self->store->quotas } // {};
    for my $a (@{ $self->identity->list(all => 1) }) {
        next unless $self->store->has_root_row($a->{account_id}) || -d $self->folder($a->{account_id});    # a converted account counts even where root cannot read the store
        my $u = $self->usage($a->{account_id});
        next unless $u->{files} || $a->{status} eq 'active';
        my $layout = (eval { $self->store->layout_of($a->{account_id}) }) // 'tree';
        push @rows, { account_id => $a->{account_id} + 0, email => $a->{email}, status => $a->{status}, files => $u->{files}, bytes => $u->{bytes}, layout => $layout,
                      trash => $self->store->count_trash($a->{account_id}), quota_mb => $own->{ $a->{account_id} } // $self->quota_mb };
    }
    if ($self->opt('json')) { $self->json(\@rows); return 0 }
    return $self->say('nobody has a drive folder yet') // 0 unless @rows;
    $self->say(table([ 'ACCOUNT', 'FILES', 'SIZE', 'QUOTA', 'TRASH', 'LAYOUT', 'STATUS' ], map { [ $_->{email}, $_->{files}, sprintf('%.1f MB', $_->{bytes} / 1048576), size_text($_->{quota_mb}), $_->{trash}, $_->{layout}, $_->{status} ] } @rows));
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

# hearth drive status: the daemon (Hearth::Daemon), the index, the layouts and the last fsck
sub cmd_status ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth drive status [--json]\n" if @args;
    my $h = $self->health;
    my $st = eval { my $ix = $self->index_store; $ix->ok ? $ix->status : undef };
    my $tree_ok = eval { $self->store->tree_ok } ? 1 : 0;
    my $layouts = $tree_ok ? (eval { $self->layouts } // undef) : undef;
    my $fsck = $tree_ok ? eval { $self->store->fsck_result } : undef;
    my $enc = $tree_ok ? (eval { $self->store->encryption_counts } // undef) : undef;
    if ($self->opt('json')) { $self->json({ %$h, index => $st, layouts => $layouts, fsck => $fsck, encryption => { on => ($self->encrypting ? JSON::PP::true() : JSON::PP::false()), key => (-f key_path() ? JSON::PP::true() : JSON::PP::false()), %{ $enc // {} }, ($fsck && defined $fsck->{encrypted} ? (blobs_encrypted => $fsck->{encrypted}, blobs_plain => $fsck->{plain}) : ()) } }); return $h->{up} ? 0 : 1 }
    $self->say($h->{up} ? sprintf('drive: answering on %s (hearthd %s, db %s)', $self->listen, $h->{hearthd} // '?', $h->{db} // '?')
                        : "drive: not answering on " . $self->listen . " ($h->{error})");
    $self->say('  ' . $self->url_label . ' ' . $self->url . '/');
    if ($st) {
        my @last = sort { ($b->{finished} // 0) <=> ($a->{finished} // 0) } @{ $st->{sweeps} };
        $self->say(sprintf('  index: %s file%s in %d account%s, %s read, %s waiting; last sweep %s', _n($st->{files}), $st->{files} == 1 ? '' : 's', $st->{accounts}, $st->{accounts} == 1 ? '' : 's',
                           _n($st->{extracted}), _n($st->{pending}), @last && defined $last[0]{finished} ? _stamp($last[0]{finished}) . ($last[0]{ok} ? '' : ' (FAILED)') : 'never'));
    }
    if ($layouts) {
        $self->say(sprintf('  layout: %d account%s in blobs-v1%s%s', $layouts->{'blobs-v1'}, $layouts->{'blobs-v1'} == 1 ? '' : 's',
                           $layouts->{tree} ? sprintf(', %d still in the old tree layout (sudo hearth drive convert)', $layouts->{tree}) : '',
                           $layouts->{'blobs-v1'} ? ($fsck ? sprintf('; last fsck %s: %d orphan blob%s, %d stale tmp write%s, %d missing', _stamp($fsck->{at}), $fsck->{orphans} // 0, ($fsck->{orphans} // 0) == 1 ? '' : 's', $fsck->{tmp_stale} // 0, ($fsck->{tmp_stale} // 0) == 1 ? '' : 's', $fsck->{missing} // 0) : '; no fsck yet (sudo hearth drive fsck)') : ''));
    }
    if ($enc) {
        $self->say(sprintf('  encryption: %s; %d account%s encrypted, %d with a key%s%s', $self->encrypting ? 'on (new files are written encrypted)' : 'off', $enc->{accounts}, $enc->{accounts} == 1 ? '' : 's', $enc->{keys},
                           $fsck && defined $fsck->{encrypted} ? sprintf('; at the last fsck %s blob%s encrypted, %s plain', _n($fsck->{encrypted}), $fsck->{encrypted} == 1 ? '' : 's', _n($fsck->{plain})) : '',
                           ($self->encrypting || $enc->{keys}) && !-f key_path() ? '; THE DRIVE KEY IS MISSING HERE (' . key_path() . ')' : ''));
    }
    return $h->{up} ? 0 : 1;
}
sub _n ($n) { my $t = reverse int($n // 0); $t =~ s/(\d{3})(?=\d)/$1,/g; return scalar reverse $t }

# ---- as the folder's owner ----------------------------------------------------------------------------------------------------------
# Every read or write of the store itself is done AS ITS OWNER -- the daemon's user, hearth-drive: on shared (NFS, manage-gids)
# storage root is no one special, and the files' group is not honoured by the server. So a verb connects to the database as
# root (it holds the credentials), and for the work forks a child that opens its own connection (still root, the password
# file is root's), then drops to hearth-drive:www-data and does it; the parent's connection is not shared (a TLS connection
# cannot be used by two processes) and holds any lock meanwhile. The result comes back over a pipe as one JSON line (a hash).
# Not root (a test, a lab): the work runs here. fresh => 1: the work gets a connection of its own even in-process (the
# caller's handle holds a transaction -- the convert's lock); nodb => 1: no connection at all (a chmod).
sub new_dbh ($self) { return $self->{connect} ? $self->{connect}->($self->config->load) : Hearth::DB::Client->connect($self->config->load) }
sub _as_owner ($self, $code, %o) {
    my ($uid, $gid) = $self->owner_ids;
    if ($> != 0 || !defined $uid || !defined $gid || $uid == 0) {
        return $code->(undef) if $o{nodb};
        return $code->($self->dbh) unless $o{fresh};
        my $dbh = $self->new_dbh;
        my $r = $code->($dbh);
        eval { $dbh->disconnect } unless $dbh == $self->dbh;
        return $r;
    }
    $self->suite_key;                                         # read as root now: the child (hearth-drive:www-data) cannot
    pipe(my $rd, my $wr) or die "pipe: $!\n";
    my $pid = fork // die "fork: $!\n";
    if (!$pid) {
        close $rd;
        my $out = eval {
            my $dbh = $o{nodb} ? undef : $self->new_dbh;      # its own connection, made while still root (the password file is root's)
            $) = "$gid $gid";
            POSIX::setgid($gid) or die "setgid $gid: $!\n";
            POSIX::setuid($uid) or die "setuid $uid: $!\n";
            die "still uid $> after setuid $uid\n" unless $> == $uid && $< == $uid;
            my $r = $code->($dbh);
            eval { $dbh->disconnect } if $dbh;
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
    return ref $r eq 'HASH' ? $r : { ok => 0, error => 'the work ended without an answer' };
}

# ---- the sweep (hearth drive index): the extractor over the file rows it has not reached ------------------------------------------------
# One sweeper per account at a time across the pool: a session advisory lock on the shared database, so two drive nodes never
# sweep the same account.
sub cmd_index ($self, @args) {
    my $o = $self->getopts(\@args, 'account=s', 'full', 'status');
    die "usage: hearth drive index [--account <email>] [--full] [--status] [--json]\n" if @args;
    my $ix = $self->index_store;
    die "the drive schema is not in place yet (sudo hearth apply)\n" unless $ix->ok;
    my @accounts = defined $o->{account} ? ($self->identity->find($o->{account}) // die "no account $o->{account}\n") : grep { $_->{status} ne 'deleted' } @{ $self->identity->list(all => 1) };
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
    my ($bad, $none, $tree, @rows) = (0, 0, 0);
    for my $a (@accounts) {
        my $id = $a->{account_id};
        unless ($self->store->has_root_row($id)) {
            # no rows: nothing to read -- a folder still in the tree layout says so (the convert makes the rows)
            if (-d $self->folder($id) || $self->store->layout_key($id)) { $tree++ } else { $none++ }
            next;
        }
        my $lock = (0x6472 << 32) + $id;
        my ($got) = $self->dbh->selectrow_array('SELECT pg_try_advisory_lock(?::bigint)', undef, $lock);
        unless ($got) { $self->say("$a->{email}: another node is sweeping it"); next }
        my $r = eval { $self->_as_owner(sub ($dbh) {
            my $store = $self->new_store($dbh);
            return Hearth::Drive::Index->new(dbh => $dbh)->sweep($id, $store, full => ($o->{full} ? 1 : 0), log => sub { $self->say("$a->{email}: $_[0]") });
        }) } // { ok => 0, error => errmsg($@) };
        $self->dbh->do('SELECT pg_advisory_unlock(?::bigint)', undef, $lock);
        push @rows, { email => $a->{email}, %$r };
        if ($r->{ok}) { $self->say(sprintf('%s: %s file%s and folder%s in the rows, %s read%s', $a->{email}, _n($r->{seen}), $r->{seen} == 1 ? '' : 's', $r->{seen} == 1 ? '' : 's', _n($r->{extracted}), $r->{pending} ? ", $r->{pending} waiting" : '')) }
        else { $bad++; $self->say_err("$a->{email}: the sweep failed: " . ($r->{error} // 'unknown')) }
    }
    $self->say("$none account" . ($none == 1 ? ' has' : 's have') . ' no files yet') if $none;
    $self->say("$tree account" . ($tree == 1 ? ' is' : 's are') . ' still in the old tree layout: nothing to read until sudo hearth drive convert') if $tree;
    if ($self->opt('json')) { $self->json(\@rows) }
    return $bad ? 1 : 0;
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

# the timer's work: every account's trash loses what has sat there longer than trash_days (the rows and their blobs, as the
# owner: only the owner may unlink on shared storage), and expired links go from the table. Once per pool: with a vip on the
# feature only the node that holds it works (the pool of one always does).
sub cmd_purge ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth drive purge\n" if @args;
    unless (Hearth::VIP::held($self)) { $self->say('drive: this node does not hold the drive vip ' . Hearth::VIP::of($self) . '; the node that does purges'); return 0 }
    my $days = $self->trash_days;
    my ($items, $bytes, $folders) = (0, 0, 0);
    my $table_ok = eval { $self->store->table_ok };
    if ($table_ok && eval { $self->store->tree_ok }) {
        my %email = map { $_->{account_id} => $_->{email} } @{ $self->identity->list(all => 1) };
        for my $id (@{ $self->store->accounts_with_old_trash($days) }) {
            my $dry = $self->dry_run;
            my $r = eval { $self->_as_owner(sub ($dbh) { my ($i, $f, $b) = $self->new_store($dbh)->purge_trash($id, $days, dry_run => $dry); return { ok => 1, items => $i, files => $f, bytes => $b } }) } // { ok => 0, error => errmsg($@) };
            unless ($r->{ok}) { $self->say_err(($email{$id} // "account $id") . ': the trash purge failed: ' . ($r->{error} // 'unknown')); next }
            next unless $r->{items};
            ($items, $bytes, $folders) = ($items + $r->{items}, $bytes + $r->{bytes}, $folders + 1);
        }
    }
    my $links = $table_ok ? ($self->dry_run ? scalar grep { $_->{expired} } @{ $self->store->all_shares } : $self->store->drop_expired_shares) : 0;
    # the uploads in parts nobody finished (Hearth::Drive::Store "uploads in parts"): a day old, they go -- as the owner of every folder
    my $sw = $self->dry_run ? { ok => 1, uploads => 0 } : eval { $self->_as_owner(sub ($dbh) { return { ok => 1, uploads => Hearth::Drive::Store->new(root => $self->root)->sweep_uploads } }, nodb => 1) } // { ok => 0, error => errmsg($@) };
    $self->say_err('the sweep of unfinished uploads failed: ' . ($sw->{error} // 'unknown')) unless $sw->{ok};
    my $uploads = $sw->{uploads} // 0;
    $self->say(sprintf('%s %d item%s (%.1f MB) from the trash of %d account%s (older than %d day%s), %d expired link%s, and %d unfinished upload%s older than a day', $self->dry_run ? 'would drop' : 'dropped',
                       $items, $items == 1 ? '' : 's', $bytes / 1048576, $folders, $folders == 1 ? '' : 's', $days, $days == 1 ? '' : 's', $links, $links == 1 ? '' : 's', $uploads, $uploads == 1 ? '' : 's'));
    return 0;
}

# ---- import: a directory tree from another system into the account's drive -------------------------------------------------------
# Relative paths and mtimes are kept; every folder becomes a row, every file a row and a blob (copied through tmp/ and committed,
# as an upload is: Hearth::Drive::Store). A symlink is neither followed nor copied (it may lead anywhere), a name starting with
# .Trash is the old page's trash and is skipped, a name the rows refuse (a dot name, a slash) is skipped and said, and a file
# that is there already stays unless --replace -- so an import can be run again after a partial one. The work runs as the
# folder's owner; the account's folder must be in the blobs-v1 layout (a new account's is born so).
sub cmd_import ($self, @args) {
    my $o = $self->getopts(\@args, 'into=s', 'replace');
    my ($email, $src) = @args;
    die "usage: hearth drive import <email> <dir> [--into <subfolder>] [--replace] [--dry-run]\n" if @args != 2 || $email !~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    die "$src is not a directory\n" unless -d $src && !-l $src;
    my @into = grep { length } split m{/+}, $o->{into} // '';
    die "usage: hearth drive import: --into must name a folder inside the account's drive (no '..', no dot names)\n" if grep { !Hearth::Drive::Store::user_name_ok($_) } @into;
    my $a = $self->identity->find($email) or die "no account $email\n";
    die "$email is deleted; only an active or disabled account takes files\n" if $a->{status} eq 'deleted';
    die "the drive schema is not in place yet (sudo hearth apply)\n" unless $self->store->tree_ok;
    my $id = $a->{account_id};
    die "${email}'s folder is still in the old tree layout: sudo hearth drive convert --account $email first\n" unless (eval { $self->store->layout_of($id) } // 'tree') eq 'blobs-v1';
    my ($dry, $replace, $verbose) = ($self->dry_run ? 1 : 0, $o->{replace} ? 1 : 0, $self->opt('verbose') ? 1 : 0);
    $src =~ s{/+$}{};
    my $r = eval { $self->_as_owner(sub ($dbh) {
        my $store = $self->new_store($dbh);
        return Hearth::Drive::Convert::import_tree($store, $id, $src, into => \@into, replace => $replace, dry_run => $dry, verbose => $verbose);
    }) } // { ok => 0, error => errmsg($@) };
    die "the import failed: " . ($r->{error} // 'unknown') . "\n" unless $r->{ok};
    $self->say($_) for @{ $r->{lines} // [] };
    my $where = $email . "'s drive" . (@into ? ' (' . join('/', @into) . ')' : '');
    $self->say(sprintf('%s %d file%s (%.1f MB) and %d folder%s from %s into %s%s%s', $dry ? 'would copy' : 'copied', $r->{files}, $r->{files} == 1 ? '' : 's', $r->{bytes} / 1048576, $r->{dirs}, $r->{dirs} == 1 ? '' : 's', $src, $where,
                       $r->{existed} ? ", $r->{existed} left alone" : '', $r->{skipped} ? ", $r->{skipped} skipped" : ''));
    unless ($dry) {
        my $u = $self->usage($id);
        my $limit = (eval { $self->store->quota_for($id) }) // $self->quota_mb;
        $self->say(sprintf('%s: now using %.1f MB%s in %d file%s%s', $email, $u->{bytes} / 1048576, $limit ? ' of ' . size_text($limit) : '', $u->{files}, $u->{files} == 1 ? '' : 's',
                           $limit && $u->{bytes} > $limit * 1048576 ? ' -- OVER THE QUOTA: uploads are refused until room is made or the quota raised' : ''));
    }
    return $r->{skipped} ? 1 : 0;
}

# ---- the layout on disk: convert | maintenance | fsck | export (docs/drive.md, "The layout on disk") -----------------------------
# Hearth::Drive::Convert does the work, one account at a time, AS THE FOLDER'S OWNER. One conversion per suite at a time: the
# parent holds pg_advisory_xact_lock(hashtext('hearth.drive.convert')) in a transaction of its own for the whole run (PostgreSQL
# drops it when the connection ends, so a killed run holds nothing); a second node's convert waits features.db.lock_wait_seconds
# at it and then says who holds it. Reports are counts; the one exception is the renames (a name that differed only by case from
# another in its folder), which the operator must know.
sub _accounts_arg ($self, $email) {
    return defined $email ? ($self->identity->find($email) // die "no account $email\n") : grep { $_->{status} ne 'deleted' } @{ $self->identity->list(all => 1) };
}
sub _convert_lock ($self, $name = 'hearth.drive.convert') {
    my $dbh = $self->dbh;
    my $wait = Hearth::DB::Schema::lock_wait_seconds($self->config->load);
    my $verb = $name =~ s/^hearth\.drive\.//r;
    $dbh->begin_work;
    $dbh->do("SET LOCAL lock_timeout = '${wait}s'");
    eval { $dbh->do('SELECT pg_advisory_xact_lock(hashtext(?))', undef, $name); 1 }
        or do { my $e = $@; eval { $dbh->rollback }; die "waited $wait s: another node's hearth drive $verb holds the lock -- let it finish, or raise features.db.lock_wait_seconds\n" if Hearth::DB::Schema::lock_timed_out($e); die $e };
    return 1;
}
sub _convert_unlock ($self) { eval { $self->dbh->commit }; return 1 }
sub _report_line ($email, $r, $dry = 0) {
    return "$email: $r->{skipped}" if $r->{skipped};
    my $line = sprintf('%s: %s %s folder%s, %s file%s (%s), %s trash entr%s', $email, $dry ? 'would convert' : 'converted', _n($r->{folders}), $r->{folders} == 1 ? '' : 's', _n($r->{files}), $r->{files} == 1 ? '' : 's', sprintf('%.1f MB', $r->{bytes} / 1048576), _n($r->{trash}), $r->{trash} == 1 ? 'y' : 'ies');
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
    my $o = $self->getopts(\@args, 'account=s');
    die "usage: hearth drive convert [--account <email>] [--dry-run]\n" if @args;
    die "the drive schema is not in place yet (sudo hearth apply)\n" unless $self->store->tree_ok;
    my @accounts = $self->_accounts_arg($o->{account});
    my $dry = $self->dry_run;
    $self->say('maintenance is off: the page and WebDAV are answering while the files move (sudo hearth drive maintenance on first, unless this is a quiet hour)') if !$dry && !$self->store->maintenance_on;
    $self->_convert_lock;
    my ($bad, @rows) = (0);
    my %sum = (folders => 0, files => 0, bytes => 0, trash => 0, renames => 0, accounts => 0);
    for my $a (@accounts) {
        my $id = $a->{account_id};
        my $r = eval { $self->_as_owner(sub ($dbh) { Hearth::Drive::Convert::convert($self->new_store($dbh), $id, dry_run => $dry) }, fresh => 1) } // { ok => 0, error => errmsg($@) };
        push @rows, { email => $a->{email}, account_id => $id + 0, %$r };
        unless ($r->{ok}) { $bad++; $self->say_err("$a->{email}: the conversion stopped: " . ($r->{error} // 'unknown') . ' -- run it again: it goes on where it stopped'); next }
        $self->say(_report_line($a->{email}, $r, $dry));
        $self->say(sprintf('  %s %s -> %s (%s)', $dry ? 'would rename' : 'renamed', $_->[0], $_->[1], $_->[2])) for @{ $r->{renames} // [] };
        next if $r->{skipped};
        $sum{accounts}++; $sum{$_} += $r->{$_} for qw(folders files bytes trash); $sum{renames} += @{ $r->{renames} // [] };
    }
    $self->_convert_unlock;
    $self->say(sprintf('%d account%s: %s folder%s, %s file%s (%.1f MB), %s trash entr%s%s', $sum{accounts}, $sum{accounts} == 1 ? '' : 's', _n($sum{folders}), $sum{folders} == 1 ? '' : 's', _n($sum{files}), $sum{files} == 1 ? '' : 's', $sum{bytes} / 1048576, _n($sum{trash}), $sum{trash} == 1 ? 'y' : 'ies', $sum{renames} ? ", $sum{renames} rename" . ($sum{renames} == 1 ? '' : 's') : '')) if @rows > 1;
    $self->say('next: hearth drive fsck, then hearth drive maintenance off') if !$dry && $sum{accounts};
    $self->json(\@rows) if $self->opt('json');
    return $bad ? 1 : 0;
}

# ---- encryption at rest: hearth drive encrypt [--back] (docs/drive.md "Encryption at rest") ---------------------------------------
# Under maintenance only: the page and WebDAV must not write a blob while it is turned over. One run per suite at a time (the
# advisory lock hearth.drive.encrypt, held like the convert's), one account at a time as the folder's owner; the suite key is read
# as root first (the child that becomes hearth-drive cannot). Resumable: a blob of the asked kind already is left alone.
sub cmd_encrypt ($self, @args) {
    my $o = $self->getopts(\@args, 'account=s', 'back');
    die "usage: hearth drive encrypt [--account <email>] [--back] [--dry-run]\n" if @args;
    die "the drive schema is not in place yet (sudo hearth apply)\n" unless $self->store->tree_ok && $self->store->keys_ok;
    my $back = $o->{back} ? 1 : 0;
    my $dry = $self->dry_run;
    die "features.drive.encrypt is off: turn it on first (encrypt: true under features.drive in /etc/hearth/config.d/, then sudo hearth apply on every drive and webdav node -- the first makes the key, hearth export | hearth import carries it), so what is written from now on is encrypted too\n" if !$back && !$self->encrypting;
    die "the drive key " . key_path() . " cannot be read here: bring it with hearth export | hearth import (or, with encryption on and no account key yet, sudo hearth apply makes it)\n" unless defined $self->suite_key;
    die "hearth drive encrypt runs under maintenance only (the page and WebDAV must not write while the files are turned over): sudo hearth drive maintenance on first\n" unless $dry || $self->store->maintenance_on;
    $self->say('features.drive.encrypt is on: files written after this are encrypted again (set it to false and apply first to stay plain)') if $back && $self->encrypting && !$dry;
    my @accounts = $self->_accounts_arg($o->{account});
    $self->_convert_lock('hearth.drive.encrypt');
    my ($bad, @rows) = (0);
    my %sum = (accounts => 0, changed => 0, already => 0, bytes => 0, failed => 0);
    my $verb = $back ? 'decrypted' : 'encrypted';
    my $me = $$;
    my $stop = sub { return getppid() != $me && $$ != $me };    # the work's child, its parent killed: it stops after the blob under way
    for my $a (@accounts) {
        my $id = $a->{account_id};
        my $r = eval { $self->_as_owner(sub ($dbh) { Hearth::Drive::Convert::encrypt_account($self->new_store($dbh), $id, back => $back, dry_run => $dry, lock_wait => Hearth::DB::Schema::lock_wait_seconds($self->config->load), stop => $stop, log => sub ($l) { $self->say("$a->{email}: $l") }) }, fresh => 1) } // { ok => 0, error => errmsg($@) };
        push @rows, { email => $a->{email}, account_id => $id + 0, %$r };
        if (defined $r->{error}) { $bad++; $self->say_err("$a->{email}: stopped: $r->{error} -- run it again: it goes on where it stopped"); next }
        next if ($r->{layout} // '') eq 'none';
        $sum{accounts}++; $sum{$_} += $r->{$_} // 0 for qw(changed already bytes failed);
        $bad++ unless $r->{ok};
        $self->say(sprintf('%s: %s %s file%s (%.1f MB), %s %s already%s%s%s', $a->{email}, $dry ? "would have $verb" : $verb, _n($r->{changed}), $r->{changed} == 1 ? '' : 's', $r->{bytes} / 1048576, _n($r->{already}), $back ? 'plain' : 'encrypted',
                           $r->{missing} ? ", $r->{missing} missing from the store (hearth drive fsck)" : '', $r->{failed} ? ", $r->{failed} COULD NOT BE READ (" . join(', ', @{ $r->{failed_blobs} // [] }) . ')' : '', $dry ? '' : ", $r->{seconds} s"));
    }
    $self->_convert_unlock;
    $self->say(sprintf('%d account%s: %s file%s %s (%.1f MB), %s already %s', $sum{accounts}, $sum{accounts} == 1 ? '' : 's', _n($sum{changed}), $sum{changed} == 1 ? '' : 's', $dry ? "to be $verb" : $verb, $sum{bytes} / 1048576, _n($sum{already}), $back ? 'plain' : 'encrypted')) if @rows > 1;
    $self->say('next: sudo hearth drive fsck --verify, then sudo hearth drive maintenance off') if !$dry && $sum{changed};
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
    my $o = $self->getopts(\@args, 'fix', 'verify', 'account=s');
    die "usage: hearth drive fsck [--fix] [--verify] [--account <email>] [--json]\n" if @args;
    my $verify = $o->{verify} ? 1 : 0;
    die "the drive schema is not in place yet (sudo hearth apply)\n" unless $self->store->tree_ok;
    my @accounts = $self->_accounts_arg($o->{account});
    my $fix = ($o->{fix} && !$self->dry_run) ? 1 : 0;
    my ($bad, @rows) = (0);
    for my $a (@accounts) {
        my $id = $a->{account_id};
        my $r = eval { $self->_as_owner(sub ($dbh) { my $f = Hearth::Drive::Convert::fsck($self->new_store($dbh), $id, fix => $fix, verify => $verify); $f->{ok} //= 1; $f }) } // { ok => 0, error => errmsg($@) };
        push @rows, { email => $a->{email}, account_id => $id + 0, %$r };
        if (defined $r->{error}) { $bad++; $self->say_err("$a->{email}: the check failed: $r->{error}"); next }
        next if ($r->{layout} // '') eq 'none';
        if ($r->{layout} ne 'blobs-v1') { $self->say("$a->{email}: still in the old tree layout, nothing to check (sudo hearth drive convert)") if $o->{account}; next }
        $bad++ unless $r->{ok};
        $self->say(sprintf('%s: %s file%s checked, %d missing, %d size mismatch%s, %d orphan blob%s, %d stale tmp write%s, %d stray entr%s%s%s%s%s', $a->{email}, _n($r->{files}), $r->{files} == 1 ? '' : 's', $r->{missing}, $r->{size_mismatch}, $r->{size_mismatch} == 1 ? '' : 'es',
                           $r->{orphans}, $r->{orphans} == 1 ? '' : 's', $r->{tmp_old}, $r->{tmp_old} == 1 ? '' : 's', $r->{strays}, $r->{strays} == 1 ? 'y' : 'ies', $r->{modes} ? ", $r->{modes} loose mode" . ($r->{modes} == 1 ? '' : 's') : '', $r->{lost} ? ", $r->{lost} under lost/" : '', $r->{fixed} ? ", $r->{fixed} fixed" : '', $r->{ok} ? ' -- ok' : ($fix ? '' : ' -- --fix sets orphans aside, drops stale writes and tightens the modes')));
        $self->say(sprintf('  %s encrypted, %s plain%s', _n($r->{encrypted} // 0), _n($r->{plain} // 0), $verify ? sprintf('; --verify: %s read back whole%s%s', _n($r->{verified} // 0), $r->{unreadable} ? ", $r->{unreadable} UNREADABLE (" . join(', ', @{ $r->{unreadable_blobs} // [] }) . ')' : '', $r->{corrupt} ? ", $r->{corrupt} NOT MATCHING THEIR SHA256 (" . join(', ', @{ $r->{corrupt_blobs} // [] }) . ')' : '') : ''));
    }
    my @checked = grep { ($_->{layout} // '') eq 'blobs-v1' && !defined $_->{error} } @rows;
    $self->say('nothing to check: no account is in the blobs-v1 layout yet (hearth drive convert)') unless grep { ($_->{layout} // '') eq 'blobs-v1' } @rows;
    # the counts of a whole run (every account, not --account) are kept in drive.settings for the daemon's metrics (hearth_drive_orphans,
    # hearth_drive_tmp_stale) and the doctor; what --fix fixed is gone from the counts, so a run after --fix records what is left
    if (@checked && !defined $o->{account} && !$self->dry_run) {
        my %sum = (accounts => scalar @checked, ok => ((grep { !$_->{ok} } @checked) ? 0 : 1));
        for my $k (qw(files missing size_mismatch orphans strays lost modes fixed encrypted plain)) { $sum{$k} = 0; $sum{$k} += $_->{$k} // 0 for @checked }
        if ($verify) { for my $k (qw(verified unreadable corrupt)) { $sum{$k} = 0; $sum{$k} += $_->{$k} // 0 for @checked } }
        $sum{tmp_stale} = 0; $sum{tmp_stale} += $_->{tmp_old} // 0 for @checked;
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
    my $r = eval { $self->_as_owner(sub ($dbh) { my $e = Hearth::Drive::Convert::export($self->new_store($dbh), $id, $dest); $e->{ok} = 1; $e }) } // { ok => 0, error => errmsg($@) };
    die "the export failed: " . ($r->{error} // 'unknown') . "\n" unless $r->{ok};
    if ($self->opt('json')) { $self->json({ email => $email, dir => $dest, %$r }); return 0 }
    $self->say(sprintf('exported %s file%s (%.1f MB) in %s folder%s and %s trash entr%s from %s (%s layout) to %s%s', _n($r->{files}), $r->{files} == 1 ? '' : 's', $r->{bytes} / 1048576, _n($r->{folders}), $r->{folders} == 1 ? '' : 's', _n($r->{trash}), $r->{trash} == 1 ? 'y' : 'ies', $email, $r->{layout}, $dest,
                       $r->{missing} ? " -- $r->{missing} file" . ($r->{missing} == 1 ? ' has' : 's have') . ' no bytes in the store (hearth drive fsck)' : ''));
    return $r->{missing} ? 1 : 0;
}

# ---- hearth account deprovision --purge, and the admin page's drive.purge-account: the account's folder --------------------
# The folder is named by the account id (the quota, links, grants and rows go by cascade from the account row), so the
# row is looked up by the address -- and when it is gone already (the admin page deletes the account first and queues the
# purge for the drive nodes), %o{account_id} names the folder. On a shared store root cannot read (hearth-drive:www-data
# 2750, root squashed by the server) the looks and the removal go through the daemon's user (Hearth::Storage::dir_exists /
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
    if ($a) {   # the rows say what it holds
        my $u = $self->usage($id);
        return ({ what => 'files', path => $dir, detail => sprintf('%s (%d file%s, %.1f MB)', $dir, $u->{files}, $u->{files} == 1 ? '' : 's', $u->{bytes} / 1048576) });
    }
    my $kb = Hearth::Storage::dir_kb($self, $self->service_user, $dir, %o);   # no rows to count for an account that is gone: the folder itself
    return ({ what => 'files', path => $dir, detail => sprintf('%s (%s, the account row is gone)', $dir, defined $kb ? sprintf('%.1f MB', $kb / 1024) : 'size unknown') });
}
sub account_purge ($self, $email, %o) {
    my ($id, $a) = $self->_account_id($email, %o) or return ();
    my ($obj) = $self->account_objects($email, %o) or return ();
    my $dir = $obj->{path};
    die "refusing to remove $dir: not an account's folder under " . $self->root . "\n" unless $dir =~ m{^\Q${\ $self->root}\E/\d+$};
    Hearth::Storage::remove_dir($self, $self->service_user, $dir, %o);
    eval { $self->store->forget_usage($id) };    # a legacy running-total row; the account row takes the rest along (or took it already)
    eval { $self->store->set_encrypted($id, 0) };  # its encrypted:<id> in drive.settings (the key row went with the account)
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
