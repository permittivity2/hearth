package Hearth::WebDAV;
use v5.36;
use parent 'Hearth::Daemon';
use File::Path qw(make_path);
use HTTP::Tiny;
use JSON::PP ();
use Hearth;
use Hearth::Storage;
use Hearth::Drive::Store ();
use Hearth::Util qw(slurp spew_atomic bool errmsg);

# Feature module `webdav`: WebDAV at webdav.<base_domain>, served by Hearth itself over the drive's row model
# (docs/webdav.md) -- what Finder, Explorer, GNOME Files, Dolphin and the phones' file managers mount, with the
# account's address and password or a personal API token as the password. The daemon is Hearth::WebDAV::App behind
# /usr/bin/hearth-webdav and hearth-webdav.service (user hearth-drive: it reads and writes the drive's blobs), on
# 127.0.0.1:8088; the daemon's half (the health check, the restart after an upgrade or a config change, the site) is
# Hearth::Daemon's. It needs the drive feature on the node (the rows and the blobs it serves are the drive's), and
# runs where the drive runs. What this adds:
#
#   - the site webdav.<base_domain>: every method proxied to the daemon, bodies up to the drive's max_file_mb and
#     streamed, a request-rate limit per client address (a PROPFIND storm is answered by nginx before the daemon sees
#     it), and the one internal location over the drive's root (Hearth::Drive::Store::blob_location, the same block the
#     drive site carries) that an X-Accel-Redirect from the daemon hands a download to -- nginx does ranges, resumes and
#     sendfile; the ETag stays the daemon's, the one PROPFIND gives
#   - the drive site's /dav/ (Hearth::Drive::http_sites): with webdav enabled on the node it is proxied to this
#     daemon too, so what people mounted before keeps working (without the feature it answers 503 with the words)
#   - a drop-in when the drive's root is not the default (the unit may write under it; ProtectSystem=strict), and
#     RequiresMountsFor= on shared storage, as the drive's unit has
#   - the doctor: the drive and web features must be on; a note for accounts whose files are still in the old tree
#     layout (the daemon answers 503 for them until hearth drive convert runs; the health check counts them)
#
#   features:
#     webdav:
#       enabled: true
#       listen: http://127.0.0.1:8088   # where the daemon listens (loopback; nginx proxies to it)
#
#   hearth webdav status | url

use constant DEFAULT_ROOT => '/srv/hearth/drive';        # Hearth::Drive::DEFAULT_ROOT, not loaded here (the drive module carries the whole drive)
use constant LIMIT => { zone => 'hearth_webdav', rate => '50r/s', burst => 200 };

sub default_port   ($self) { return 8088 }
sub service_user   ($self) { return 'hearth-drive' }     # the drive's user: the blobs are its
sub service_groups ($self) { return ('www-data', 'hearth-drive') }     # hearth-drive: the group the drive key is read through
# The daemon reads the drive feature's block too (the root, max_file_mb, the quota, encrypt), so a change there restarts it at
# apply as a change to its own does (Hearth::Daemon::config_view keeps only enabled/host/server of the other features).
sub config_view ($self) { my $v = $self->SUPER::config_view; $v->{drive_settings} = $self->drive_cfg; return $v }
sub drive_cfg ($self) { my $f = eval { $self->config->load->{features}{drive} }; return ref $f eq 'HASH' ? $f : {} }
sub root ($self) { return $ENV{HEARTH_DRIVE_ROOT} // $self->drive_cfg->{root} // DEFAULT_ROOT }
sub max_file_mb ($self) { my $m = $self->drive_cfg->{max_file_mb}; return defined $m && $m =~ /^\d+$/ ? $m + 0 : 2048 }
sub dropin_path { return ($ENV{HEARTH_SYSTEMD_DIR} // '/etc/systemd/system') . '/hearth-webdav.service.d/hearth-root.conf' }

# the site: every method to the daemon (no auth_request: the daemon checks HTTP Basic itself), big bodies streamed, the
# request limit, the internal location nginx serves the bytes from
sub http_sites ($self) {
    return ({ name => 'webdav', host => 'webdav', proxy => $self->listen, metrics => $self->listen, extra => $self->nginx_extra, limit => LIMIT });
}
sub nginx_extra ($self) {
    my $max = int $self->max_file_mb;
    return "    client_max_body_size ${max}m;\n    proxy_request_buffering off;\n" . blob_location($self->root);
}
# the internal location a download is handed to (X-Accel-Redirect: <Hearth::Drive::Store::ACCEL_PREFIX>/<account id>/blobs/<ab>/
# <uuid>): nginx serves the file under the root with ranges and sendfile; its own ETag (mtime-size) is turned off for the
# daemon's, so a client sees one ETag in PROPFIND and GET alike. The drive site renders the very same block (one function), so
# a node with both sites carries one location name.
sub blob_location ($root) { return Hearth::Drive::Store::blob_location($root) }
# where the webdav daemon listens, for a module that proxies to it (the drive's /dav/): the config's word, else the default
sub listen_of ($cfg) {
    my $f = ref $cfg eq 'HASH' && ref $cfg->{features} eq 'HASH' ? $cfg->{features}{webdav} : undef;
    return ((ref $f eq 'HASH' ? $f->{listen} : undef) // 'http://127.0.0.1:8088') =~ s{/+$}{}r;
}

# Before the unit starts: the service account (the drive made it; Hearth::Daemon completes its groups), a drop-in when the
# root is not the default, RequiresMountsFor= on shared storage
sub prepare ($self) {
    my $root = $self->root;
    my @changed;
    # the group the drive key (features.drive.encrypt) is read through, before the user joins it; the drive feature makes the key
    unless (defined getgrnam('hearth-drive')) {
        $self->_run('groupadd', '--system', Hearth::Storage::gid_args('hearth-drive'), 'hearth-drive') unless $self->dry_run;
        push @changed, 'created group hearth-drive (its members read the drive key)';
    }
    push @changed, $self->SUPER::prepare;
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
    push @changed, Hearth::Storage::requires_mounts($self, $self->unit, $root, Hearth::Storage::shared($self, $root));
    return @changed;
}
sub forget ($self) {
    my @changed;
    my $dp = dropin_path();
    if (-f $dp && slurp($dp) =~ /^# Written by hearth/) { unlink $dp unless $self->dry_run; push @changed, "removed $dp" }
    push @changed, Hearth::Storage::requires_mounts($self, $self->unit, $self->root, 0);
    return @changed;
}
sub data ($self) { return () }      # the files are the drive's

# the daemon's health, with what its /healthz adds: unconverted, the accounts still in the old layout
sub health ($self) {
    my $url = $self->listen =~ s{/+$}{}r . '/healthz';
    my $res = $self->{http} ? $self->{http}->($url) : HTTP::Tiny->new(timeout => 3)->get($url);
    my $j = ($res->{content} // '') =~ /^\s*\{/ ? (eval { JSON::PP->new->decode($res->{content}) } // {}) : {};
    my $answers = ($res->{status} // 599) != 599 ? 1 : 0;
    my %h = (hearthd => $j->{hearthd}, db => $j->{db}, unconverted => $j->{unconverted});
    return { up => 0, answers => $answers, %h, error => "HTTP $res->{status} $res->{reason}" . ($res->{status} == 599 ? ": $res->{content}" : defined $j->{db} ? " (db $j->{db})" : '') } unless $res->{success};
    return { up => 1, answers => 1, %h };
}

sub check ($self) {
    my $r = $self->SUPER::check;
    push @{ $r->{problems} }, "webdav needs the $_ feature on this node (sudo hearth enable $_)" for grep { !$self->config->is_enabled($_) } qw(drive web);
    my $h = $self->health;
    if (my $n = $h->{unconverted}) {
        push @{ $r->{notes} }, sprintf('%d account%s still in the old file layout: WebDAV answers 503 for %s until sudo hearth drive convert runs', $n, $n == 1 ? '' : 's', $n == 1 ? 'it' : 'them');
    }
    return $r;
}
sub status_text ($self) {
    my $t = $self->SUPER::status_text;
    my $h = $self->health;
    $t .= "; $h->{unconverted} account" . ($h->{unconverted} == 1 ? '' : 's') . ' not converted' if $h->{unconverted};
    return $t;
}

1;
