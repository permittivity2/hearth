package FakeDriveStore;
use v5.36;
use File::Path qw(make_path remove_tree);
use File::Copy ();
use Unicode::Normalize qw(NFC);

# An in-memory Hearth::Drive::Store over the row model (tracker 2026-12-25_feature_drive-blobs-and-webdav, plan.md
# sections 1, 2 and 4): the tree, blob and lock functions with the names and semantics the webdav daemon relies on,
# rows in a hash and the bytes under a temp root laid out as blobs-v1 (<root>/<account id>/blobs/<ab>/<uuid>, a write
# in progress under <root>/<account id>/tmp/<uuid>). Tests and the sandbox runner use it; the real store plugs in by
# construction. Nothing under t/ is shipped.
#
# An item is a hashref row: { item_id, account_id, parent_id, name, is_dir (0|1), blob (uuid|undef), size, mtime (epoch),
# kind, mime_type (the type half), mime_subtype, deleted_at (epoch), deleted_from, created_at (epoch) }, as the real Store
# gives it. Names are kept in NFC and compared without regard to case. lock() dies "locked\n" like the real one; a
# maintenance flag answers maintenance_on.

sub new ($class, %o) {
    die "FakeDriveStore->new needs root => <dir>\n" unless defined $o{root};
    my $self = bless { root => $o{root}, rows => {}, seq => 0, locks => {}, layouts => {}, quotas => {}, calls => [], now => undef, encrypt => ($o{encrypt} ? 1 : 0) }, $class;
    make_path($o{root}) unless -d $o{root};
    return $self;
}
sub root ($self) { return $self->{root} }
sub dbh { return undef }                               # a fake: Hearth::App::store_for sees no handle to ping
sub table_ok { return 1 }
sub _now ($self) { return $self->{now} // time }       # a test pins the clock for lock expiry
sub _note ($self, @c) { push @{ $self->{calls} }, [@c]; return }
sub calls ($self) { return $self->{calls} }

sub _uuid {
    open my $fh, '<', '/dev/urandom' or die "cannot open /dev/urandom: $!\n";
    read $fh, my $b, 16 or die "cannot read /dev/urandom: $!\n";
    close $fh;
    my $h = unpack 'H32', $b;
    return join '-', substr($h, 0, 8), substr($h, 8, 4), '4' . substr($h, 13, 3), substr($h, 16, 4), substr($h, 20, 12);
}
sub _fold ($n) { return fc NFC($n // '') }
sub _live ($self) { return grep { !defined $_->{deleted_at} } values %{ $self->{rows} } }

# ---- the layout marker ------------------------------------------------------------------------------------------------------
sub layout_of ($self, $account_id) { $self->_note('layout_of', $account_id); return $self->{layouts}{$account_id} // 'blobs-v1' }
sub set_layout ($self, $account_id, $layout) { $self->{layouts}{$account_id} = $layout; return }
sub has_home ($self, $account_id) { return (exists $self->{layouts}{$account_id} || grep { $_->{account_id} == $account_id } values %{ $self->{rows} }) ? 1 : 0 }
sub suite_layout ($self) { return 'blobs-v1' }

# ---- the tree -----------------------------------------------------------------------------------------------------------------
sub root_of ($self, $account_id) {
    $self->_note('root_of', $account_id);
    my ($r) = grep { $_->{account_id} == $account_id && !defined $_->{parent_id} } values %{ $self->{rows} };
    return $r if $r;
    my $dir = "$self->{root}/$account_id";
    make_path("$dir/blobs", "$dir/tmp") unless -d "$dir/tmp";
    return $self->_insert(account_id => $account_id, parent_id => undef, name => '', is_dir => 1);
}
sub _insert ($self, %r) {
    my $id = ++$self->{seq};
    my $now = $self->_now;
    my $row = { item_id => $id, account_id => $r{account_id}, parent_id => $r{parent_id}, name => NFC($r{name}), is_dir => $r{is_dir} ? 1 : 0,
                blob => $r{blob}, size => $r{size} // 0, mtime => $r{mtime} // $now, kind => $r{kind}, mime_type => $r{mime_type}, mime_subtype => $r{mime_subtype},
                deleted_at => undef, deleted_from => undef, created_at => $now };
    $self->{rows}{$id} = $row;
    return $row;
}
sub item ($self, $id) { return $self->{rows}{$id} }
sub child ($self, $parent_id, $name) {
    $self->_note('child', $parent_id, $name);
    my $f = _fold($name);
    my ($r) = grep { defined $_->{parent_id} && $_->{parent_id} == $parent_id && _fold($_->{name}) eq $f } $self->_live;
    return $r;
}
# folders first, then files, each by name without regard to case; kinds => [...], offset, limit
sub children ($self, $parent_id, %o) {
    $self->_note('children', $parent_id);
    my @c = sort { $b->{is_dir} <=> $a->{is_dir} || _fold($a->{name}) cmp _fold($b->{name}) } grep { defined $_->{parent_id} && $_->{parent_id} == $parent_id } $self->_live;
    if (my $k = $o{kinds}) { my %k = map { $_ => 1 } @$k; @c = grep { $k{ $_->{kind} // '' } } @c }
    splice @c, 0, $o{offset} if $o{offset};
    splice @c, $o{limit} if defined $o{limit} && @c > $o{limit};
    return \@c;
}
# a path ('' or '/' = the root) to a row, or undef; refuses .. and control characters
sub resolve ($self, $account_id, $path) {
    $self->_note('resolve', $account_id, $path);
    $path //= '';
    die "bad path\n" if $path =~ /[\x00-\x1f\x7f]/ || grep { $_ eq '..' || $_ eq '.' } split m{/+}, $path;
    my $row = $self->root_of($account_id);
    for my $part (grep { length } split m{/+}, NFC($path)) {
        $row = $self->child($row->{item_id}, $part) or return undef;
    }
    return $row;
}
sub path_to ($self, $item) {
    my @n;
    for (my $r = $item; $r && defined $r->{parent_id}; $r = $self->{rows}{ $r->{parent_id} }) { unshift @n, $r->{name} }
    return join '/', @n;
}
sub _under ($self, $item, $ancestor) {    # is $item $ancestor or below it
    for (my $r = $item; $r; $r = defined $r->{parent_id} ? $self->{rows}{ $r->{parent_id} } : undef) { return 1 if $r->{item_id} == $ancestor->{item_id} }
    return 0;
}

sub make_folder ($self, $parent, $name) {
    $self->_note('make_folder', $parent->{item_id}, $name);
    die "exists\n" if $self->child($parent->{item_id}, $name);
    $parent->{mtime} = $self->_now;
    return $self->_insert(account_id => $parent->{account_id}, parent_id => $parent->{item_id}, name => $name, is_dir => 1, kind => 'folder');
}
# a row with a fresh blob; the caller writes tmp_path(account, blob) and commits or abandons. replace => 1 overwrites a live file
# (its row keeps the old blob until the commit); a folder of that name, or a file without replace, is "exists".
sub new_file ($self, $parent, $name, %o) {
    $self->_note('new_file', $parent->{item_id}, $name, $o{replace} ? 'replace' : ());
    my $have = $self->child($parent->{item_id}, $name);
    die "exists\n" if $have && ($have->{is_dir} || !$o{replace});
    my $uuid = _uuid();
    my $row = $have ? { %$have, blob => $uuid } : $self->_insert(account_id => $parent->{account_id}, parent_id => $parent->{item_id}, name => $name, is_dir => 0, blob => $uuid, kind => _kind($name), _mime_cols($name));
    $self->{pending}{$uuid} = { item_id => $row->{item_id}, replace => ($have ? 1 : 0) };
    return $row;
}
sub tmp_path ($self, $account_id, $uuid) { return "$self->{root}/$account_id/tmp/$uuid" }
# ---- encryption at rest, as the real Store does it (Hearth::Drive::Crypt), with a made-up account key: key_id = the account id ----
sub encrypt ($self, @set) { $self->{encrypt} = $set[0] ? 1 : 0 if @set; return $self->{encrypt} }
sub _akey ($self, $id) { require Digest::SHA; return Digest::SHA::sha256("fake account key $id") }
sub blob_writer ($self, $row) {
    require Hearth::Drive::Crypt;
    my $tmp = $self->tmp_path($row->{account_id}, $row->{blob});
    make_path($tmp =~ s{/[^/]+$}{}r);
    return $row->{_writer} = $self->{encrypt} ? Hearth::Drive::Crypt::Writer->new(path => $tmp, key => Hearth::Drive::Crypt::blob_key($self->_akey($row->{account_id}), $row->{blob}), key_id => $row->{account_id})
                                              : Hearth::Drive::Crypt::PlainWriter->new(path => $tmp);
}
sub blob_encrypted ($self, $row) { require Hearth::Drive::Crypt; my $p = $self->blob_path($row) // return undef; return -f $p ? Hearth::Drive::Crypt::is_encrypted($p, $row->{size}) : undef }
sub open_blob ($self, $row) {
    require Hearth::Drive::Crypt;
    my $p = $self->blob_path($row) // die "the file has no bytes\n";
    die "the file $row->{blob} is missing from the store\n" unless -f $p;
    return Hearth::Drive::Crypt::PlainReader->new(path => $p, name => $row->{blob}) unless Hearth::Drive::Crypt::is_encrypted($p, $row->{size});
    my $h = Hearth::Drive::Crypt::read_header($p);
    die "the file $row->{blob} cannot be read: the drive key $h->{key_id} is not account $row->{account_id}'s\n" unless $h->{key_id} == $row->{account_id};
    return Hearth::Drive::Crypt::Reader->new(path => $p, key => Hearth::Drive::Crypt::blob_key($self->_akey($row->{account_id}), $row->{blob}), name => $row->{blob}, size => $row->{size});
}
sub blob_path ($self, $item) { return undef unless defined $item->{blob}; return "$self->{root}/$item->{account_id}/blobs/" . substr($item->{blob}, 0, 2) . "/$item->{blob}" }
sub commit_blob ($self, $row) {
    $self->_note('commit_blob', $row->{item_id}, $row->{blob});
    my $p = delete $self->{pending}{ $row->{blob} } or die "no write in progress for blob $row->{blob}\n";
    my $live = $self->{rows}{ $row->{item_id} } or die "the row is gone\n";
    my $tmp = $self->tmp_path($row->{account_id}, $row->{blob});
    my $size;
    if (my $w = delete $row->{_writer}) { $size = $w->close }
    elsif ($self->{encrypt} && -f $tmp) {      # plain bytes at tmp_path, encryption on: encrypted at the commit
        my $w = Hearth::Drive::Crypt::Writer->new(path => "$tmp.enc", key => Hearth::Drive::Crypt::blob_key($self->_akey($row->{account_id}), $row->{blob}), key_id => $row->{account_id});
        my $r = Hearth::Drive::Crypt::PlainReader->new(path => $tmp); Hearth::Drive::Crypt::pump($r, $w); $r->close; $size = $w->close; CORE::rename("$tmp.enc", $tmp);
    }
    my @st = stat $tmp or die "nothing was written to $tmp: $!\n";
    $size //= $st[7];
    my $dest = $self->blob_path($row);
    make_path($dest =~ s{/[^/]+$}{}r);
    rename $tmp, $dest or die "rename $tmp -> $dest: $!\n";
    my $old = $live->{blob};
    unlink $self->blob_path($live) if $p->{replace} && defined $old && $old ne $row->{blob};
    @$live{qw(blob size mtime)} = ($row->{blob}, $size, $st[9]);
    $live->{kind} = _kind($live->{name}); my %m = _mime_cols($live->{name}); @$live{qw(mime_type mime_subtype)} = @m{qw(mime_type mime_subtype)};
    $self->{rows}{ $live->{parent_id} }{mtime} = $self->_now if defined $live->{parent_id} && $self->{rows}{ $live->{parent_id} };
    return $live;
}
sub abandon_blob ($self, $row) {
    $self->_note('abandon_blob', $row->{item_id}, $row->{blob});
    my $p = delete $self->{pending}{ $row->{blob} } or return 0;
    if (my $w = delete $row->{_writer}) { eval { $w->abort } }
    unlink $self->tmp_path($row->{account_id}, $row->{blob});
    delete $self->{rows}{ $p->{item_id} } unless $p->{replace};     # a new file that never arrived leaves no row
    return 1;
}

sub rename ($self, $item, $new_name) {
    $self->_note('rename', $item->{item_id}, $new_name);
    my $have = $self->child($item->{parent_id}, $new_name);
    die "exists\n" if $have && $have->{item_id} != $item->{item_id};
    $item->{name} = NFC($new_name);
    unless ($item->{is_dir}) { $item->{kind} = _kind($new_name); my %m = _mime_cols($new_name); @$item{qw(mime_type mime_subtype)} = @m{qw(mime_type mime_subtype)} }
    return $item;
}
sub move ($self, $item, $new_parent, %o) {
    $self->_note('move', $item->{item_id}, $new_parent->{item_id}, (defined $o{name} ? ("name=$o{name}") : ()), $o{overwrite} ? 'overwrite' : ());
    die "a folder cannot be moved into itself\n" if $self->_under($new_parent, $item);
    my $n = defined $o{name} ? NFC($o{name}) : $item->{name};
    if (my $have = $self->child($new_parent->{item_id}, $n)) {
        if ($have->{item_id} != $item->{item_id}) { die "exists\n" unless $o{overwrite}; die "a folder is in the way\n" if $have->{is_dir} && !$item->{is_dir}; $self->trash($have) }
    }
    $item->{parent_id} = $new_parent->{item_id};
    $item->{name} = $n;
    $new_parent->{mtime} = $self->_now;
    return $item;
}
sub trash ($self, $item) {
    $self->_note('trash', $item->{item_id});
    die "the root cannot be trashed\n" unless defined $item->{parent_id};
    $item->{deleted_at} = $self->_now; $item->{deleted_from} = $item->{parent_id};
    delete $self->{locks}{$_} for grep { $self->_under($self->{rows}{ $self->{locks}{$_}{item_id} } // {}, $item) } keys %{ $self->{locks} };
    return $item;
}
sub restore ($self, $item) {
    $self->_note('restore', $item->{item_id});
    my $to = $self->{rows}{ $item->{deleted_from} // -1 };
    $to = $self->root_of($item->{account_id}) unless $to && !defined $to->{deleted_at};
    $item->{parent_id} = $to->{item_id}; $item->{deleted_at} = undef; $item->{deleted_from} = undef;
    return $item;
}
sub destroy ($self, $item) {
    $self->_note('destroy', $item->{item_id});
    for my $c (grep { defined $_->{parent_id} && $_->{parent_id} == $item->{item_id} } values %{ $self->{rows} }) { $self->destroy($c) }
    unlink $self->blob_path($item) if defined $item->{blob};
    delete $self->{rows}{ $item->{item_id} };
    return 1;
}
sub copy ($self, $item, $new_parent, $name) {
    $self->_note('copy', $item->{item_id}, $new_parent->{item_id}, $name);
    die "exists\n" if $self->child($new_parent->{item_id}, $name);
    die "into itself\n" if $self->_under($new_parent, $item);
    my $new;
    if ($item->{is_dir}) {
        $new = $self->make_folder($new_parent, $name);
        $self->copy($_, $new, $_->{name}) for @{ $self->children($item->{item_id}) };
    }
    else {
        $new = $self->_insert(account_id => $new_parent->{account_id}, parent_id => $new_parent->{item_id}, name => $name, is_dir => 0, blob => _uuid(), size => $item->{size}, mtime => $item->{mtime}, kind => $item->{kind}, mime_type => $item->{mime_type}, mime_subtype => $item->{mime_subtype});
        my $dest = $self->blob_path($new);
        make_path($dest =~ s{/[^/]+$}{}r);
        if ($self->blob_encrypted($item)) {      # a blob's key is its uuid's: the copy is decrypted and encrypted again under its own
            my $r = $self->open_blob($item); my $tmp = { %$new }; my $w = $self->blob_writer($tmp); Hearth::Drive::Crypt::pump($r, $w); $w->close; CORE::rename($w->path, $dest) or die "copy: $!\n";
        }
        else { File::Copy::copy($self->blob_path($item), $dest) or die "copy: $!\n" }
    }
    return $new;
}
# (bytes, files, items) a copy of the item would add: it and everything live under it
sub subtree_size ($self, $item) {
    my ($b, $f, $n) = (0, 0, 0);
    my @todo = ($item);
    while (my $r = shift @todo) { $n++; if ($r->{is_dir}) { push @todo, @{ $self->children($r->{item_id}) } } else { $f++; $b += $r->{size} // 0 } }
    return ($b, $f, $n);
}
# (bytes, files) over everything the account has, the trash included
sub usage ($self, $account_id) {
    $self->_note('usage', $account_id);
    my @f = grep { $_->{account_id} == $account_id && !$_->{is_dir} } values %{ $self->{rows} };
    my $b = 0; $b += $_->{size} for @f;
    return ($b, scalar @f);
}
sub quota_for ($self, $account_id) { return $self->{quotas}{$account_id} }    # MB, or undef for the default
sub maintenance_on ($self) { return $self->{maintenance} ? 1 : 0 }
sub set_maintenance ($self, $on) { $self->{maintenance} = $on ? 1 : 0; return 1 }
sub set_quota ($self, $account_id, $mb) { $self->{quotas}{$account_id} = $mb; return 1 }
sub find ($self, $account_id, $q, %o) { my $f = _fold($q); return [ grep { $_->{account_id} == $account_id && index(_fold($_->{name}), $f) >= 0 } $self->_live ] }

# ---- locks ---------------------------------------------------------------------------------------------------------------------
sub _purge_locks ($self) { my $now = $self->_now; delete $self->{locks}{$_} for grep { $self->{locks}{$_}{expires_at} <= $now } keys %{ $self->{locks} }; return }
sub lock ($self, $item, %o) {
    $self->_note('lock', $item->{item_id}, $o{depth} // 0, $o{timeout});
    die "locked\n" if @{ $self->locks_on($item, inherited => 1) };
    if (($o{depth} // 0) eq 'infinity' && $item->{is_dir}) { for my $l (values %{ $self->{locks} }) { my $on = $self->{rows}{ $l->{item_id} }; die "locked\n" if $on && $on->{item_id} != $item->{item_id} && $self->_under($on, $item) } }
    my $token = _uuid();
    my $l = { token => $token, item_id => $item->{item_id}, account_id => $item->{account_id}, owner => $o{owner}, depth => (($o{depth} // 0) eq 'infinity' ? 'infinity' : 0), expires_at => $self->_now + ($o{timeout} // 600) };
    $self->{locks}{$token} = $l;
    return { token => $token, expires_at => $l->{expires_at} };
}
sub refresh_lock ($self, $token, $timeout) {
    $self->_note('refresh_lock', $token, $timeout);
    $self->_purge_locks;
    my $l = $self->{locks}{$token} or return undef;
    $l->{expires_at} = $self->_now + $timeout;
    return { %$l };
}
sub unlock ($self, $token) { $self->_note('unlock', $token); $self->_purge_locks; return delete $self->{locks}{$token} ? 1 : 0 }
# the live locks on an item; inherited => 1 adds the depth-infinity locks of its ancestors
sub locks_on ($self, $item, %o) {
    $self->_note('locks_on', $item->{item_id}, $o{inherited} ? 'inherited' : ());
    $self->_purge_locks;
    my @l = grep { $_->{item_id} == $item->{item_id} } values %{ $self->{locks} };
    if ($o{inherited}) {
        for (my $r = defined $item->{parent_id} ? $self->{rows}{ $item->{parent_id} } : undef; $r; $r = defined $r->{parent_id} ? $self->{rows}{ $r->{parent_id} } : undef) {
            push @l, grep { $_->{item_id} == $r->{item_id} && $_->{depth} eq 'infinity' } values %{ $self->{locks} };
        }
    }
    return [ map { { %$_ } } sort { $a->{token} cmp $b->{token} } @l ];
}

# ---- what a name says (the index's kinds, enough for Content-Type) ----------------------------------------------------------
my %MIME = (txt => 'text/plain', md => 'text/markdown', html => 'text/html', htm => 'text/html', css => 'text/css', csv => 'text/csv', json => 'application/json', xml => 'application/xml',
            pdf => 'application/pdf', zip => 'application/zip', jpg => 'image/jpeg', jpeg => 'image/jpeg', png => 'image/png', gif => 'image/gif', webp => 'image/webp', svg => 'image/svg+xml',
            mp4 => 'video/mp4', mov => 'video/quicktime', mp3 => 'audio/mpeg', m4a => 'audio/mp4', doc => 'application/msword', docx => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document');
sub _ext ($n) { return lc(($n // '') =~ /\.([A-Za-z0-9]+)$/ ? $1 : '') }
sub _mime ($n) { return $MIME{ _ext($n) } // 'application/octet-stream' }
sub _mime_cols ($n) { my ($t, $s) = split m{/}, _mime($n), 2; return (mime_type => $t, mime_subtype => $s) }
sub _kind ($n) { my $m = _mime($n); return $m =~ m{^image/} ? 'image' : $m =~ m{^video/} ? 'video' : $m eq 'application/pdf' ? 'pdf' : $m =~ m{^text/} ? 'text' : undef }

1;
