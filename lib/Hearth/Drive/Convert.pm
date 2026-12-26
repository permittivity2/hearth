package Hearth::Drive::Convert;
use v5.36;
use Encode ();
use Unicode::Normalize qw(NFC);
use Time::HiRes ();
use File::Copy ();
use JSON::PP ();
use Hearth::Drive::Store;
use Hearth::Drive::Crypt;
use Digest::SHA ();

# Moving an account's folder from the old tree layout (names on the disk, what every folder had before 0.97.0) to
# blobs-v1 (docs/drive.md, "The layout on disk"), and the checks that go with the new one. Everything here is a
# function over a Hearth::Drive::Store (its dbh and root) and one account, run AS THE FOLDER'S OWNER by the verbs in
# Hearth::Drive (on shared storage root reads nothing); each returns a report of counts -- never a file's name, except
# the renames the operator must know about. This file is the one place that still reads a tree: the walk of its
# folders and the page's old trash (<home>/.Trash/ with its record .Trash/.meta.json, { "<name here>": { name, from,
# at } }) live here and nowhere else, for the suite that upgrades from 0.98 and runs `hearth drive convert` once.
#
#   convert($store, $id, dry_run => 0|1)   the tree layout -> blobs-v1: every file becomes a row and a blob, every
#                                          folder a row, .Trash/ the trashed rows; the rows the 0.84.0 index wrote are
#                                          matched by rel and kept (their facts survive); names that differ only by
#                                          case within a folder (allowed on Linux, refused by the row model) are
#                                          renamed "name (2)" and listed. Resumable: the rows of a folder are written
#                                          and committed before its files are moved, so a run cut short leaves rows
#                                          whose blobs are not there yet and files still in the tree -- the next run
#                                          finds the files, matches the rows, moves the bytes and goes on. The
#                                          marker .hearth-layout is written last.
#   fsck($store, $id, fix => 0|1)          every file row has its blob and the size matches; every blob has a row;
#                                          tmp/ older than a day is removed with fix; an orphan blob is moved to
#                                          lost/ with fix (never deleted); the modes under the folder are what the
#                                          Store says (tightened with fix).
#   export($store, $id, $dir)              a readable tree of the account's files under $dir, the trash under Trash/
#                                          (for a tree account: a plain copy).
#   import_tree($store, $id, $src, %o)     the other way: a directory tree from another system into the account's rows
#                                          and blobs (hearth drive import).
#   encrypt_account($store, $id, back => 0|1, dry_run => 0|1)   every blob of the account encrypted with the suite's key (back:
#                                          decrypted), one at a time through tmp/ with an fsync and a rename over the old bytes;
#                                          resumable by the header (a blob of the asked kind already is left alone); the account's
#                                          encrypted:<id> in drive.settings set (removed with back) when every blob is done.
#                                          (hearth drive encrypt; docs/drive.md "Encryption at rest")
# Names on the disk of the tree layout are UTF-8 bytes; the rows hold characters in NFC. Blob paths are ASCII.

our $ABORT_AFTER;          # a test's hook: die once this many files have been moved (a conversion cut short), or encrypted
use constant OURS => qw(blobs tmp lost);
use constant STORE_MARK => '.hearth-store';     # inside blobs/, tmp/ and lost/: these directories are the store's, not a person's folder

sub _b ($s) { return Encode::encode('UTF-8', $s) }
sub _c ($b) { return eval { Encode::decode('UTF-8', $b, Encode::FB_CROAK | Encode::LEAVE_SRC) } // $b }
sub _mkdir ($dir, $mode = Hearth::Drive::Store::MODE_DIR) { return 1 if -d $dir; mkdir $dir, $mode or -d $dir or die "cannot create $dir: $!\n"; return 1 }
sub _mark ($dir) { _mkdir($dir, $dir =~ m{/blobs$} ? Hearth::Drive::Store::MODE_DIR : Hearth::Drive::Store::MODE_PRIVATE); my $m = "$dir/" . STORE_MARK; unless (-f $m) { open my $fh, '>', $m or die "cannot write $m: $!\n"; print {$fh} "blobs-v1\n"; close $fh; chmod Hearth::Drive::Store::MODE_FILE, $m } return 1 }
sub _ours ($home, $name) { return (-d "$home/$name" && -f "$home/$name/" . STORE_MARK) ? 1 : 0 }
sub _mb ($b) { return sprintf('%.1f MB', ($b // 0) / 1048576) }

# a free name on the disk in $dir (bytes), from a character name
sub _free_on_disk ($dir, $name) {
    my $taken = sub ($n) { my $p = "$dir/" . _b($n); return -e $p || -l $p };
    return $name unless $taken->($name);
    my ($base, $ext) = $name =~ /^(.+?)(\.[^.]*)?$/;
    $ext //= '';
    for my $i (2 .. 9999) { my $n = "$base ($i)$ext"; return $n unless $taken->($n) }
    return "$base " . time . $ext;
}

# ---- the tree layout -> blobs-v1 --------------------------------------------------------------------------------------
sub convert ($store, $id, %o) {
    my $t0 = Time::HiRes::time;
    my $home = $store->home_of($id);
    my %n = (folders => 0, files => 0, bytes => 0, trash => 0, renames => [], set_aside => 0, stale_rows => 0, shares_dropped => 0, grants_dropped => 0, leftovers => 0, seconds => 0, dry_run => ($o{dry_run} ? 1 : 0));
    return { %n, ok => 1, skipped => 'no folder' } unless -d $home;
    if ($store->layout_of($id) eq 'blobs-v1') {
        eval { $store->set_layout($id, 'blobs-v1') } unless $o{dry};     # a folder converted before the database key existed gets it now
        return { %n, ok => 1, skipped => 'already in the blobs-v1 layout' };
    }
    my $ctx = { store => $store, id => $id, home => $home, n => \%n, dry => ($o{dry_run} ? 1 : 0), dbh => $store->dbh };
    # a person's folder named like one of the store's directories makes way (a resumed run finds the store's own, marked)
    for my $d (OURS) {
        next unless -e "$home/$d" || -l "$home/$d";
        next if _ours($home, $d);
        my $to = _free_on_disk($home, "$d (2)");
        push @{ $n{renames} }, [ $d, $to, "the name is the store's" ];
        rename "$home/$d", "$home/" . _b($to) or die "cannot rename $d: $!\n" unless $ctx->{dry};
    }
    unless ($ctx->{dry}) { _mark("$home/$_") for OURS }
    my $root = $ctx->{dry} ? { item_id => 0, rel => '', account_id => $id } : $store->root_of($id);
    _convert_dir($ctx, $home, $root, '', 1);
    _convert_trash($ctx, $root);
    unless ($ctx->{dry}) {
        my $dbh = $ctx->{dbh};
        # the index's rows for what is no longer on the disk go (what is on it was matched above)
        $n{stale_rows} = $dbh->do("DELETE FROM drive.items WHERE account_id = ? AND parent_id IS NULL AND deleted_at IS NULL AND name <> ''", undef, $id) + 0;
        # a share or a grant names its row from now on; one whose path is gone is dropped (it answered 404 already)
        for my $t (qw(shares grants)) {
            $dbh->do("UPDATE drive.$t s SET item_id = i.item_id FROM drive.items i WHERE s.account_id = ? AND s.item_id IS NULL AND i.account_id = s.account_id AND i.rel = normalize(s.rel, NFC) AND i.deleted_at IS NULL AND i.parent_id IS NOT NULL", undef, $id);
            $n{"${t}_dropped"} = $dbh->do("DELETE FROM drive.$t WHERE account_id = ? AND item_id IS NULL", undef, $id) + 0;
        }
        $n{leftovers} = _rmdirs($ctx, $home, 1);
        $store->check_modes($id, fix => 1);          # the home itself was 2770 in the tree layout; the blobs are chmod'ed as they move
        $store->set_layout($id, 'blobs-v1');
    }
    $n{seconds} = sprintf('%.1f', Time::HiRes::time - $t0) + 0;
    $n{ok} = 1;
    return \%n;
}

# a free name under $parent for an entry that must be renamed: "$name (2)", (3) ... -- a row of a candidate name that a run cut
# short left without its bytes (a file row whose blob is not on the disk) is not in the way: it is the row this entry got
# last time, and _upsert matches and reuses it, so a resumed run renames to the same name and leaves no row behind
sub _free_row_name ($store, $parent, $name, $seen) {
    my $busy = sub ($n) {
        return 1 if $seen->{ lc $n };
        my $c = $store->child($parent, $n) or return 0;
        return 1 if $c->{is_dir} || !defined $c->{blob};
        return -e $store->blob_path_of($c->{account_id}, $c->{blob}) ? 1 : 0;
    };
    my ($base, $ext) = $name =~ /^(.+?)(\.[^.]*)?$/;
    $ext //= '';
    for my $i (2 .. 9999) { my $n = "$base ($i)$ext"; return $n unless $busy->($n) }
    return "$base " . time . $ext;
}

# one folder of the tree: its entries become rows (the sub-folders' rows and the files' rows in one transaction,
# committed), then the files' bytes move to blobs/, then the sub-folders in turn. $dir and the entries are bytes;
# $rel_disk is the path as the index knew it (decoded, not normalised); the rows get the NFC names and the parent's rel.
sub _convert_dir ($ctx, $dir, $parent, $rel_disk, $top = 0) {
    my ($store, $n, $dry) = @{$ctx}{qw(store n dry)};
    opendir my $dh, $dir or die "cannot read a folder: $!\n";
    my @entries = sort grep { $_ ne '.' && $_ ne '..' } readdir $dh;
    closedir $dh;
    my (@dirs, @files, %seen);
    for my $e (@entries) {
        next if $top && ($e eq '.Trash' || $e eq Hearth::Drive::Store::LAYOUT_MARKER || ((grep { $_ eq $e } OURS) && _ours($ctx->{home}, $e)));   # the store's own directories (marked); a person's folder of that name was renamed above (a dry run walks it)
        my $path = "$dir/$e";
        my @st = lstat $path or next;
        my $name = _c($e);
        my $rd = length $rel_disk ? "$rel_disk/$name" : $name;
        unless (-f _ || -d _) {                      # a symlink, a socket, a fifo: never shown, never followed; set aside, never lost
            $n->{set_aside}++;
            unless ($dry) { my $lost = $store->lost_dir($ctx->{id}); my $as = _free_on_disk($lost, 'set-aside ' . ($rd =~ s{/}{_}gr)); rename $path, "$lost/" . _b($as) or die "cannot set aside an entry: $!\n" }
            next;
        }
        my $nfc = NFC($name);
        $nfc = substr($nfc, 0, Hearth::Drive::Store::NAME_MAX) if length $nfc > Hearth::Drive::Store::NAME_MAX;
        # two entries of this folder that differ only by case or by form (NFD/NFC) -- or, on a resumed run, a row made
        # for another entry that this name would collide with (its rel says which entry it is) -- the later one is renamed
        my $taken = $store->child($parent, $nfc);
        if ($seen{ lc $nfc }++ || ($taken && $taken->{rel} ne (length $parent->{rel} ? "$parent->{rel}/$nfc" : $nfc))) {
            my $free = _free_row_name($store, $parent, $nfc, \%seen);
            push @{ $n->{renames} }, [ $rd, $free, 'a name differing only by case or form from another in the folder' ];
            $nfc = $free;
            $seen{ lc $nfc }++;
        }
        if (-d _) { push @dirs, { path => $path, name => $nfc, rel_disk => $rd, mtime => $st[9] } }
        else      { push @files, { path => $path, name => $nfc, rel_disk => $rd, size => $st[7], mtime => $st[9] } }
    }
    if ($dry) {
        $n->{folders} += @dirs; $n->{files} += @files; $n->{bytes} += $_->{size} for @files;
        _convert_dir($ctx, $_->{path}, $parent, $_->{rel_disk}) for @dirs;
        return;
    }
    my $dbh = $ctx->{dbh};
    $dbh->begin_work;
    eval {
        $_->{row} = _upsert($ctx, $parent, $_, 1) for @dirs;
        $_->{row} = _upsert($ctx, $parent, $_, 0) for @files;
        $dbh->commit; 1;
    } or do { my $e = $@; eval { $dbh->rollback }; die $e };
    for my $f (@files) {
        my $dest = $store->blob_path_of($ctx->{id}, $f->{row}{blob});
        _mkdir($dest =~ s{/[^/]+$}{}r);
        rename $f->{path}, $dest or die "cannot move a file into the store: $!\n";
        chmod Hearth::Drive::Store::MODE_FILE, $dest;
        if (my $old = $f->{row}{_old_blob}) { my $op = $store->blob_path_of($ctx->{id}, $old); unlink $op if defined $op }
        $n->{files}++; $n->{bytes} += $f->{size};
        die "aborted after $n->{files} files (a test)\n" if defined $ABORT_AFTER && $n->{files} >= $ABORT_AFTER;
    }
    for my $d (@dirs) { $n->{folders}++; _convert_dir($ctx, $d->{path}, $d->{row}, $d->{rel_disk}) }
    return;
}

# the row for one entry: the index's row at that path (matched by the disk's rel, or by the row's rel on a resumed run) is
# kept and completed, else a new row; a file gets its blob uuid here, before its bytes move. Inside the folder's transaction.
sub _upsert ($ctx, $parent, $e, $is_dir) {
    my ($store, $dbh, $id) = @{$ctx}{qw(store dbh id)};
    my $rel = length $parent->{rel} ? "$parent->{rel}/$e->{name}" : $e->{name};
    my $have = $dbh->selectrow_hashref('SELECT item_id, rel, parent_id, blob::text AS blob, size, mtime FROM drive.items WHERE account_id = ? AND rel = ? AND deleted_at IS NULL ORDER BY (parent_id IS NOT NULL) DESC LIMIT 1', undef, $id, $rel)
            // ($rel ne $e->{rel_disk} ? $dbh->selectrow_hashref('SELECT item_id, rel, parent_id, blob::text AS blob, size, mtime FROM drive.items WHERE account_id = ? AND rel = ? AND deleted_at IS NULL AND parent_id IS NULL', undef, $id, $e->{rel_disk}) : undef);
    my ($kind, $mt, $ms) = $is_dir ? (undef, undef, undef) : (Hearth::Drive::Extract::kind_of($e->{name}), Hearth::Drive::Store::_mime_of($e->{name}));
    $dbh->do('DELETE FROM drive.items WHERE account_id = ? AND rel = ? AND item_id <> ?', undef, $id, $rel, $have ? $have->{item_id} : 0);   # a stale row of the index in the way
    my %row;
    if ($have) {
        my $blob = $have->{blob};
        my $old;
        if (!$is_dir) {
            # a resumed run: the row has its blob; when the bytes are there already AND the file is back in the tree, the file wins
            if (defined $blob && -e $store->blob_path_of($id, $blob)) { $old = $blob; $blob = $store->fresh_uuid }
            $blob //= $store->fresh_uuid;
        }
        $dbh->do(<<'SQL', undef, $parent->{item_id}, $e->{name}, $rel, ($is_dir ? 't' : 'f'), $blob, ($is_dir ? undef : $e->{size}), $e->{mtime}, $kind, $mt, $ms, $e->{size}, $e->{mtime}, $have->{item_id});
UPDATE drive.items SET parent_id = $1, name = $2, haystack = lower($3) || substr(haystack, char_length(rel) + 1), rel = $3, is_dir = $4, blob = $5::uuid, size = $6, mtime = $7,
       kind = $8, mime_type = $9, mime_subtype = $10, gone_at = NULL, seen_at = now(),
       extractor_version = CASE WHEN size IS DISTINCT FROM $11 OR mtime <> $12 THEN NULL ELSE extractor_version END
 WHERE item_id = $13
SQL
        %row = (item_id => $have->{item_id}, rel => $rel, blob => $blob, _old_blob => $old, account_id => $id);
    }
    else {
        my $blob = $is_dir ? undef : $store->fresh_uuid;
        my ($new) = $dbh->selectrow_array('INSERT INTO drive.items (account_id, parent_id, rel, name, is_dir, blob, size, mtime, kind, mime_type, mime_subtype, haystack) VALUES (?, ?, ?, ?, ?, ?::uuid, ?, ?, ?, ?, ?, lower(?)) RETURNING item_id',
                                          undef, $id, $parent->{item_id}, $rel, $e->{name}, ($is_dir ? 't' : 'f'), $blob, ($is_dir ? undef : $e->{size}), $e->{mtime}, $kind, $mt, $ms, $rel);
        %row = (item_id => $new, rel => $rel, blob => $blob, account_id => $id);
    }
    return \%row;
}

# the page's old trash, read for the conversion: <home>/.Trash/ and its record. What is here, newest first:
# { name (here), orig, from, at, kind => file|folder|link, size }; every value of the record is checked before use
sub _trash_dir ($home) { return "$home/.Trash" }
sub _trash_meta_path ($home) { return _trash_dir($home) . '/.meta.json' }
sub _ok_user_name ($n) { return defined $n && Hearth::Drive::Store::user_name_ok($n) }
sub _ok_rel ($rel) {
    my @p = split m{/+}, $rel // '';
    for (@p) { return 0 if !length || $_ eq '.' || $_ eq '..' || /[\x00-\x1f\x7f]/ }
    return 0 if @p && $p[0] eq '.Trash';
    return 1;
}
sub _trash_entries ($home) {
    my $dir = _trash_dir($home);
    opendir my $dh, $dir or return [];
    my $meta = -f _trash_meta_path($home) ? eval { JSON::PP->new->utf8->decode(do { local (@ARGV, $/) = (_trash_meta_path($home)); <> }) } : undef;
    $meta = {} unless ref $meta eq 'HASH';
    my @out;
    for my $b (grep { !/^\./ } readdir $dh) {
        my @st = lstat "$dir/$b" or next;
        my $n = _c($b);
        my $e = ref $meta->{$n} eq 'HASH' ? $meta->{$n} : {};
        my $kind = -l _ ? 'link' : -d _ ? 'folder' : 'file';
        push @out, { name => $n, orig => (_ok_user_name($e->{name}) ? $e->{name} : $n), from => (defined $e->{from} && _ok_rel($e->{from}) ? $e->{from} : ''),
                     at => (($e->{at} // '') =~ /^\d+$/ ? $e->{at} + 0 : $st[10]), kind => $kind, size => ($kind eq 'file' ? $st[7] : undef) };
    }
    closedir $dh;
    return [ sort { $b->{at} <=> $a->{at} || lc $a->{name} cmp lc $b->{name} } @out ];
}

# .Trash/ -> trashed rows: deleted_at from the record (else the entry's ctime), deleted_from the recorded folder when it
# still lives; a trashed folder's contents hang under its row. The record and the directory go at the end.
sub _convert_trash ($ctx, $root) {
    my ($store, $n, $dry, $home, $id) = @{$ctx}{qw(store n dry home id)};
    return unless -d _trash_dir($home);
    my $dbh = $ctx->{dbh};
    for my $e (@{ _trash_entries($home) }) {
        my $path = _trash_dir($home) . '/' . _b($e->{name});
        if ($e->{kind} eq 'link') {
            $n->{set_aside}++;
            unless ($dry) { my $lost = $store->lost_dir($id); my $as = _free_on_disk($lost, 'set-aside .Trash_' . $e->{name}); rename $path, "$lost/" . _b($as) or die "cannot set aside an entry: $!\n" }
            next;
        }
        $n->{trash}++;
        if ($dry) {
            if ($e->{kind} eq 'file') { $n->{files}++; $n->{bytes} += $e->{size} // 0 } else { $n->{folders}++; _convert_dir($ctx, $path, { item_id => 0, rel => '', account_id => $id }, ".Trash/$e->{name}") }
            next;
        }
        my $name = NFC($e->{orig});
        my $from = length $e->{from} ? eval { $store->resolve($id, $e->{from}) } : undef;
        my $from_id = ($from && $from->{is_dir} && $from->{rel} !~ m{^\.Trash/}) ? $from->{item_id} : undef;
        my @st = lstat $path or next;
        my $is_dir = $e->{kind} eq 'folder' ? 1 : 0;
        # a run cut short between the row and the move left a row without its bytes: reuse it
        my $have = $dbh->selectrow_hashref('SELECT item_id, rel, blob::text AS blob FROM drive.items WHERE account_id = ? AND deleted_at IS NOT NULL AND name = ? AND extract(epoch FROM deleted_at)::bigint = ? AND is_dir = ? AND (blob IS NULL OR size = ?)', undef, $id, $name, $e->{at}, ($is_dir ? 't' : 'f'), $st[7]);
        $have = undef if $have && !$is_dir && -e $store->blob_path_of($id, $have->{blob});
        my $row;
        if ($have) { $row = { item_id => $have->{item_id}, rel => $have->{rel}, blob => $have->{blob}, account_id => $id } }
        else {
            my ($item) = $dbh->selectrow_array("SELECT nextval(pg_get_serial_sequence('drive.items', 'item_id'))");
            my $rel = ".Trash/$item/$name";
            my $blob = $is_dir ? undef : $store->fresh_uuid;
            my ($kind, $mt, $ms) = $is_dir ? (undef, undef, undef) : (Hearth::Drive::Extract::kind_of($name), Hearth::Drive::Store::_mime_of($name));
            $dbh->do('INSERT INTO drive.items (item_id, account_id, parent_id, rel, name, is_dir, blob, size, mtime, kind, mime_type, mime_subtype, haystack, deleted_at, deleted_from) VALUES (?, ?, NULL, ?, ?, ?, ?::uuid, ?, ?, ?, ?, ?, lower(?), to_timestamp(?), ?)',
                     undef, $item, $id, $rel, $name, ($is_dir ? 't' : 'f'), $blob, ($is_dir ? undef : $st[7]), $st[9], $kind, $mt, $ms, $rel, $e->{at}, $from_id);
            $row = { item_id => $item, rel => $rel, blob => $blob, account_id => $id };
        }
        if ($is_dir) { $n->{folders}++; _convert_dir($ctx, $path, $row, ".Trash/$e->{name}") }
        else {
            my $dest = $store->blob_path_of($id, $row->{blob});
            _mkdir($dest =~ s{/[^/]+$}{}r);
            rename $path, $dest or die "cannot move a trashed file into the store: $!\n";
            chmod Hearth::Drive::Store::MODE_FILE, $dest;
            $n->{files}++; $n->{bytes} += $st[7];
        }
    }
    unless ($dry) { unlink _trash_meta_path($home) }
    return;
}

# the tree's directories, empty now, go (bottom-up); what would not go is counted. Returns the count of leftovers.
sub _rmdirs ($ctx, $dir, $top = 0) {
    my $left = 0;
    opendir my $dh, $dir or return 1;
    my @entries = grep { $_ ne '.' && $_ ne '..' } readdir $dh;
    closedir $dh;
    for my $e (@entries) {
        next if $top && ($e eq Hearth::Drive::Store::LAYOUT_MARKER || grep { $_ eq $e } OURS);
        my $p = "$dir/$e";
        if (-d $p && !-l $p) { $left += _rmdirs($ctx, $p); rmdir $p or $left++ }
        else { $left++ }
    }
    return $left;
}

# ---- fsck ------------------------------------------------------------------------------------------------------------------
sub fsck ($store, $id, %o) {
    my $home = $store->home_of($id);
    return { layout => 'none', ok => 1 } unless -d $home;
    my $layout = $store->layout_of($id);
    return { layout => 'tree', ok => 1 } if $layout ne 'blobs-v1';
    my $fix = $o{fix} ? 1 : 0;
    my %n = (layout => 'blobs-v1', files => 0, missing => 0, size_mismatch => 0, orphans => 0, tmp_old => 0, strays => 0, lost => 0, modes => 0, fixed => 0, encrypted => 0, plain => 0);
    @n{qw(verified unreadable corrupt)} = (0, 0, 0) if $o{verify};
    my $dbh = $store->dbh;
    my $rows = $dbh->selectall_arrayref("SELECT item_id, blob::text, size, encode(sha256, 'hex') FROM drive.items WHERE account_id = ? AND blob IS NOT NULL", undef, $id);
    my %known;
    for my $r (@$rows) {
        my ($item, $blob, $size, $sha) = @$r;
        $known{$blob} = 1;
        $n{files}++;
        my $path = $store->blob_path_of($id, $blob);
        my @st = stat $path;
        if (!@st) { $n{missing}++; next }
        # an encrypted blob: the header and the arithmetic (header + the row's size + a tag per 64 KiB chunk); a plain one: the size
        my $enc = Hearth::Drive::Crypt::is_encrypted($path, $size // 0);
        if ($enc) { $n{encrypted}++ }
        elsif ($st[7] == ($size // -1)) { $n{plain}++ }
        else {
            $n{size_mismatch}++;
            my $h = Hearth::Drive::Crypt::read_header($path);
            my $real = $h ? Hearth::Drive::Crypt::plain_size($st[7]) : $st[7];       # a header whose sizes add up: the row is wrong, not the blob
            if ($fix && defined $real) { $dbh->do('UPDATE drive.items SET size = ?, extractor_version = NULL, sha256 = NULL WHERE item_id = ?', undef, $real, $item); $n{fixed}++ }
            next;
        }
        next unless $o{verify};
        # --verify: every byte read back (an encrypted blob decrypted, every chunk's tag checked) and the sha256 compared where one is kept
        my $digest = eval {
            my $rd = $store->open_blob({ account_id => $id, blob => $blob, size => $size });
            my $d = Digest::SHA->new(256);
            while (1) { my $b = $rd->read(4 * Hearth::Drive::Crypt::CHUNK); last unless length $b; $d->add($b) }
            $rd->close;
            $d->hexdigest;
        };
        if (!defined $digest) { $n{unreadable}++; push @{ $n{unreadable_blobs} }, $blob; next }
        if (defined $sha && $digest ne $sha) { $n{corrupt}++; push @{ $n{corrupt_blobs} }, $blob; next }
        $n{verified}++;
    }
    if (opendir my $bh, "$home/blobs") {
        for my $ab (grep { /^[0-9a-f]{2}$/ } readdir $bh) {
            opendir my $dh, "$home/blobs/$ab" or next;
            for my $f (grep { !/^\./ } readdir $dh) {
                next if $known{$f};
                $n{orphans}++;
                if ($fix) { my $lost = $store->lost_dir($id); rename "$home/blobs/$ab/$f", "$lost/$f" and $n{fixed}++ }
            }
            closedir $dh;
        }
        closedir $bh;
    }
    if (opendir my $th, "$home/tmp") {
        for my $f (grep { !/^\./ } readdir $th) {
            my @st = stat "$home/tmp/$f" or next;
            next unless -f _ && $st[9] < time - 86400;
            $n{tmp_old}++;
            if ($fix) { unlink "$home/tmp/$f" and $n{fixed}++ }
        }
        closedir $th;
    }
    if (opendir my $lh, "$home/lost") { $n{lost} = grep { !/^\./ } readdir $lh; closedir $lh }
    my %ours = map { $_ => 1 } ('.', '..', OURS, Hearth::Drive::Store::LAYOUT_MARKER);
    if (opendir my $hh, $home) { $n{strays} = grep { !$ours{$_} } readdir $hh; closedir $hh }
    # the modes (Hearth::Drive::Store, the comment at its top): a folder converted before 0.99.0 is 2770/0660 from the tree layout
    my ($loose, $tightened) = $store->check_modes($id, fix => $fix);
    $n{modes} = $loose - $tightened; $n{fixed} += $tightened;
    $n{ok} = ($n{missing} + $n{size_mismatch} + $n{orphans} + $n{tmp_old} + $n{strays} + $n{modes} + ($n{unreadable} // 0) + ($n{corrupt} // 0)) ? 0 : 1;
    return \%n;
}

# ---- export: the files as files, with their names, under $dest ---------------------------------------------------------------
sub export ($store, $id, $dest, %o) {
    my $home = $store->home_of($id);
    die "no folder for that account\n" unless -d $home;
    my %n = (folders => 0, files => 0, bytes => 0, trash => 0, missing => 0, layout => $store->layout_of($id));
    my $ctx = { store => $store, id => $id, n => \%n };
    _mkdir($dest);
    if ($n{layout} eq 'blobs-v1') {
        _export_dir($ctx, $store->root_of($id), $dest);
        my $trashed = $store->children($id, trashed => 1);
        if (@$trashed) {
            _mkdir("$dest/Trash");
            for my $t (@$trashed) {
                $n{trash}++;
                my $p = "$dest/Trash/" . _b(_free_on_disk("$dest/Trash", $t->{name}));
                if ($t->{is_dir}) { $n{folders}++; _mkdir($p); _export_dir($ctx, $t, $p) } else { _export_file($ctx, $t, $p) }
            }
        }
        return \%n;
    }
    # the tree layout: a plain copy, .Trash/ as Trash/ without its record
    require File::Find;
    File::Find::find({ no_chdir => 1, preprocess => sub { sort @_ }, wanted => sub {
        my $p = $File::Find::name;
        return if $p eq $home;
        my $rel = substr($p, length($home) + 1);
        return if $rel eq Hearth::Drive::Store::LAYOUT_MARKER || $rel eq '.Trash/.meta.json';
        my $to = "$dest/" . ($rel =~ s{^\.Trash(/|$)}{Trash$1}r);
        my @st = lstat $p or return;
        return if -l _;
        if (-d _) { $n{folders}++ unless $rel eq '.Trash'; _mkdir($to); return }
        return unless -f _;
        File::Copy::copy($p, $to) or die "cannot copy a file: $!\n";
        utime $st[8], $st[9], $to;
        $n{files}++; $n{bytes} += $st[7];
    } }, $home);
    if (opendir my $th, "$home/.Trash") { $n{trash} = grep { !/^\./ } readdir $th; closedir $th }
    return \%n;
}
sub _export_dir ($ctx, $row, $dir) {
    my ($store, $n) = @{$ctx}{qw(store n)};
    for my $c (@{ $store->children($row) }) {
        my $p = "$dir/" . _b($c->{name});
        if ($c->{is_dir}) { $n->{folders}++; _mkdir($p); _export_dir($ctx, $c, $p) } else { _export_file($ctx, $c, $p) }
    }
    return;
}
sub _export_file ($ctx, $row, $path) {
    my ($store, $n) = @{$ctx}{qw(store n)};
    my $blob = $store->blob_path($row);
    unless (defined $blob && -f $blob) { $n->{missing}++; return }
    my $in = $store->open_blob($row);                                 # an encrypted blob is written out plain: export is the readable copy
    my $w = Hearth::Drive::Crypt::PlainWriter->new(path => $path);
    Hearth::Drive::Crypt::pump($in, $w); $in->close; $w->close;
    chmod 0640, $path;
    utime $row->{mtime}, $row->{mtime}, $path;
    $n->{files}++; $n->{bytes} += $row->{size} // 0;
    return;
}

# ---- import: a directory tree from another system into the account's drive (hearth drive import) ------------------------------
# import_tree($store, $id, $src, into => [ folder names ], replace => 0|1, dry_run => 0|1, verbose => 0|1) ->
#   { ok, files, bytes, dirs, existed, skipped, lines }
# $src is walked in name order; every folder becomes a row (or is the one already there), every file a row and a blob --
# copied into the store's tmp/ and committed as an upload is, the file's own mtime kept. A symlink, anything that is not a
# file or a folder, a name starting with .Trash (the old page's trash) and a name the rows refuse (a dot name, a backslash)
# are skipped and said; a file that is there already is left alone unless replace => 1. `lines` is what the verb prints
# before its summary (skipped, left alone, and with verbose each file copied); nothing is written on a dry run.
sub import_tree ($store, $id, $src, %o) {
    my $dry = $o{dry_run} ? 1 : 0;
    my %n = (ok => 1, files => 0, bytes => 0, dirs => 0, existed => 0, skipped => 0, lines => []);
    my $say = sub (@l) { push @{ $n{lines} }, @l };
    my $skip = sub ($rel, $why) { $n{skipped}++; $say->("skipped $rel ($why)") };
    my $root = ($store->has_root_row($id) || !$dry) ? $store->root_of($id) : { item_id => undef, is_dir => 1, account_id => $id, rel => '' };     # a dry run on an account without rows writes none
    my %at = ('' => $root);          # a path of names (joined by /) -> its folder row (a fake one on a dry run), or undef when it will not do
    my $folder = sub ($path) {
        return $at{$path} if exists $at{$path};
        my @parts = split m{/}, $path;
        my $name = pop @parts;
        my $parent = __SUB__->(join '/', @parts) // return $at{$path} = undef;
        my $have = defined $parent->{item_id} ? $store->child($parent, $name) : undef;
        if ($have && !$have->{is_dir}) { $skip->($path, 'a file stands where the folder would go'); return $at{$path} = undef }
        unless ($have) {
            $n{dirs}++;
            $have = $dry ? { item_id => undef, is_dir => 1, account_id => $id, rel => $path } : eval { $store->make_folder($parent, $name) };
            unless ($have) { $skip->($path, 'cannot create the folder: ' . ($@ =~ s/\s+$//r)); return $at{$path} = undef }
        }
        return $at{$path} = $have;
    };
    my @into = @{ $o{into} // [] };
    my $base = join '/', @into;
    return { %n, ok => 1 } if length $base && !$folder->($base);
    $src =~ s{/+$}{};
    require File::Find;
    File::Find::find({ no_chdir => 1, preprocess => sub { sort @_ }, wanted => sub {
        my $p = $File::Find::name;
        return if $p eq $src;
        my $rel = _c(substr($p, length($src) + 1));
        my $name = $rel =~ s{.*/}{}r;
        if ($name =~ /^\.Trash/) { $File::Find::prune = 1; return $skip->($rel, "the page's trash") }
        if (-l $p) { $File::Find::prune = 1; return $skip->($rel, 'a symlink: not followed') }
        my @st = stat $p or return $skip->($rel, "cannot read: $!");
        unless (Hearth::Drive::Store::user_name_ok($name)) { $File::Find::prune = 1; return $skip->($rel, 'not a usable name') }
        my $where = join '/', grep { length } $base, ($rel =~ m{(.*)/} ? $1 : ());
        if (-d _) { $File::Find::prune = 1 unless defined $folder->(join '/', grep { length } $base, $rel); return }
        return $skip->($rel, 'not a file') unless -f _;
        my $into = $folder->($where) // return;
        my $have = defined $into->{item_id} ? $store->child($into, $name) : undef;
        if ($have && $have->{is_dir}) { return $skip->($rel, 'a folder stands where the file would go') }
        if ($have && !$o{replace}) { $n{existed}++; $say->("left alone $rel (there already; --replace overwrites)"); return }
        unless ($dry) {
            my $row = eval { $store->new_file($into, $name, replace => 1) } or return $skip->($rel, 'cannot make the file: ' . ($@ =~ s/\s+$//r));
            my $tmp = $store->tmp_path($id, $row->{blob});
            my $ok = eval { $store->write_blob($row, $p)->close; utime $st[8], $st[9], $tmp; $store->commit_blob($row); 1 };     # (encrypted on the way when the store encrypts)
            unless ($ok) { my $e = errmsg($@); eval { $store->abandon_blob($row) }; return $skip->($rel, "copy failed: $e") }
        }
        $n{files}++; $n{bytes} += $st[7];
        $say->(($dry ? 'would copy ' : 'copied ') . $rel) if $o{verbose};
    } }, $src);
    return \%n;
}
# ---- encryption at rest: every blob of an account to the other kind ----------------------------------------------------------
# encrypt_account($store, $id, back => 0|1, dry_run => 0|1, log => sub ($line)) -> { ok, blobs, changed, already, bytes, missing, failed,
# failed_blobs, seconds }. One blob at a time (Hearth::Drive::Store::recrypt_blob: tmp/, fsync, rename over); a blob already of the asked
# kind is counted and left, so a run cut short is finished by the next. The flag encrypted:<id> follows once nothing failed. A blob
# that cannot be read (damaged, another key) is counted by its uuid and the run goes on: the operator sees which with fsck --verify.
sub encrypt_account ($store, $id, %o) {
    my $t0 = Time::HiRes::time;
    my $back = $o{back} ? 1 : 0;
    my $log = $o{log} // sub ($l) { };
    my %n = (ok => 1, blobs => 0, changed => 0, already => 0, bytes => 0, missing => 0, failed => 0, failed_blobs => []);
    return { %n, layout => 'none' } unless $store->has_root_row($id);
    # one run per account at a time, held by this connection (the work's own): a run whose parent was killed goes on to the end of the
    # account, and a second run waits for it rather than turning the same blobs over beside it
    unless ($o{dry_run}) {
        my $dbh = $store->dbh;
        $dbh->do("SET lock_timeout = '" . int($o{lock_wait} // 60) . "s'");
        eval { $dbh->do("SELECT pg_advisory_lock(hashtext('hearth.drive.encrypt.account'), ?::int)", undef, $id); 1 }
            or die "another hearth drive encrypt is turning this account's files over (waited " . int($o{lock_wait} // 60) . " s): let it finish\n";
        $dbh->do('SET lock_timeout = 0');
    }
    my $unlock = sub { eval { $store->dbh->do("SELECT pg_advisory_unlock(hashtext('hearth.drive.encrypt.account'), ?::int)", undef, $id) } unless $o{dry_run} };
    my $r = eval { _encrypt_account($store, $id, $back, $t0, $log, \%n, %o) };
    my $e = $@;
    $unlock->();
    die $e unless $r;
    return $r;
}
sub _encrypt_account ($store, $id, $back, $t0, $log, $n_ref, %o) {
    my %n = %$n_ref;
    $store->account_key($id) unless $back || $o{dry_run};             # the account's key, made now (once) rather than inside the first blob
    my $rows = $store->dbh->selectall_arrayref('SELECT item_id, account_id, blob::text AS blob, size FROM drive.items WHERE account_id = ? AND blob IS NOT NULL ORDER BY item_id', { Slice => {} }, $id);
    my ($moved, $last) = (0, time);
    for my $r (@$rows) {
        $n{blobs}++;
        my $p = $store->blob_path_of($id, $r->{blob});
        unless (defined $p && -f $p) { $n{missing}++; next }
        my $enc = Hearth::Drive::Crypt::is_encrypted($p, $r->{size});
        if ($back ? !$enc : $enc) { $n{already}++; next }
        if ($o{dry_run}) { $n{changed}++; $n{bytes} += $r->{size} // 0; next }
        die "stopped after $ABORT_AFTER files (a test)\n" if defined $ABORT_AFTER && $moved >= $ABORT_AFTER;
        die "stopped: the command that ran it is gone (killed); run it again to go on\n" if $o{stop} && $o{stop}->();     # checked between blobs
        my $ok = eval { $store->recrypt_blob($r, back => $back); 1 };
        unless ($ok) { $n{failed}++; push @{ $n{failed_blobs} }, $r->{blob}; next }
        $moved++; $n{changed}++; $n{bytes} += $r->{size} // 0;
        if (time - $last >= 10) { $last = time; $log->(sprintf('%d of %d files %s (%.1f MB)', $n{changed} + $n{already}, scalar @$rows, $back ? 'decrypted' : 'encrypted', $n{bytes} / 1048576)) }
    }
    $store->set_encrypted($id, $back ? 0 : 1) if !$o{dry_run} && !$n{failed};
    $n{ok} = $n{failed} ? 0 : 1;
    $n{seconds} = sprintf('%.1f', Time::HiRes::time - $t0) + 0;
    return \%n;
}

sub errmsg ($e) { my $m = "$e"; $m =~ s/\s+at \S+ line \d+\.?\s*$//; $m =~ s/\s+$//; return $m }

1;
