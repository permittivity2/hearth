package Hearth::Drive::Index;
use v5.36;
use Encode ();
use POSIX ();
use Hearth::Util ();
use Hearth::Drive::Extract qw(extract best_created_at keys_catalogue mime_of kind_of is_sensitive);

# The drive's own index of what each account has (schema drive, 005): one row per file and folder
# (drive.items), the facts read from the files (drive.metadata + people, faces, tags), and what a
# search needs to answer without walking the NAS. Kept by two hands:
#   the sweep    sweep($account_id, $home) walks the folder, upserts what is new or changed (size or
#                mtime), marks what left as gone, reads the facts of what changed and of what was read
#                with an older Hearth::Drive::Extract::EXTRACTOR_VERSION (or everything with full => 1),
#                in batches of one transaction. `hearth drive index` and its nightly timer run it.
#   an upload    record_file(...) reads the one new file at once, so a photo shows its facts the moment
#                it is there; rename/forget keep the index in step with the page's own moves and deletes.
# Everything is scoped by account_id; the sweep must run as the folder's owner (the verb does that: it
# connects as root, forks a child that opens its own connection and becomes hearth-drive).
#
# A search matches words against `haystack`, a lower-cased line kept with each row: the path, then the
# words of the text facts (keywords, description, camera, lens, document title/author/subject, artist,
# album, archive members), the tag paths ("places usa utah") and the people's names. Never a number,
# never a place: the coordinates are in drive.metadata only, and `facts` shows them to the owner alone.
# Logging is counts only: the journal never learns the name of a person's file.
use constant {
    BATCH      => 200,                  # rows per transaction
    WALK_CAP   => 2_000_000,
    GONE_DAYS  => 30,                   # a row that has been gone this long is dropped
    HAY_MAX    => 4000,
    FRESH_DAYS => 2,                    # a sweep older than this is "late" for the doctor
};
use constant HAY_KEYS => qw(image.camera_make image.camera_model image.lens image.keywords image.description
    doc.title doc.author doc.subject doc.keywords audio.artist audio.album audio.title archive.members);

sub new ($class, %o) { return bless { dbh => $o{dbh}, keys => undef }, $class }
sub dbh ($self) { return $self->{dbh} }

# is the index schema in place? (the newest table: when it is there, the others are too)
sub ok ($self) {
    my ($ok) = eval { $self->{dbh}->selectrow_array("SELECT to_regclass('drive.sweeps') IS NOT NULL") };
    return $ok ? 1 : 0;
}

# the catalogue in the database (an upsert: a changed label or a new key reaches every node at its next sweep)
sub catalogue ($self) {
    return $self->{keys} if $self->{keys};
    my $dbh = $self->{dbh};
    my $sth = $dbh->prepare('INSERT INTO drive.metadata_keys (key_name, label, value_kind, sensitive) VALUES (?, ?, ?, ?) ON CONFLICT (key_name) DO UPDATE SET label = EXCLUDED.label, value_kind = EXCLUDED.value_kind, sensitive = EXCLUDED.sensitive');
    $sth->execute(@$_{qw(key_name label value_kind)}, ($_->{sensitive} ? 't' : 'f')) for @{ keys_catalogue() };
    my %id = map { $_->[0] => { key_id => $_->[1], kind => $_->[2], label => $_->[3], sensitive => ($_->[4] ? 1 : 0) } }
        @{ $dbh->selectall_arrayref('SELECT key_name, key_id, value_kind, label, sensitive FROM drive.metadata_keys') };
    return $self->{keys} = \%id;
}

sub _chars ($b) { return eval { Encode::decode('UTF-8', $b, Encode::FB_CROAK | Encode::LEAVE_SRC) } // $b }

# ---- the walk: [ { rel (characters), path (bytes), name, is_dir, size, mtime } ], dot entries and symlinks skipped
sub walk ($home) {
    my (@out, @stack);
    @stack = ('');
    my $n = 0;
    WALK: while (defined(my $rel = shift @stack)) {
        opendir my $dh, (length $rel ? "$home/$rel" : $home) or next;
        for my $e (sort grep { !/^\./ } readdir $dh) {
            my $r = length $rel ? "$rel/$e" : $e;
            my @st = lstat "$home/$r" or next;
            next if -l _;
            last WALK if ++$n > WALK_CAP;
            my $is_dir = -d _ ? 1 : 0;
            next unless $is_dir || -f _;
            push @stack, $r if $is_dir;
            push @out, { rel => _chars($r), path => "$home/$r", name => _chars($e), is_dir => $is_dir, size => ($is_dir ? undef : $st[7]), mtime => $st[9] };
        }
        closedir $dh;
    }
    return \@out;
}

# ---- the sweep ------------------------------------------------------------------------------------------------
# sweep($account_id, $home, full => 0, extract => 1, log => sub ($line), max_extract => N, deadline => epoch)
# -> { seen, new, changed, gone, extracted, pending, ok, error }. Never dies on a file; dies on the database.
sub sweep ($self, $id, $home, %o) {
    my $dbh = $self->{dbh};
    my $log = $o{log} // sub { };
    my $keys = $self->catalogue;
    $dbh->do("INSERT INTO drive.sweeps (account_id, started_at, finished_at, ok, error) VALUES (?, now(), NULL, NULL, NULL) ON CONFLICT (account_id) DO UPDATE SET started_at = now(), finished_at = NULL, ok = NULL, error = NULL", undef, $id);
    my %n = (seen => 0, new => 0, changed => 0, gone => 0, extracted => 0, pending => 0, skipped => 0);
    my $ok = eval {
        my $have = $dbh->selectall_hashref('SELECT item_id, rel, is_dir, size, mtime, extractor_version, gone_at IS NOT NULL AS gone FROM drive.items WHERE account_id = ?', 'rel', undef, $id);
        # a folder that is not there is an account that never used the drive -- unless the index has rows for it: then the folder
        # is unreadable (or gone), which must never turn into "every file left" -- the sweep says so and touches nothing
        unless (-d $home) {
            die "the folder is not readable\n" if grep { !$_->{gone} } values %$have;
            $n{skipped} = 1;
            return 1;
        }
        my $found = walk($home);
        $n{seen} = @$found;
        my $up = $dbh->prepare(<<'SQL');
INSERT INTO drive.items (account_id, rel, name, is_dir, kind, size, mtime, mime_type, mime_subtype, haystack, seen_at, gone_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, now(), NULL)
ON CONFLICT (account_id, rel) DO UPDATE SET name = EXCLUDED.name, is_dir = EXCLUDED.is_dir, kind = EXCLUDED.kind, size = EXCLUDED.size, mtime = EXCLUDED.mtime,
    mime_type = EXCLUDED.mime_type, mime_subtype = EXCLUDED.mime_subtype, seen_at = now(), gone_at = NULL,
    extractor_version = CASE WHEN drive.items.size IS DISTINCT FROM EXCLUDED.size OR drive.items.mtime <> EXCLUDED.mtime OR drive.items.is_dir <> EXCLUDED.is_dir THEN NULL ELSE drive.items.extractor_version END,
    haystack = CASE WHEN drive.items.size IS DISTINCT FROM EXCLUDED.size OR drive.items.mtime <> EXCLUDED.mtime THEN EXCLUDED.haystack ELSE drive.items.haystack END
RETURNING item_id
SQL
        my %seen; my @todo; my $k = 0;
        $dbh->begin_work;
        for my $f (@$found) {
            $seen{ $f->{rel} } = 1;
            my $h = $have->{ $f->{rel} };
            my $same = $h && !$h->{gone} && ($h->{is_dir} ? 1 : 0) == $f->{is_dir} && ($h->{mtime} // -1) == $f->{mtime} && (($h->{size} // -1) == ($f->{size} // -1));
            if ($same) { push @todo, [ $h->{item_id}, $f ] if !$f->{is_dir} && (!defined $h->{extractor_version} || $h->{extractor_version} < Hearth::Drive::Extract::EXTRACTOR_VERSION || $o{full}); next }
            my $kind = $f->{is_dir} ? undef : kind_of($f->{name});
            my $mime = $f->{is_dir} ? undef : mime_of($f->{name});
            my ($mt, $ms) = defined $mime ? split(m{/}, $mime, 2) : (undef, undef);
            my ($item) = $dbh->selectrow_array($up, undef, $id, $f->{rel}, $f->{name}, ($f->{is_dir} ? 't' : 'f'), $kind, $f->{size}, $f->{mtime}, $mt, $ms, lc $f->{rel});
            # a folder already known is upserted (its mtime moves whenever a child comes or goes) but not counted as changed:
            # it has no facts, and its children count as new and gone themselves
            $h ? ($f->{is_dir} ? () : $n{changed}++) : $n{new}++;
            push @todo, [ $item, $f ] unless $f->{is_dir};
            if (++$k % BATCH == 0) { $dbh->commit; $dbh->begin_work }
        }
        $dbh->commit;
        # what left the folder; and rows that have been gone for long are dropped
        my @gone = map { $_->{item_id} } grep { !$_->{gone} && !$seen{ $_->{rel} } } values %$have;
        $n{gone} = @gone;
        if (@gone) { for my $i (0 .. int($#gone / 1000)) { my @c = @gone[ $i * 1000 .. ($i * 1000 + 999 > $#gone ? $#gone : $i * 1000 + 999) ]; $dbh->do('UPDATE drive.items SET gone_at = now() WHERE account_id = ? AND item_id = ANY(?::bigint[])', undef, $id, '{' . join(',', @c) . '}') } }
        $dbh->do("DELETE FROM drive.items WHERE account_id = ? AND gone_at < now() - interval '" . GONE_DAYS . " days'", undef, $id);
        # the facts: of what changed, what is new and what an older extractor read
        if ($o{extract} // 1) {
            my $max = $o{max_extract};
            my $c = 0;
            $dbh->begin_work;
            for my $t (@todo) {
                if ((defined $max && $n{extracted} >= $max) || ($o{deadline} && time > $o{deadline})) { $n{pending}++; next }
                my ($item, $f) = @$t;
                $dbh->pg_savepoint('f');
                eval { $self->_read($id, $item, $f->{rel}, $f->{name}, $f->{path}); 1 } or do { eval { $dbh->pg_rollback_to('f') }; next };
                $dbh->pg_release('f');
                $n{extracted}++;
                if (++$c % BATCH == 0) { $dbh->commit; $dbh->begin_work; $log->(sprintf('extracted %d of %d', $n{extracted}, scalar @todo)) }
            }
            $dbh->commit;
        }
        1;
    };
    my $err = $ok ? undef : do { my $e = $@; eval { $dbh->rollback unless $dbh->{AutoCommit} }; $e =~ s/\s+/ /g; $e =~ s/\s*at \S+ line \d+\.?\s*$//; $e };
    $dbh->do('UPDATE drive.sweeps SET finished_at = now(), ok = ?, seen = ?, changed = ?, gone = ?, extracted = ?, error = ? WHERE account_id = ?', undef,
             ($ok ? 't' : 'f'), $n{seen}, $n{new} + $n{changed}, $n{gone}, $n{extracted}, $err, $id);
    @n{qw(ok error)} = ($ok ? 1 : 0, $err);
    return \%n;
}

# An account in the blobs-v1 layout (docs/drive.md, "The layout on disk"): the rows ARE the tree, there is nothing to walk --
# and the walk above must never run over blobs/ (it would index the uuids as files and mark every real row gone). What is
# left for the nightly sweep is the extractor: every live file row read with an older Hearth::Drive::Extract::EXTRACTOR_VERSION
# (or none yet) is read from its blob (full => 1: every one). The same bookkeeping in drive.sweeps; the same answer shape.
sub sweep_rows ($self, $id, $store, %o) {
    my $dbh = $self->{dbh};
    my $log = $o{log} // sub { };
    $self->catalogue;
    $dbh->do("INSERT INTO drive.sweeps (account_id, started_at, finished_at, ok, error) VALUES (?, now(), NULL, NULL, NULL) ON CONFLICT (account_id) DO UPDATE SET started_at = now(), finished_at = NULL, ok = NULL, error = NULL", undef, $id);
    my %n = (seen => 0, new => 0, changed => 0, gone => 0, extracted => 0, pending => 0, skipped => 0, layout => 'blobs-v1');
    my $ok = eval {
        ($n{seen}) = $dbh->selectrow_array("SELECT count(*) FROM drive.items WHERE account_id = ? AND parent_id IS NOT NULL AND deleted_at IS NULL AND rel NOT LIKE '.Trash/%'", undef, $id);
        my $todo = $dbh->selectall_arrayref('SELECT item_id, rel, name, blob::text AS blob FROM drive.items WHERE account_id = ? AND NOT is_dir AND blob IS NOT NULL AND deleted_at IS NULL AND rel NOT LIKE ' . "'.Trash/%'" . ($o{full} ? '' : ' AND (extractor_version IS NULL OR extractor_version < ' . Hearth::Drive::Extract::EXTRACTOR_VERSION . ')') . ' ORDER BY item_id', { Slice => {} }, $id);
        my $c = 0;
        $dbh->begin_work;
        for my $t (@$todo) {
            if ((defined $o{max_extract} && $n{extracted} >= $o{max_extract}) || ($o{deadline} && time > $o{deadline})) { $n{pending}++; next }
            my $path = $store->blob_path_of($id, $t->{blob});
            unless (defined $path && -f $path) { $n{pending}++; next }        # a blob that is not there: fsck's to report, not the sweep's to mark
            $dbh->pg_savepoint('f');
            eval { $self->_read($id, $t->{item_id}, $t->{rel}, $t->{name}, $path); 1 } or do { eval { $dbh->pg_rollback_to('f') }; next };
            $dbh->pg_release('f');
            $n{extracted}++;
            if (++$c % BATCH == 0) { $dbh->commit; $dbh->begin_work; $log->(sprintf('extracted %d of %d', $n{extracted}, scalar @$todo)) }
        }
        $dbh->commit;
        1;
    };
    my $err = $ok ? undef : do { my $e = $@; eval { $dbh->rollback unless $dbh->{AutoCommit} }; $e =~ s/\s+/ /g; $e =~ s/\s*at \S+ line \d+\.?\s*$//; $e };
    $dbh->do('UPDATE drive.sweeps SET finished_at = now(), ok = ?, seen = ?, changed = ?, gone = ?, extracted = ?, error = ? WHERE account_id = ?', undef, ($ok ? 't' : 'f'), $n{seen}, 0, 0, $n{extracted}, $err, $id);
    @n{qw(ok error)} = ($ok ? 1 : 0, $err);
    return \%n;
}

# read one file (the sweep's and an upload's): extract, then write the facts and the row's summary. Extract never dies.
sub _read ($self, $id, $item, $rel, $name, $path) {
    my $mime = mime_of($name);
    my $facts = Hearth::Drive::Extract::readable($name) ? extract($path, mime => $mime) : {};
    $self->record_facts($id, $item, $rel, $facts);
    return $facts;
}

# write one file's facts: the old ones go, the new come; people by case-insensitive name; the row gets its date, its
# haystack and the extractor version it was read with
sub record_facts ($self, $id, $item, $rel, $facts) {
    my $dbh = $self->{dbh};
    my $keys = $self->catalogue;
    $dbh->do($_, undef, $item) for ('DELETE FROM drive.metadata WHERE item_id = ?', 'DELETE FROM drive.photo_faces WHERE item_id = ?', 'DELETE FROM drive.tags WHERE item_id = ?');
    my $ins = $dbh->prepare('INSERT INTO drive.metadata (item_id, account_id, key_id, value_text, value_num, value_at) VALUES (?, ?, ?, ?, ?, ?)');
    my @hay = (lc $rel);
    for my $key (sort grep { !/^_/ } keys %$facts) {
        my $k = $keys->{$key} or next;
        my $v = $facts->{$key};
        $ins->execute($item, $id, $k->{key_id}, ($k->{kind} eq 'text' ? $v : undef), ($k->{kind} eq 'num' ? $v : undef), ($k->{kind} eq 'at' ? $v : undef));
    }
    for my $key (HAY_KEYS) { push @hay, lc $facts->{$key} if defined $facts->{$key} }
    my $tag = $dbh->prepare('INSERT INTO drive.tags (item_id, account_id, path) VALUES (?, ?, ?) ON CONFLICT DO NOTHING');
    for my $p (@{ $facts->{_tags} // [] }) { $tag->execute($item, $id, $p); push @hay, lc($p =~ s/\|/ /gr) }
    my $person = $dbh->prepare('INSERT INTO drive.people (account_id, display_name) VALUES (?, ?) ON CONFLICT (account_id, lower(display_name)) DO UPDATE SET display_name = drive.people.display_name RETURNING person_id');
    my $face = $dbh->prepare('INSERT INTO drive.photo_faces (item_id, account_id, person_id, region_type, area_x, area_y, area_w, area_h) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
    for my $f (@{ $facts->{_faces} // [] }) {
        my $pid = defined $f->{name} ? ($dbh->selectrow_array($person, undef, $id, $f->{name}))[0] : undef;
        $face->execute($item, $id, $pid, $f->{type} // 'Face', @$f{qw(x y w h)});
        push @hay, lc $f->{name} if defined $f->{name};
    }
    my $hay = join ' ', @hay;
    $hay = substr($hay, 0, HAY_MAX) if length $hay > HAY_MAX;
    $dbh->do('UPDATE drive.items SET content_created_at = ?, haystack = ?, extractor_version = ? WHERE item_id = ?', undef,
             best_created_at($facts), $hay, Hearth::Drive::Extract::EXTRACTOR_VERSION, $item);
    return 1;
}

# an upload: one file, right now. $path is the file's bytes path, $rel its place in the account's folder (characters).
sub record_file ($self, $id, $rel, $path) {
    my $dbh = $self->{dbh};
    my @st = lstat $path or return 0;
    return 0 unless -f _ && !-l _;
    my $name = $rel =~ s{.*/}{}sr;
    my $mime = mime_of($name);
    my ($mt, $ms) = defined $mime ? split(m{/}, $mime, 2) : (undef, undef);
    my ($item) = $dbh->selectrow_array(<<'SQL', undef, $id, $rel, $name, kind_of($name), $st[7], $st[9], $mt, $ms, lc $rel);
INSERT INTO drive.items (account_id, rel, name, is_dir, kind, size, mtime, mime_type, mime_subtype, haystack, seen_at, gone_at, extractor_version)
VALUES (?, ?, ?, false, ?, ?, ?, ?, ?, ?, now(), NULL, NULL)
ON CONFLICT (account_id, rel) DO UPDATE SET name = EXCLUDED.name, is_dir = false, kind = EXCLUDED.kind, size = EXCLUDED.size, mtime = EXCLUDED.mtime,
    mime_type = EXCLUDED.mime_type, mime_subtype = EXCLUDED.mime_subtype, haystack = EXCLUDED.haystack, seen_at = now(), gone_at = NULL, extractor_version = NULL
RETURNING item_id
SQL
    $dbh->begin_work;
    my $ok = eval { $self->_read($id, $item, $rel, $name, $path); 1 };
    $ok ? $dbh->commit : eval { $dbh->rollback };
    return $ok ? 1 : 0;
}

# an upload on a converted account (docs/drive.md "The layout on disk"): the row is there already (Hearth::Drive::Store::new_file
# + commit_blob made it), its bytes are at $path (the blob); what is left is the extractor, now, as record_file does for a path
sub record_row ($self, $row, $path) {
    my $dbh = $self->{dbh};
    return 0 unless ref $row eq 'HASH' && defined $row->{item_id} && defined $path && -f $path;
    $dbh->begin_work;
    my $ok = eval { $self->_read($row->{account_id}, $row->{item_id}, $row->{rel}, $row->{name}, $path); 1 };
    $ok ? $dbh->commit : eval { $dbh->rollback };
    return $ok ? 1 : 0;
}

# the index's row ids of paths on an account still in the tree layout (the API's `id` there): { rel => item_id } for the
# rels the index knows (gone ones left out); a converted account's rows are the tree itself and are not asked here
sub ids_by_rel ($self, $id, $rels) {
    return {} unless @{ $rels // [] };
    my %out;
    for (my $i = 0; $i < @$rels; $i += 1000) {
        my @chunk = @$rels[ $i .. ($i + 999 > $#$rels ? $#$rels : $i + 999) ];
        my $rows = $self->{dbh}->selectall_arrayref('SELECT rel, item_id FROM drive.items WHERE account_id = ? AND gone_at IS NULL AND rel = ANY(?::text[])', undef, $id, \@chunk);
        $out{ $_->[0] } = $_->[1] + 0 for @$rows;
    }
    return \%out;
}
# the other way: the live rels of the index's rows by id (the API's `id=` on a tree-layout account): { item_id => rel }
sub rels_by_id ($self, $id, $ids) {
    my @ok = grep { defined && /^\d+$/ } @{ $ids // [] };
    return {} unless @ok;
    my $rows = $self->{dbh}->selectall_arrayref('SELECT item_id, rel FROM drive.items WHERE account_id = ? AND gone_at IS NULL AND item_id = ANY(?::bigint[])', undef, $id, '{' . join(',', @ok) . '}');
    return { map { $_->[0] + 0 => $_->[1] } @$rows };
}

# the page deleted, trashed, renamed or moved something: the index follows at once (a folder takes what is under it)
sub forget ($self, $id, $rel) {
    my $like = _like_esc($rel) . '/%';
    return $self->{dbh}->do('UPDATE drive.items SET gone_at = now() WHERE account_id = ? AND gone_at IS NULL AND (rel = ? OR rel LIKE ?)', undef, $id, $rel, $like) + 0;
}
sub rename_path ($self, $id, $from, $to) {
    my $dbh = $self->{dbh};
    my $like = _like_esc($from) . '/%';
    $dbh->begin_work;
    my $n = eval {
        # a row already sitting at a target path (a gone one, or one the sweep has not noticed) makes way
        $dbh->do('DELETE FROM drive.items WHERE account_id = ? AND (rel = ? OR rel LIKE ?)', undef, $id, $to, _like_esc($to) . '/%');
        $dbh->do(<<'SQL', undef, $to, length($from) + 1, $id, $from, $like);
UPDATE drive.items SET haystack = lower($1 || substr(rel, $2)) || substr(haystack, char_length(rel) + 1),
       rel = $1 || substr(rel, $2), name = regexp_replace($1 || substr(rel, $2), '^.*/', '')
 WHERE account_id = $3 AND (rel = $4 OR rel LIKE $5)
SQL
    };
    if (!defined $n) { eval { $dbh->rollback }; return 0 }
    $dbh->commit;
    return $n + 0;
}
sub _like_esc ($s) { return $s =~ s/([\\%_])/\\$1/gr }

# ---- the search: words against the haystack, filters on the facts -----------------------------------------------------
# find($account_id, $q, limit => 20, since/until => mtime epochs, taken_from/taken_to => epochs (the photo's own date,
# else the file's mtime), kind => image|video|audio|pdf|doc|archive, camera => words, person => name, tag => a tag or one
# part of a tag path) -> { total, more, hits => [ { name, rel, is_dir, size, mtime, kind, taken, taken_epoch, facts => {...} } ] }.
# No sensitive fact is read here: `facts` holds the camera, the size of the picture, the length, a document's title,
# author and pages -- what a hit line may say and what may be handed on.
sub find ($self, $id, $q, %o) {
    my $dbh = $self->{dbh};
    my (@w, @b) = ();
    push @w, 'i.account_id = ?', 'i.gone_at IS NULL', 'i.deleted_at IS NULL', "i.rel NOT LIKE '.Trash/%'"; push @b, $id;    # (the trash is rows since 007: never a hit)
    for my $word (grep { length } split /\s+/, lc($q // '')) { push @w, "i.haystack LIKE ? ESCAPE '\\'"; push @b, '%' . _like_esc($word) . '%' }
    if (defined $o{since})   { push @w, 'i.mtime >= ?'; push @b, $o{since} }
    if (defined $o{until})   { push @w, 'i.mtime <= ?'; push @b, $o{until} }
    if (defined $o{taken_from}) { push @w, 'coalesce(i.content_created_at, to_timestamp(i.mtime)) >= to_timestamp(?)'; push @b, $o{taken_from} }
    if (defined $o{taken_to})   { push @w, 'coalesce(i.content_created_at, to_timestamp(i.mtime)) <= to_timestamp(?)'; push @b, $o{taken_to} }
    if (defined $o{kind} && length $o{kind}) { push @w, 'i.kind = ?'; push @b, $o{kind} }
    for my $word (grep { length } split /\s+/, lc($o{camera} // '')) {
        push @w, "EXISTS (SELECT 1 FROM drive.metadata m JOIN drive.metadata_keys k USING (key_id) WHERE m.item_id = i.item_id AND k.key_name IN ('image.camera_model', 'image.camera_make') AND lower(m.value_text) LIKE ? ESCAPE '\\')";
        push @b, '%' . _like_esc($word) . '%';
    }
    if (defined $o{person} && length $o{person}) {
        push @w, "EXISTS (SELECT 1 FROM drive.photo_faces f JOIN drive.people p USING (person_id) WHERE f.item_id = i.item_id AND lower(p.display_name) LIKE ? ESCAPE '\\')";
        push @b, '%' . _like_esc(lc $o{person}) . '%';
    }
    if (defined $o{tag} && length $o{tag}) {       # a whole tag or any one level of its path: "utah" finds Places|USA|Utah|Moab
        my $t = _like_esc(lc($o{tag} =~ s/\s*\|\s*/|/gr));
        push @w, "EXISTS (SELECT 1 FROM drive.tags t WHERE t.item_id = i.item_id AND ('|' || lower(t.path) || '|') LIKE ? ESCAPE '\\')";
        push @b, "%|$t|%";
    }
    my $where = join ' AND ', @w;
    my $limit = $o{limit} // 20;
    my ($total) = $dbh->selectrow_array("SELECT count(*) FROM drive.items i WHERE $where", undef, @b);
    my $rows = $dbh->selectall_arrayref(<<"SQL", { Slice => {} }, @b, $limit + 1);
SELECT i.item_id, i.parent_id, i.rel, i.name, i.is_dir, i.kind, i.size, i.mtime, extract(epoch FROM i.content_created_at)::bigint AS taken_epoch,
       to_char(i.content_created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') AS taken, extract(epoch FROM i.created_at)::bigint AS created_at
  FROM drive.items i WHERE $where
 ORDER BY coalesce(extract(epoch FROM i.content_created_at)::bigint, i.mtime) DESC, i.rel LIMIT ?
SQL
    my $more = @$rows > $limit ? 1 : 0;
    splice @$rows, $limit if $more;
    my %by = map { $_->{item_id} => $_ } @$rows;
    if (%by) {
        my $m = $dbh->selectall_arrayref(<<'SQL', { Slice => {} }, '{' . join(',', keys %by) . '}');
SELECT m.item_id, k.key_name, m.value_text, m.value_num FROM drive.metadata m JOIN drive.metadata_keys k USING (key_id)
 WHERE m.item_id = ANY(?::bigint[]) AND NOT k.sensitive AND k.key_name IN ('image.camera_model', 'image.camera_make', 'media.width', 'media.height', 'media.duration_s', 'doc.title', 'doc.author', 'doc.page_count', 'audio.artist', 'audio.album')
SQL
        for my $r (@$m) { $by{ $r->{item_id} }{facts}{ $r->{key_name} } = defined $r->{value_text} ? $r->{value_text} : $r->{value_num} + 0 }
    }
    # id and parent_id are the rows' own; on a converted account (parent_id set) created is the row's, on a tree-layout account
    # the index's rows have no parent and created is not known (the row dates from the sweep that saw the file, not the file)
    return { total => $total + 0, more => $more, truncated => 0, hits => [ map { { id => $_->{item_id} + 0, parent_id => (defined $_->{parent_id} ? $_->{parent_id} + 0 : undef), name => $_->{name}, rel => $_->{rel}, is_dir => ($_->{is_dir} ? 1 : 0), size => (defined $_->{size} && !$_->{is_dir} ? $_->{size} + 0 : undef),
        mtime => $_->{mtime} + 0, modified => Hearth::Util::iso_time($_->{mtime}), created => (defined $_->{parent_id} && defined $_->{created_at} ? Hearth::Util::iso_time($_->{created_at}) : undef),
        kind => $_->{kind}, taken => $_->{taken}, taken_epoch => (defined $_->{taken_epoch} ? $_->{taken_epoch} + 0 : undef), facts => ($_->{facts} // {}) } } @$rows ] };
}

# ---- reading: one file's facts, the account's status ----------------------------------------------------------------------------
# facts($account_id, $rel, owner => 1) -> undef (not in the index) or
#   { rel, name, size, mtime, kind, mime, taken, extractor_version, facts => [ { key, label, kind, value, sensitive } ], people => [ names ], tags => [ paths ] }
# a sensitive fact (the coordinates) is returned only when owner => 1; the page asks as the owner, everything else never
sub facts ($self, $id, $rel, %o) {
    my $dbh = $self->{dbh};
    my $r = $dbh->selectrow_hashref("SELECT item_id, rel, name, is_dir, kind, size, mtime, mime_type, mime_subtype, extractor_version, to_char(content_created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS taken FROM drive.items WHERE account_id = ? AND rel = ? AND gone_at IS NULL", undef, $id, $rel) or return undef;
    my @facts;
    for my $m (@{ $dbh->selectall_arrayref(<<'SQL', { Slice => {} }, $r->{item_id}) }) {
SELECT k.key_name, k.label, k.value_kind, k.sensitive, m.value_text, m.value_num, to_char(m.value_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS value_at
  FROM drive.metadata m JOIN drive.metadata_keys k USING (key_id) WHERE m.item_id = ?
SQL
        next if $m->{sensitive} && !$o{owner};
        my $v = $m->{value_kind} eq 'text' ? $m->{value_text} : $m->{value_kind} eq 'num' ? $m->{value_num} + 0 : $m->{value_at};
        push @facts, { key => $m->{key_name}, label => $m->{label}, kind => $m->{value_kind}, value => $v, sensitive => ($m->{sensitive} ? 1 : 0) };
    }
    @facts = sort { Hearth::Drive::Extract::order_of($a->{key}) <=> Hearth::Drive::Extract::order_of($b->{key}) } @facts;
    my @people = map { $_->[0] } @{ $dbh->selectall_arrayref('SELECT DISTINCT p.display_name FROM drive.photo_faces f JOIN drive.people p USING (person_id) WHERE f.item_id = ? ORDER BY 1', undef, $r->{item_id}) };
    my @tags = map { $_->[0] } @{ $dbh->selectall_arrayref('SELECT path FROM drive.tags WHERE item_id = ? ORDER BY path', undef, $r->{item_id}) };
    return { rel => $r->{rel}, name => $r->{name}, is_dir => ($r->{is_dir} ? 1 : 0), kind => $r->{kind}, size => (defined $r->{size} ? $r->{size} + 0 : undef), mtime => $r->{mtime} + 0,
             mime => (defined $r->{mime_type} ? "$r->{mime_type}/$r->{mime_subtype}" : undef), taken => $r->{taken}, extractor_version => $r->{extractor_version}, facts => \@facts, people => \@people, tags => \@tags };
}

# has this account been swept (so a search may trust the index)? -> { finished (epoch), age (s), ok, items } or undef
sub swept ($self, $id) {
    my $r = $self->{dbh}->selectrow_hashref('SELECT extract(epoch FROM finished_at)::bigint AS finished, extract(epoch FROM now() - finished_at)::bigint AS age, ok FROM drive.sweeps WHERE account_id = ? AND finished_at IS NOT NULL', undef, $id) or return undef;
    return { finished => $r->{finished} + 0, age => $r->{age} + 0, ok => ($r->{ok} ? 1 : 0) };
}

# the numbers, per account or all: { accounts, items, files, extracted, gone, swept => [ per account rows ] }
sub status ($self, $id = undef) {
    my $dbh = $self->{dbh};
    my @w = defined $id ? ('WHERE i.account_id = ?', $id) : ('', ());
    my ($where, @bind) = @w;
    my $c = $dbh->selectrow_hashref("SELECT count(DISTINCT account_id) AS accounts, count(*) FILTER (WHERE gone_at IS NULL) AS items, count(*) FILTER (WHERE gone_at IS NULL AND NOT is_dir) AS files, count(*) FILTER (WHERE gone_at IS NULL AND NOT is_dir AND extractor_version IS NOT NULL) AS extracted, count(*) FILTER (WHERE gone_at IS NOT NULL) AS gone, count(*) FILTER (WHERE gone_at IS NULL AND NOT is_dir AND (extractor_version IS NULL OR extractor_version < " . Hearth::Drive::Extract::EXTRACTOR_VERSION . ")) AS pending FROM drive.items i $where", undef, @bind);
    my $sw = $dbh->selectall_arrayref('SELECT account_id, extract(epoch FROM started_at)::bigint AS started, extract(epoch FROM finished_at)::bigint AS finished, ok, seen, changed, gone, extracted, error FROM drive.sweeps' . (defined $id ? ' WHERE account_id = ?' : ' ORDER BY account_id'), { Slice => {} }, (defined $id ? ($id) : ()));
    return { map({ $_ => $c->{$_} + 0 } keys %$c), sweeps => $sw };
}

1;
