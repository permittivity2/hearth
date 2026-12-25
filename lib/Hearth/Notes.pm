package Hearth::Notes;
use v5.36;
use parent 'Hearth::Daemon';
use JSON::PP ();
use File::Path qw(make_path);
use Hearth::DB::Client;
use Hearth::DB::Schema;
use Hearth::Identity::Store;
use Hearth::Notes::Store;
use Hearth::Notes::Render ();
use Hearth::Util qw(spew_atomic table errmsg);

# Feature module `notes` (CLI side; the daemon is Hearth::Notes::App behind
# /usr/bin/hearth-notes and hearth-notes.service). The daemon's half -- the
# service account, the health check, the restart after an upgrade, the site at
# notes.<base_domain> (behind the login: nginx asks the login service first) --
# is Hearth::Daemon's. This adds the schema (schema/notes/*.sql, applied before
# the daemon starts and again on every apply), the trash timer's purge, and a
# few verbs for the operator that never show a note's content.
#
#   features:
#     notes:
#       enabled: true
#       listen: http://127.0.0.1:8082   # where the daemon listens (loopback; nginx proxies to it)
#       trash_days: 30                  # a note in the trash is dropped after this many days
#       max_note_kb: 1024               # a note's body may be this big
#       versions_kept: 20               # earlier versions kept per note (a save that changes title, body or format keeps the old one)
#
#   hearth notes status | url
#   hearth notes accounts [--json]       who has notes: how many, how many in the trash, notebooks, the last change
#   hearth notes export <email> --to <dir>   every note of the account as text files + notes.json
#   hearth notes purge                   drop what has sat in the trash longer than trash_days (the timer)
#   hearth notes shares [<email>]        the public share links (whose, which note, expiry, state) -- never the content
#   hearth notes unshare <token>         a link stops working now
#   hearth notes import <email> [--replace] < notes.jsonl   notes from another system, stamps, format and folder kept (one JSON object per line)
#
# The site is behind the login, except /s/ (the public share links): the module's
# nginx lines open that one path without a session and clear the identity headers
# nginx would otherwise set from the login's answer, so a visitor cannot forge them.

sub init ($self, %o) { $self->SUPER::init(%o); $self->{connect} = $o{connect}; $self->{migrate} = $o{migrate} }
sub default_port ($self) { return 8082 }
sub site_auth    ($self) { return 1 }

# the site: behind the login, except /s/ -- a share link is for anyone who has it. The
# location carries the same proxy headers the site's `/` gets (Hearth::Web::render), minus
# the identity ones, which it blanks: nginx drops a header set to "" instead of passing
# whatever the client sent.
sub http_sites ($self) {
    my $listen = $self->listen =~ s{/+$}{}r;
    my $extra = <<"EOT";
    location /s/ {
        auth_request off;
        proxy_pass $listen;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header X-Forwarded-Host \$host;
        proxy_set_header X-Hearth-Account "";
        proxy_set_header X-Hearth-Email "";
        proxy_set_header X-Hearth-Roles "";
        proxy_set_header X-Remote-User "";
    }
EOT
    return ({ name => 'notes', host => 'notes', proxy => $self->listen, metrics => $self->listen, auth => 1, extra => $extra });
}
sub trash_days   ($self) { return $self->fcfg->{trash_days} // 30 }

sub verbs ($self) {
    return (
        $self->SUPER::verbs,
        { name => 'accounts', args => '[--json]', summary => 'who has notes: how many, how many in the trash, the last change (never the content)', code => 'cmd_accounts', root => 1, read => 1 },
        { name => 'export', args => '<email> --to <dir>', summary => 'write every note of the account as text files, plus notes.json', code => 'cmd_export', root => 1 },
        { name => 'purge', summary => 'drop the notes that have sat in the trash longer than trash_days (what the timer runs)', code => 'cmd_purge', root => 1 },
        { name => 'shares', args => '[<email>] [--json]', summary => 'the public share links: whose, which note, when they expire (never the content)', code => 'cmd_shares', root => 1, read => 1 },
        { name => 'unshare', args => '<token>', summary => 'a share link stops working now', code => 'cmd_unshare', root => 1 },
        { name => 'import', args => '<email> [--replace] [--dry-run] < notes.jsonl', summary => 'notes from another system, one JSON object per line on stdin (title, body, format, notebook, folder, pinned, created_at, updated_at); a note already there is left alone, or with --replace overwritten (matched by title and notebook)', code => 'cmd_import', root => 1 },
    );
}

sub dbh ($self) {
    return $self->{dbh} //= $self->{connect} ? $self->{connect}->($self->config->load) : Hearth::DB::Client->connect($self->config->load);
}
sub store    ($self) { return $self->{store}    //= Hearth::Notes::Store->new(dbh => $self->dbh) }
sub identity ($self) { return $self->{identity} //= Hearth::Identity::Store->new(dbh => $self->dbh) }

# the schema: before the daemon first starts (prepare), and again on every apply
# (reconcile) for the migrations a newer hearthd brings
sub migrate ($self) {
    return $self->{migrate}->($self) if $self->{migrate};
    my $schema = Hearth::DB::Schema->new(dbh => $self->dbh, cfg => $self->config->load);
    if ($self->dry_run) {
        my @p = $schema->pending('notes');
        return @p ? ('would migrate notes to ' . sprintf('%03d', $p[-1]{version})) : ();
    }
    $schema->ensure;
    my @d = $schema->apply('notes');
    return @d ? ('migrated notes to ' . sprintf('%03d', $d[-1]{version})) : ();
}
sub prepare ($self) {
    my @changed = $self->SUPER::prepare;
    my @m = eval { $self->migrate };       # no database yet: reconcile tries again, after the units
    $self->{migrated} = 1 unless $@;
    push @changed, @m;
    return @changed;
}
sub reconcile ($self) { return ((delete $self->{migrated} ? () : $self->migrate), $self->SUPER::reconcile) }

sub check ($self) {
    my $r = $self->SUPER::check;
    push @{ $r->{problems} }, "$_ must be a whole number" for grep { defined $self->fcfg->{$_} && $self->fcfg->{$_} !~ /^\d+$/ } qw(trash_days max_note_kb versions_kept);
    return $r;
}

# forget: nothing on disk; the notes are the database's
sub data ($self) { return ({ what => 'the notes (schema notes)', db => 1 }) }

sub cmd_accounts ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth notes accounts [--json]\n" if @args;
    my @rows = $self->store->accounts;
    if ($self->opt('json')) { $self->json([ map { { %$_, account_id => $_->{account_id} + 0, notes => $_->{notes} + 0, trash => $_->{trash} + 0, notebooks => ($_->{notebooks} // 0) + 0, last_change => "$_->{last_change}" } } @rows ]); return 0 }
    return $self->say('nobody has notes yet') // 0 unless @rows;
    $self->say(table([ 'ACCOUNT', 'NOTES', 'TRASH', 'NOTEBOOKS', 'LAST CHANGE' ], map { [ $_->{email}, $_->{notes}, $_->{trash}, $_->{notebooks} // 0, substr("$_->{last_change}", 0, 16) ] } @rows));
    return 0;
}

sub cmd_shares ($self, @args) {
    $self->getopts(\@args);
    my $email = shift @args;
    die "usage: hearth notes shares [<email>] [--json]\n" if @args;
    my %by;
    if (defined $email) { my $a = $self->identity->find($email) or die "no account $email\n"; %by = (account_id => $a->{account_id}) }
    my @rows = $self->store->shares(%by);
    if ($self->opt('json')) { $self->json([ map { { %$_, account_id => $_->{account_id} + 0, note_id => $_->{note_id} + 0, created_at => "$_->{created_at}", expires_at => (defined $_->{expires_at} ? "$_->{expires_at}" : undef) } } @rows ]); return 0 }
    return $self->say(defined $email ? "$email shares no note" : 'no note is shared') // 0 unless @rows;
    $self->say(table([ 'TOKEN', 'ACCOUNT', 'NOTE', 'CREATED', 'EXPIRES', 'STATE' ],
                     map { [ $_->{token}, $_->{email}, $_->{note_id}, substr("$_->{created_at}", 0, 16), (defined $_->{expires_at} ? substr("$_->{expires_at}", 0, 16) : 'never'), $_->{state} ] } @rows));
    return 0;
}

sub cmd_unshare ($self, @args) {
    $self->getopts(\@args);
    my $token = shift @args;
    die "usage: hearth notes unshare <token>\n" if !defined $token || @args || $token !~ /^[A-Za-z0-9_-]{16,128}$/;
    my $n = $self->dry_run ? 0 : $self->store->unshare($token);
    die "no share link $token\n" unless $n || $self->dry_run;
    $self->say($self->dry_run ? "would stop sharing (link $token)" : "stopped sharing: the link $token no longer works");
    return 0;
}

sub cmd_export ($self, @args) {
    my $o = $self->getopts(\@args, 'to=s');
    my $email = shift @args;
    die "usage: hearth notes export <email> --to <dir>\n" if !defined $email || @args || !defined $o->{to};
    my $a = $self->identity->find($email) or die "no account $email\n";
    my @all = $self->store->all_of($a->{account_id});
    my $dir = $o->{to};
    my ($n, $t) = (0, 0);
    unless ($self->dry_run) {
        make_path($dir, "$dir/trash", { mode => 0700 });
        spew_atomic("$dir/notes.json", JSON::PP->new->canonical->pretty->encode([ map { Hearth::Notes::Store::as_json($_) } @all ]), 0600);
        # notes.jsonl: what `hearth notes import` takes, one note per line (the trash left out)
        my $jl = JSON::PP->new->canonical->utf8;
        spew_atomic("$dir/notes.jsonl", join('', map { $jl->encode({ title => $_->{title}, body => $_->{body}, format => ($_->{format} // 'markdown'), notebook => Hearth::Notes::Store::_nb($_->{notebook}),
                                                                    folder => Hearth::Notes::Store::_nb($_->{folder}), pinned => ($_->{pinned} ? JSON::PP::true : JSON::PP::false),
                                                                    created_at => "$_->{created_at}", updated_at => "$_->{updated_at}" }) . "\n" } grep { !$_->{deleted_at} } @all), 0600);
    }
    my %nb;
    for my $note (@all) {
        # a folder per notebook (its name made safe), the note's folders under it, the trash under trash/
        my $nbdir = $note->{deleted_at} ? 'trash' : defined $note->{notebook} && length $note->{notebook} ? ($note->{notebook} =~ s{[/\\]}{_}gr =~ s/^\.+//r) : '';
        $nb{$nbdir}++ if length $nbdir && $nbdir ne 'trash';
        $nbdir .= '/' . join('/', map { s/^\.+//r } grep { length } split m{/}, $note->{folder}) if length $nbdir && $nbdir ne 'trash' && defined $note->{folder} && length $note->{folder};
        $note->{deleted_at} ? $t++ : $n++;
        next if $self->dry_run;
        make_path("$dir/$nbdir", { mode => 0700 }) if length $nbdir;
        my $slug = lc($note->{title}) =~ s/[^a-z0-9]+/-/gr =~ s/^-+|-+$//gr;
        $slug = substr($slug, 0, 60);
        my $body = (length $note->{title} ? "$note->{title}\n\n" : '') . $note->{body};
        $body .= "\n" unless $body =~ /\n\z/;
        my %ext = (markdown => 'md', text => 'txt', html => 'html', wiki => 'wiki');
        spew_atomic("$dir/" . (length $nbdir ? "$nbdir/" : '') . "$note->{note_id}" . (length $slug ? "-$slug" : '') . '.' . ($ext{ $note->{format} // '' } // 'txt'), $body, 0600);
    }
    $self->say(sprintf('%s %d note%s (%d in the trash%s) of %s to %s', $self->dry_run ? 'would export' : 'exported', $n + $t, $n + $t == 1 ? '' : 's', $t,
                       (%nb ? ', ' . scalar(keys %nb) . ' notebook' . (keys %nb == 1 ? '' : 's') . ' as folders' : ''), $email, $dir));
    return 0;
}

# ---- import: notes another system kept ---------------------------------------------------------
# One JSON object per line on stdin: {"title":"...","body":"...","format":"markdown"|"text"|"html"|"wiki",
# "notebook":"Work"|null,"folder":"Taxes/2025"|null,"pinned":false,"created_at":"2025-01-02T03:04:05Z",
# "updated_at":"..."}. Everything but one of title/body is optional; the stamps are kept when given
# (the app's notes take now()); the format defaults to markdown; a folder needs a notebook. A note
# with the same title and body already there (the trash included) is left alone, so the import
# can be run again -- or, with --replace, a live note with the line's title in the line's notebook
# takes everything the line carries (format, folder, body, stamps; a version is kept when the
# content changes), which is how notes imported before the formats and folders existed get them.
# A line with a fault is reported and skipped; exit 1 at the end if any was. Nothing of a note's
# content is printed -- the operator has the file.
my $STAMP = qr/^\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?\s*(?:Z|[+-]\d\d(?::?\d\d)?)?)?$/;
sub cmd_import ($self, @args) {
    my $o = $self->getopts(\@args, 'replace');
    my $email = shift @args;
    die "usage: hearth notes import <email> [--replace] [--dry-run] < notes.jsonl\n" if !defined $email || @args || $email !~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    my $a = $self->identity->find($email) or die "no account $email\n";
    die "$email is deleted; only an active or disabled account takes notes\n" if $a->{status} eq 'deleted';
    my ($dry, $store, $max_kb, $replace) = ($self->dry_run, $self->store, $self->fcfg->{max_note_kb} // 1024, $o->{replace} // $self->opt('replace'));
    my %n = (created => 0, existed => 0, replaced => 0, bad => 0);
    my $line = 0;
    while (my $raw = <STDIN>) {
        $line++;
        next unless $raw =~ /\S/;
        my $r = eval { JSON::PP->new->utf8->decode($raw) };     # stdin is bytes
        my @bad;
        push @bad, 'not a JSON object' unless ref $r eq 'HASH';
        my (%f, $stamp);
        if (ref $r eq 'HASH') {
            for my $k (qw(title body format notebook folder created_at updated_at)) { push @bad, "$k must be a string" if defined $r->{$k} && ref $r->{$k} }
            unless (@bad) {
                $f{title} = ($r->{title} // '') =~ s/\s+/ /gr =~ s/^ | $//gr;
                $f{body}  = ($r->{body} // '') =~ s/\r\n?/\n/gr;
                $f{notebook} = defined $r->{notebook} ? ($r->{notebook} =~ s/\s+/ /gr =~ s/^ | $//gr) : undef;
                $f{folder} = defined $r->{folder} ? join('/', grep { length } map { s/\s+/ /gr =~ s/^ | $//gr } split m{[/\\]+}, $r->{folder}) : undef;
                $f{format} = Hearth::Notes::Render::clean_format($r->{format}) // 'markdown';
                push @bad, 'the note is empty (no title, no body)' unless $f{title} =~ /\S/ || $f{body} =~ /\S/;
                push @bad, 'the title is too long (200 characters at most)' if length $f{title} > 200;
                push @bad, "the body is too big ($max_kb KB at most: features.notes.max_note_kb)" if length $f{body} > $max_kb * 1024;
                push @bad, 'the notebook name is too long (100 characters at most)' if defined $f{notebook} && length $f{notebook} > 100;
                push @bad, 'the folder path is too long (200 characters at most)' if defined $f{folder} && length $f{folder} > 200;
                push @bad, 'a folder needs a notebook' if defined $f{folder} && length $f{folder} && !(defined $f{notebook} && length $f{notebook});
                push @bad, 'format must be markdown, text, html or wiki' if defined $r->{format} && length $r->{format} && !Hearth::Notes::Render::clean_format($r->{format});
                push @bad, 'pinned must be true or false' if defined $r->{pinned} && !(ref $r->{pinned} ? ref $r->{pinned} eq 'JSON::PP::Boolean' : $r->{pinned} =~ /^(?:0|1|true|false)$/i);
                $f{pinned} = defined $r->{pinned} && (ref $r->{pinned} ? !!$r->{pinned} : $r->{pinned} =~ /^(?:1|true)$/i) ? 1 : 0;
                for my $k (qw(created_at updated_at)) { push @bad, "$k must be a date and time like 2025-01-02T03:04:05Z" if defined $r->{$k} && $r->{$k} !~ $STAMP; $f{$k} = $r->{$k} }
                $stamp = defined $f{created_at} ? substr($f{created_at} =~ s/T/ /r, 0, 16) : undef;
            }
        }
        if (@bad) { $n{bad}++; $self->say_err("line $line: " . join('; ', @bad)); next }
        my $what = join(', ', ($f{format} ne 'markdown' ? $f{format} : ()), (defined $f{notebook} && length $f{notebook} ? (defined $f{folder} && length $f{folder} ? 'in a folder of a notebook' : 'in a notebook') : ()),
                             ($f{pinned} ? 'pinned' : ()), (defined $stamp ? "dated $stamp" : 'dated now'));
        my $same = $store->find_same($a->{account_id}, $f{title}, $f{body});
        my $titled = $replace ? $store->find_titled($a->{account_id}, $f{title}, $f{notebook}) : undef;
        if ($titled) {
            if ($dry) { $n{replaced}++; $self->say("line $line: would replace #$titled ($what)") }
            else {
                my $note = eval { $store->replace_at($a->{account_id}, $titled, %f) };
                if (!$note) { $n{bad}++; $self->say_err("line $line: " . (errmsg($@) || "#$titled could not be replaced")); next }
                $n{replaced}++;
                $self->say("line $line: replaced #$titled ($what" . ($note->{revision} > 1 ? ", now revision $note->{revision}" : '') . ')');
            }
        }
        elsif ($same) { $n{existed}++; $self->say("line $line: exists (#$same), left as it is") }
        elsif ($dry) { $n{created}++; $self->say("line $line: would create ($what)") }
        else {
            my $note = eval { $store->create_at($a->{account_id}, %f) };
            if (!$note) { $n{bad}++; $self->say_err("line $line: " . errmsg($@)); next }
            $n{created}++;
            $self->say("line $line: created #$note->{note_id} ($what)");
        }
    }
    $self->say(($dry ? 'would create ' : 'created ') . "$n{created} note" . ($n{created} == 1 ? '' : 's') . " for $email" . ($replace ? ($dry ? ', would replace ' : ', replaced ') . $n{replaced} : '')
               . ", $n{existed} existed" . ($n{bad} ? ", $n{bad} line" . ($n{bad} == 1 ? '' : 's') . ' skipped' : ''));
    return $n{bad} ? 1 : 0;
}

sub cmd_purge ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth notes purge\n" if @args;
    my $days = $self->trash_days;
    my $n = $self->dry_run ? $self->store->purgeable($days) : $self->store->purge($days);
    $self->say(sprintf('%s %d note%s from the trash (older than %d day%s)', $self->dry_run ? 'would drop' : 'dropped', $n, $n == 1 ? '' : 's', $days, $days == 1 ? '' : 's'));
    return 0;
}

1;
