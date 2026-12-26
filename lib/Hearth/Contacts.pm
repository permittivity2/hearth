package Hearth::Contacts;
use v5.36;
use parent 'Hearth::Daemon';
use JSON::PP ();
use Digest::SHA ();
use Hearth::DB::Client;
use Hearth::Identity::Store;
use Hearth::Contacts::DAV;
use Hearth::Contacts::Book;
use Hearth::VIP;
use Hearth::Util qw(slurp spew_atomic table errmsg);

# Feature module `contacts`: an address book app at contacts.<base_domain> -- a list like the one
# at contacts.google.com (Favorites first, then everyone, with a search box, labels, a Merge & fix
# page, import, export and a trash) over the account's CardDAV address book that the calendar
# feature's Radicale already serves. One source of truth: the page reads and writes vCards over
# CardDAV as the signed-in account (X-Remote-User, Hearth::Contacts::DAV), so what the page shows
# is what the phone synced, and what the page changes the phone sees next time it syncs. The daemon
# is Hearth::Contacts::App behind /usr/bin/hearth-contacts (hearth-contacts.service, user
# hearth-contacts); its daemon half -- the service account, /healthz, the restart after an upgrade,
# the site behind the login -- is Hearth::Daemon's. It has no files of its own; of the database it
# has one table, contacts.ai_consent (schema/contacts/001: who agreed to the AI notice of Merge & fix,
# Hearth::Contacts::AI::Consent), migrated on every apply as the calendar's is.
#
# The data is the calendar feature's: /var/lib/radicale/collections/..., which the backup feature
# archives through Hearth::Calendar::backup_paths and `hearth account deprovision --purge` removes
# through Hearth::Calendar::account_purge -- so there is no data(), account_objects() or
# account_purge() here; `hearth forget contacts` has nothing to take away.
#
#   features:
#     contacts:
#       enabled: true
#       listen: http://127.0.0.1:8086   # where the daemon listens (loopback; nginx proxies to it)
#       trash_days: 30                  # a contact in the trash is dropped after this many days
#
#   hearth contacts status | url
#   hearth contacts accounts [--json]           who has an address book: books, cards, in the trash -- never a name
#   hearth contacts import <email> <file>       a .vcf (vCard 3.0 or 4.0) or Google's CSV export into the account's address book
#   hearth contacts export <email> [<file>]     every contact of the account as one .vcf (to stdout without a file)
#   hearth contacts purge                       drop what has sat in the trash longer than trash_days (the timer)
#
#   features:
#     contacts:
#       ai: {enabled: true, model: claude-sonnet-5-5}   # Merge & fix's AI tier (docs/contacts.md "Merge & fix"): on wherever the
#                                                       # suite's AI service is reachable (fleet.ai, docs/ai.md); enabled: false turns it off

use Hearth::DB::Schema;

sub init ($self, %o) { $self->SUPER::init(%o); $self->{connect} = $o{connect}; $self->{dav} = $o{dav}; $self->{migrate} = $o{migrate} }
sub default_port ($self) { return 8086 }
sub site_auth    ($self) { return 1 }
sub trash_days   ($self) { return $self->fcfg->{trash_days} // 30 }

sub verbs ($self) {
    return (
        $self->SUPER::verbs,
        { name => 'accounts', args => '[--json]', summary => 'who has an address book: how many books, cards, in the trash (never a name)', code => 'cmd_accounts', root => 1, read => 1 },
        { name => 'import', args => '<email> <file.vcf|file.csv> [--book <name>] [--dry-run]', summary => 'contacts from another system: a .vcf (vCard 3.0 or 4.0) or Google\'s CSV export; a card already there (by UID) is left alone', code => 'cmd_import', root => 1 },
        { name => 'export', args => '<email> [<file.vcf>]', summary => 'every contact of the account as one .vcf (to stdout without a file)', code => 'cmd_export', root => 1, read => 1 },
        { name => 'purge', summary => 'drop the contacts that have sat in the trash longer than trash_days (what the timer runs)', code => 'cmd_purge', root => 1 },
    );
}

sub dbh ($self) { return $self->{dbh} //= $self->{connect} ? $self->{connect}->($self->config->load) : Hearth::DB::Client->connect($self->config->load) }
sub identity ($self) { return $self->{identity} //= Hearth::Identity::Store->new(dbh => $self->dbh) }
# Radicale, where the calendar feature put it
sub radicale ($self) { my $cal = $self->config->load->{features}{calendar}; return ((ref $cal eq 'HASH' ? $cal->{listen} : undef) // 'http://127.0.0.1:5232') =~ s{/+$}{}r }
sub dav ($self) { return $self->{dav} //= Hearth::Contacts::DAV->new(base => $self->radicale) }
sub collections_dir { require Hearth::Calendar; return Hearth::Calendar::collections_dir() }
# the calendar feature's view for Hearth::VIP (its vip, is it held here): the contacts have none of their own
sub _calendar ($self) { my $f = $self->config->load->{features}; return bless { name => 'calendar', fcfg => (ref $f eq 'HASH' && ref $f->{calendar} eq 'HASH' ? $f->{calendar} : {}) }, 'Hearth::Module' }
sub calendar_vip  ($self) { return Hearth::VIP::of($self->_calendar) }
sub calendar_held ($self) { return Hearth::VIP::held($self->_calendar) }

# the schema (schema/contacts/*.sql: the AI consent), applied before the daemon starts and again on every apply for the
# migrations a newer hearthd brings, the calendar's way: a database that is not there (yet) is not an apply's failure --
# the error is kept and `check` says so, since the page's AI tier needs the table
sub migrate ($self) {
    return $self->{migrate}->($self) if $self->{migrate};
    my $schema = Hearth::DB::Schema->new(dbh => $self->dbh, cfg => $self->config->load);
    if ($self->dry_run) {
        my @p = $schema->pending('contacts');
        return @p ? ('would migrate contacts to ' . sprintf('%03d', $p[-1]{version})) : ();
    }
    $schema->ensure;
    my @d = $schema->apply('contacts');
    return @d ? ('migrated contacts to ' . sprintf('%03d', $d[-1]{version})) : ();
}
sub migrate_quietly ($self) {
    my @m = eval { $self->migrate };
    if ($@) { $self->{migrate_error} = errmsg($@); return () }
    delete $self->{migrate_error};
    $self->{migrated} = 1;
    return @m;
}
sub prepare ($self) { return ($self->SUPER::prepare, $self->migrate_quietly) }
sub reconcile ($self) {
    my @changed = $self->SUPER::reconcile;
    push @changed, $self->migrate_quietly unless delete $self->{migrated};
    return @changed;
}

# the daemon talks to Radicale for the cards and to the database for the AI consent: the address, the trash setting and
# the schema are what can be wrong
sub check ($self) {
    my @problems;
    push @problems, "listen must be http://host:port (got '" . $self->listen . "')" unless $self->listen =~ m{^http://[A-Za-z0-9.\[\]:_-]+:\d+/?$};
    push @problems, 'trash_days must be a whole number' if defined $self->fcfg->{trash_days} && $self->fcfg->{trash_days} !~ /^\d+$/;
    my $ai = $self->fcfg->{ai};
    push @problems, 'ai must be a mapping (enabled, model)' if defined $ai && ref $ai ne 'HASH';
    my $h = $self->health;
    push @problems, 'the contacts daemon answers but Radicale does not (hearth calendar status)' if $h->{answers} && !$h->{up};
    my @notes;
    push @notes, "the contacts schema is not migrated ($self->{migrate_error}; hearth apply tries again): Merge & fix's AI tier needs it" if $self->{migrate_error};
    return { problems => \@problems, notes => \@notes };
}
# /healthz says {"ok":true,"hearthd":"...","radicale":"ok"}: up when both are
sub health ($self) {
    my $h = $self->SUPER::health;
    my $url = $self->listen =~ s{/+$}{}r . '/healthz';
    my $res = $self->{http} ? $self->{http}->($url) : undef;
    if ($res) { my $j = ($res->{content} // '') =~ /^\s*\{/ ? (eval { JSON::PP->new->decode($res->{content}) } // {}) : {}; $h->{radicale} = $j->{radicale} }
    $h->{up} = 0 if $h->{up} && defined $h->{radicale} && $h->{radicale} ne 'ok';
    return $h;
}
sub status_text ($self) { my $h = $self->health; return $h->{up} ? 'answering on ' . ($self->listen =~ s{^https?://}{}r) : $h->{answers} ? 'answering, Radicale is not' : 'not answering' }
sub cmd_status ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth contacts status [--json]\n" if @args;
    my $h = $self->health;
    my @u = $self->users;
    if ($self->opt('json')) { $self->json({ %$h, url => $self->url, accounts => scalar @u }); return $h->{up} ? 0 : 1 }
    $self->say($h->{up} ? sprintf('contacts: answering on %s (hearthd %s, radicale %s)', $self->listen, $h->{hearthd} // '?', $h->{radicale} // 'ok')
                        : 'contacts: ' . ($h->{answers} ? 'answering on ' . $self->listen . ' but Radicale is not (hearth calendar status)' : 'not answering on ' . $self->listen . " ($h->{error})"));
    $self->say('  ' . (@u ? sprintf('%d account%s with an address book', scalar @u, @u == 1 ? '' : 's') : 'nothing stored yet'));
    $self->say('  at ' . $self->url . '/');
    return $h->{up} ? 0 : 1;
}

# ---- what is stored, from Radicale's files: per account, address books and their cards (never a name) ----
sub users ($self) {
    my $root = collections_dir() . '/collection-root';
    opendir my $dh, $root or return ();
    my @u;
    for my $user (sort grep { !/^\./ && -d "$root/$_" } readdir $dh) {
        my %r = (email => $user, books => 0, cards => 0, trash => 0);
        opendir my $ch, "$root/$user" or next;
        for my $coll (grep { !/^\./ && -d "$root/$user/$_" } readdir $ch) {
            my $props = eval { JSON::PP->new->decode(slurp("$root/$user/$coll/.Radicale.props")) } // {};
            next unless ($props->{tag} // '') eq 'VADDRESSBOOK';
            my $trash = Hearth::Contacts::Book::is_trash({ slug => $coll, name => $props->{'D:displayname'} });
            $r{books}++ unless $trash;
            opendir my $ih, "$root/$user/$coll" or next;
            my $n = grep { !/^\./ && /\.vcf$/ && -f "$root/$user/$coll/$_" } readdir $ih;
            $trash ? ($r{trash} += $n) : ($r{cards} += $n);
        }
        push @u, \%r if $r{books} || $r{trash};
    }
    return @u;
}
sub cmd_accounts ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth contacts accounts [--json]\n" if @args;
    my @u = $self->users;
    if ($self->opt('json')) { $self->json(\@u); return 0 }
    return $self->say('nobody has an address book yet') // 0 unless @u;
    $self->say(table([ 'ACCOUNT', 'BOOKS', 'CONTACTS', 'TRASH' ], map { [ $_->{email}, $_->{books}, $_->{cards}, $_->{trash} ] } @u));
    return 0;
}

# ---- import: a .vcf or Google's CSV, over CardDAV as the account --------------------------------
# Cards go into --book, else the account's first address book, else a new "Contacts"; one whose UID is
# in any of the account's books already (the trash too) is left alone, so the import can be run again
# (Google's CSV has no UIDs: one is made from the row). Nothing of a card is printed -- counts only.
sub cmd_import ($self, @args) {
    my $o = $self->getopts(\@args, 'book=s');
    my ($email, $file) = @args;
    die "usage: hearth contacts import <email> <file.vcf|file.csv> [--book <name>] [--dry-run]\n" if @args != 2 || $email !~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    die "usage: hearth contacts import: --book must be 1 to 100 characters\n" if defined $o->{book} && ($o->{book} !~ /\S/ || length $o->{book} > 100);
    die "$file is not a file\n" unless -f $file;
    my $a = $self->identity->find($email) or die "no account $email\n";
    die "$email is deleted; only an active or disabled account takes contacts\n" if $a->{status} eq 'deleted';
    my $raw = slurp($file);
    utf8::decode($raw);
    my ($cards, $kind) = Hearth::Contacts::Book::parse_import($raw, $file);
    die "nothing to import in $file: no VCARD and not a Google CSV\n" unless @$cards;
    my $r = $self->import_cards(lc $email, $cards, book => $o->{book}, dry_run => $self->dry_run);
    $self->say(sprintf('%s: %s "%s" (%s)', $email, $kind, $r->{book}{name}, $r->{book_new} ? ($self->dry_run ? 'would be created' : 'new') : 'exists'));
    $self->say(sprintf('  %s %d contact%s, %d already there%s', $self->dry_run ? 'would add' : 'added', $r->{added}, $r->{added} == 1 ? '' : 's', $r->{existed}, $r->{failed} ? "; $r->{failed} refused by the server" : ''));
    return $r->{failed} ? 1 : 0;
}
# { added, existed, failed, book, book_new }: the page's import and the verb share this
sub import_cards ($self, $email, $cards, %o) {
    my $dav = $self->dav;
    my $books = Hearth::Contacts::Book::books($dav, $email);
    my ($book) = defined $o{book} ? (grep { lc $_->{name} eq lc $o{book} } @{ $books->{live} }) : @{ $books->{live} };
    my $new = !$book;
    $book //= $o{dry_run} ? { name => ($o{book} // 'Contacts'), href => undef } : Hearth::Contacts::Book::make_book($dav, $email, $o{book} // 'Contacts', $books);
    my %have;
    for my $b (@{ $books->{live} }, ($books->{trash} // ())) { $have{ $_->{uid} } = 1 for grep { length $_->{uid} } @{ Hearth::Contacts::Book::entries($dav, $email, [$b]) } }
    my %n = (added => 0, existed => 0, failed => 0);
    for my $card (@$cards) {
        my $uid = $card->uid;
        unless (defined $uid && length $uid) { $uid = 'hearth-' . substr(Digest::SHA::sha1_hex(do { my $t = $card->to_string; utf8::encode($t); $t }), 0, 32); $card->add('UID', $uid) }
        if ($have{$uid}++) { $n{existed}++; next }
        if ($o{dry_run}) { $n{added}++; next }
        my $r = eval { $dav->put($email, $book->{href} . Hearth::Contacts::Book::card_file($uid), $card->to_string, create => 1) };
        if ($r && !$r->{stale}) { $n{added}++ } else { $n{failed}++ }
    }
    return { %n, book => $book, book_new => $new };
}

# ---- export: every live contact as one .vcf ---------------------------------------------------------
sub cmd_export ($self, @args) {
    $self->getopts(\@args);
    my ($email, $file) = @args;
    die "usage: hearth contacts export <email> [<file.vcf>]\n" if !defined $email || @args > 2 || $email !~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    my $a = $self->identity->find($email) or die "no account $email\n";
    my $dav = $self->dav;
    my $books = Hearth::Contacts::Book::books($dav, lc $email);
    my $entries = Hearth::Contacts::Book::entries($dav, lc $email, $books->{live});
    my $text = join '', map { $_->{card}->export_string } @$entries;    # without the not-duplicate memory: it names cards of this book, nothing elsewhere
    utf8::encode($text);
    if (defined $file) { spew_atomic($file, $text, 0600) unless $self->dry_run; $self->say(sprintf('%s %d contact%s of %s to %s', $self->dry_run ? 'would write' : 'wrote', scalar @$entries, @$entries == 1 ? '' : 's', $email, $file)) }
    else { print { $self->{cli}{out} } $text }
    return 0;
}

# ---- purge: the trash, after trash_days -------------------------------------------------------------
# For every account with a Trash address book (Radicale's directory names them; the cards are read over
# CardDAV as the account): a card stamped X-HEARTH-TRASHED longer ago than trash_days is deleted; one
# without the stamp (put there by a client) is stamped now, so it waits its turn from today.
sub cmd_purge ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth contacts purge\n" if @args;
    # Radicale is one writer at a time: on a calendar pool only the node that holds the calendar's vip is live
    unless ($self->calendar_held) { $self->say('contacts: this node does not hold the calendar vip ' . $self->calendar_vip . '; the node that does purges'); return 0 }
    my ($days, $dav) = ($self->trash_days, $self->dav);
    my $cutoff = time - $days * 86400;
    my ($n, $kept, $stamped) = (0, 0, 0);
    for my $u (grep { $_->{trash} } $self->users) {
        my $books = eval { Hearth::Contacts::Book::books($dav, $u->{email}) } or next;
        next unless $books->{trash};
        for my $e (@{ Hearth::Contacts::Book::entries($dav, $u->{email}, [ $books->{trash} ]) }) {
            my $t = stamp_epoch($e->{card}->trashed);
            if (!defined $t) { unless ($self->dry_run) { $e->{card}->set_trashed(now_stamp()); eval { $dav->put($u->{email}, $e->{href}, $e->{card}->to_string, etag => $e->{etag}) } } $stamped++; next }
            if ($t > $cutoff) { $kept++; next }
            unless ($self->dry_run) { my $r = eval { $dav->delete($u->{email}, $e->{href}, etag => $e->{etag}) }; next unless $r && !$r->{stale} }
            $n++;
        }
    }
    $self->say(sprintf('%s %d contact%s from the trash (older than %d day%s)%s%s', $self->dry_run ? 'would drop' : 'dropped', $n, $n == 1 ? '' : 's', $days, $days == 1 ? '' : 's',
                       $kept ? ", $kept newer kept" : '', $stamped ? ", $stamped without a date stamped today" : ''));
    return 0;
}
sub now_stamp () { my @t = gmtime; return sprintf('%04d-%02d-%02dT%02d:%02d:%02dZ', $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1], $t[0]) }
sub stamp_epoch ($s) {
    return undef unless defined $s && $s =~ /^(\d{4})-?(\d\d)-?(\d\d)(?:T(\d\d):?(\d\d):?(\d\d)?Z?)?$/;
    require Time::Local;
    return eval { Time::Local::timegm_posix($6 // 0, $5 // 0, $4 // 0, $3, $2 - 1, $1 - 1900) };
}

1;
