package Hearth::Contacts;
use v5.36;
use parent 'Hearth::Daemon';
use JSON::PP ();
use Digest::SHA ();
use Hearth::DB::Client;
use Hearth::Identity::Store;
use Hearth::Contacts::DAV;
use Hearth::Contacts::Book;
use Hearth::Contacts::Rows ();
use Hearth::VIP;
use Hearth::Util qw(slurp spew_atomic table errmsg);
use Hearth::Contacts::Import ();
use Sys::Hostname ();

# Feature module `contacts`: an address book app at contacts.<base_domain> -- a list like the one
# at contacts.google.com (Favorites first, then everyone, with a search box, labels, a Merge & fix
# page, import, export and a trash) over the account's CardDAV address book that the calendar
# feature's Radicale already serves. One source of truth: the page reads and writes vCards over
# CardDAV as the signed-in account (X-Remote-User, Hearth::Contacts::DAV), so what the page shows
# is what the phone synced, and what the page changes the phone sees next time it syncs. The daemon
# is Hearth::Contacts::App behind /usr/bin/hearth-contacts (hearth-contacts.service, user
# hearth-contacts); its daemon half -- the service account, /healthz, the restart after an upgrade,
# the site behind the login -- is Hearth::Daemon's. It has no files of its own; of the database it
# has two tables, contacts.ai_consent (schema/contacts/001: who agreed to the AI notice of Merge & fix,
# Hearth::Contacts::AI::Consent) and contacts.imports (schema/contacts/002: a person's imports, Hearth::Contacts::
# Imports), migrated on every apply as the calendar's are.
#
# A person's import (docs/contacts.md "Importing"): the page, the API (contacts-import) and hearth-cli scan the upload and
# answer at once; a file of a few cards is imported inside the request, a bigger one is kept in contacts.imports and done
# by the requests worker on the node that holds the calendar's vip (request_import, the kind contacts.import) -- in
# batches of import_budget seconds, its place saved as it goes, taken up again by the minute's housekeeping (minutely)
# when a worker stopped. The worker writes the cards into Radicale's store itself (Hearth::Contacts::Files), as the
# root verb does: thousands of CardDAV PUTs would take Radicale minutes.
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
#       import_budget: 45               # seconds of a background import's batch
#       merge_budget: 45                # seconds of a background Merge all's batch (request_merge)
#       cache_cards: 30000              # cards the daemon keeps parsed over every account (Hearth::Contacts::Cache)
#       cache_bytes: 256M               # and at most this much card text (a card with a photo weighs its photo; K, M, G or bytes)
#
#   hearth contacts status | url
#   hearth contacts accounts [--json]           who has an address book: books, cards, in the trash -- never a name
#   hearth contacts import <email> <file>       a .vcf (vCard 3.0 or 4.0) or Google's CSV export into the account's address book
#   hearth contacts export <email> [<file>]     every contact of the account as one .vcf (to stdout without a file)
#   hearth contacts purge                       drop what has sat in the trash longer than trash_days (the timer)
#   hearth contacts verify <email> [--json]     the cards on disk Radicale does not show: a file in an address book's directory it does not
#                                               list (its parser refused it), and the ones an import already hid as .hearth-broken-*
#   hearth contacts ai [--json]                 is Merge & fix's AI tier set up here, and if not, why (the doctor notes it too)
#
#   features:
#     contacts:
#       ai: {enabled: true, model: claude-sonnet-5-5}   # Merge & fix's AI tier (docs/contacts.md "Merge & fix"): on wherever the
#                                                       # realm's AI service is reachable (fleet.ai, docs/ai.md); enabled: false turns it off

use Hearth::DB::Schema;

# a person's import in the background (request_import below)
use constant IMPORT_LEASE  => 120;      # seconds a worker holds an import before another may take it (renewed every 50 cards)
use constant IMPORT_BUDGET => 45;       # seconds of writing a batch (features.contacts.import_budget); then the next batch is a request of its own
use constant IMPORT_KEEP_DAYS => 30;    # finished imports stay this long (hearth contacts purge)
use constant IMPORT_WARM   => 600;
use constant MERGE_BUDGET  => 45;       # seconds of merging a batch (features.contacts.merge_budget); then the next batch is a request of its own      # seconds Radicale may take to read a book of thousands of new cards (Hearth::Contacts::DAV::warm)

sub init ($self, %o) { $self->SUPER::init(%o); $self->{connect} = $o{connect}; $self->{dav} = $o{dav}; $self->{migrate} = $o{migrate} }
sub default_port ($self) { return 8086 }
sub site_auth    ($self) { return 1 }
sub trash_days   ($self) { return $self->fcfg->{trash_days} // 30 }
# the site takes an import's upload of 50 MB (Hearth::Contacts::Import::MAX_BYTES; nginx's default is 1 MB) and a photo
sub http_sites ($self) {
    my @s = $self->SUPER::http_sites;
    $_->{extra} = ($_->{extra} // '') . sprintf("    client_max_body_size %dm;\n", Hearth::Contacts::Import::MAX_BYTES() / Hearth::Contacts::Import::MB()) for @s;
    return @s;
}

sub verbs ($self) {
    return (
        $self->SUPER::verbs,
        { name => 'accounts', args => '[--json]', summary => 'who has an address book: how many books, cards, in the trash (never a name)', code => 'cmd_accounts', root => 1, read => 1 },
        { name => 'import', args => '<email> <file.vcf|file.csv> [--book <name>] [--dry-run]', summary => 'contacts from another system: a .vcf (vCard 3.0 or 4.0) or Google\'s CSV export; a card already there (by UID) is left alone', code => 'cmd_import', root => 1 },
        { name => 'export', args => '<email> [<file.vcf>]', summary => 'every contact of the account as one .vcf (to stdout without a file)', code => 'cmd_export', root => 1, read => 1 },
        { name => 'purge', summary => 'drop the contacts that have sat in the trash longer than trash_days (what the timer runs)', code => 'cmd_purge', root => 1 },
        { name => 'verify', args => '<email> [--json]', summary => 'the cards of the account that are files on disk but not shown by Radicale (its parser refused them), and the ones an import hid as .hearth-broken-*', code => 'cmd_verify', root => 1, read => 1 },
        { name => 'ai', args => '[--json]', summary => 'is Merge & fix\'s AI tier set up on this node: the AI service it would ask, the realm\'s token, and if not, why and what to do', code => 'cmd_ai', root => 1, read => 1 },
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
    push @notes, $self->ai_note // ();
    push @problems, $self->ai_token_problem // ();
    push @notes, $self->broken_cards_note // ();
    return { problems => \@problems, notes => \@notes };
}
# the AI token readable by more than root and the hearth group (0644, or another group): a problem, not a note -- it is the
# realm's key to a paid service (Hearth::Contacts::AI::diagnose says how)
sub ai_token_problem ($self) {
    my $d = eval { $self->ai_diagnosis } or return undef;
    return undef unless $d->{token_loose};
    return "the AI token $d->{token_file} is $d->{token_loose}: sudo chown root:hearth $d->{token_file} && sudo chmod 0640 $d->{token_file}";
}
# Radicale skipped a card it could not read in the last day (its journal: "Skip broken item"): a file is in an address
# book's directory and shown nowhere -- an import into the files by hearthd 0.140-0.143 may have left such cards; the node
# whose Radicale is live notes it (hearth contacts verify <email> names the files per account)
sub broken_cards_note ($self) {
    return undef unless $self->calendar_held;
    my ($rc, $out) = eval { $self->runner->('journalctl', '-u', 'radicale', '--since', '-24h', '--no-pager', '-o', 'cat', '-q') };
    return undef unless defined $rc && $rc == 0 && defined $out;
    # Radicale's line: Skip broken item 'x.vcf' in 'collection-root/ann@example.org/contacts': ... (Python's repr: '...' or "...")
    my (%files, %accounts);
    while ($out =~ /Skip broken item (['"])(.+?)\1 in (['"])(.+?)\3/g) {
        my ($file, $path) = ($2, $4);
        $files{"$path/$file"} = 1;
        my ($acct) = $path =~ m{^(?:collection-root/)?([^/]+)};
        $accounts{$acct} = 1 if defined $acct;
    }
    my $n = scalar keys %files or return undef;
    return sprintf('Radicale skipped %d item%s (a card or an event) it could not read in the last 24 h, in %d account%s (journalctl -u radicale | grep "Skip broken item"; sudo hearth contacts verify <email> lists the files)',
                   $n, $n == 1 ? '' : 's', scalar keys %accounts, keys %accounts == 1 ? '' : 's');
}
# Merge & fix's AI tier (Hearth::Contacts::AI::diagnose): a note when the realm has an AI -- fleet.ai, the ai feature here, the
# calendar's AI turned on, or the realm's token on this node -- and the contacts here cannot reach it, saying why and what to do;
# nothing on a realm without one, nothing when features.contacts.ai.enabled is false
sub ai_diagnosis ($self) { require Hearth::Contacts::AI; return Hearth::Contacts::AI::diagnose(cfg => $self->config->load, ($self->{ai_client} ? (client => $self->{ai_client}) : ())) }
sub ai_wanted ($self) {
    my $cfg = $self->config->load;
    my $fl = ref $cfg->{fleet} eq 'HASH' ? $cfg->{fleet}{ai} : undef;
    my $f = ref $cfg->{features} eq 'HASH' ? $cfg->{features} : {};
    return 1 if (ref $fl eq 'ARRAY' && @$fl) || (defined $fl && !ref $fl && length $fl);
    return 1 if ref $f->{ai} eq 'HASH' && Hearth::Util::bool($f->{ai}{enabled});
    return 1 if ref $f->{calendar} eq 'HASH' && ref $f->{calendar}{ai} eq 'HASH' && Hearth::Util::bool($f->{calendar}{ai}{enabled});
    return 1 if -e (($ENV{HEARTH_SECRETS_DIR} // '/etc/hearth/secrets') . '/ai.token');
    return 0;
}
sub ai_note ($self) {
    my $d = eval { $self->ai_diagnosis } or return undef;
    return undef if !$d->{enabled} || $d->{configured} || !$self->ai_wanted;
    return "Merge & fix's AI tier is off on this node: " . join('; ', @{ $d->{why} }) . (@{ $d->{fix} } ? ' -- ' . join('; ', @{ $d->{fix} }) : '') . ' (hearth contacts ai)';
}
sub cmd_ai ($self, @args) {
    $self->getopts(\@args);
    die "usage: hearth contacts ai [--json]\n" if @args;
    my $d = $self->ai_diagnosis;
    if ($self->opt('json')) { $self->json($d); return $d->{configured} || !$d->{enabled} ? 0 : 1 }
    $self->say('contacts AI (Merge & fix\'s third tier): ' . (!$d->{enabled} ? 'off (features.contacts.ai.enabled: false)' : $d->{configured} ? 'set up' : 'NOT set up'));
    $self->say('  model:     ' . $d->{model});
    $self->say('  service:   ' . (@{ $d->{nodes} } ? join(', ', @{ $d->{nodes} }) : 'none known (fleet.ai unset, no ai feature here)'));
    $self->say('  token:     ' . { readable => 'here, readable by the hearth group', missing => 'missing', unreadable => 'here, NOT readable by the hearth group' }->{ $d->{token} } . ($d->{token_loose} ? " -- and $d->{token_loose}: tighten it (sudo chown root:hearth $d->{token_file} && sudo chmod 0640 $d->{token_file})" : ''));
    $self->say("  why:       $_") for @{ $d->{why} };
    $self->say("  to fix:    $_") for @{ $d->{fix} };
    $self->say('  the account still agrees to the notice on the Merge & fix page before anything is sent') if $d->{configured};
    return $d->{configured} || !$d->{enabled} ? 0 : 1;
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
            # every file Radicale would list: a regular file whose name does not start with a dot (a client may PUT a card at an href without .vcf)
            my $n = grep { !/^\./ && -f "$root/$user/$coll/$_" } readdir $ih;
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

# ---- import: a .vcf or Google's CSV into the account's address book ------------------------------------------------------
# Cards go into --book, else the account's first address book, else a new "Contacts"; one whose UID is in any of the
# account's books already (the trash too) is left alone, so the import can be run again (a card without a UID gets one
# derived from it, Hearth::Contacts::Import::uid_of; Google's CSV makes one from the row). On the node whose Radicale is
# live the cards are written into the store's files (Hearth::Contacts::Files); elsewhere over CardDAV as the account.
# Nothing of a card is printed -- counts only.
sub cmd_import ($self, @args) {
    my $o = $self->getopts(\@args, 'book=s');
    my ($email, $file) = @args;
    die "usage: hearth contacts import <email> <file.vcf|file.csv> [--book <name>] [--dry-run]\n" if @args != 2 || $email !~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    die "usage: hearth contacts import: --book must be 1 to 100 characters\n" if defined $o->{book} && ($o->{book} !~ /\S/ || length $o->{book} > 100);
    die "$file is not a file\n" unless -f $file;
    my $a = $self->identity->find($email) or die "no account $email\n";
    die "$email is deleted; only an active or disabled account takes contacts\n" if $a->{status} eq 'deleted';
    my $raw = slurp($file);
    my $scan = eval { Hearth::Contacts::Import::scan(bytes => $raw, name => $file, max_bytes => length($raw) + 1) };
    die "nothing to import in $file: no VCARD and not a Google CSV\n" unless $scan;
    my $kind = $scan->{kind} eq 'csv' ? 'Google CSV into address book' : 'address book';
    my $r = $self->import_cards(lc $email, $raw, name => $file, book => $o->{book}, dry_run => $self->dry_run);
    $self->say(sprintf('%s: %s "%s" (%s)', $email, $kind, $r->{book}{name}, $r->{book_new} ? ($self->dry_run ? 'would be created' : 'new') : 'exists'));
    $self->say(sprintf('  %s %d contact%s, %d already there%s', $self->dry_run ? 'would add' : 'added', $r->{added}, $r->{added} == 1 ? '' : 's', $r->{existed}, $r->{failed} ? "; $r->{failed} failed" : ''));
    $self->say("  card $_->{card}: $_->{why}") for @{ $r->{errors} // [] };     # the card's number and the reason, never its name
    return $r->{failed} ? 1 : 0;
}
# { added, existed, failed, book, book_new } for a file's bytes: the verb's
sub import_cards ($self, $email, $raw, %o) {
    my $dav = $self->dav;
    my $text = Hearth::Contacts::Import::decode_text($raw);
    my $kind = Hearth::Contacts::Import::kind_of($text, $o{name});
    my $books = Hearth::Contacts::Book::books($dav, $email);
    my ($book) = defined $o{book} ? (grep { lc $_->{name} eq lc $o{book} } @{ $books->{live} }) : @{ $books->{live} };
    my $new = !$book;
    if ($o{dry_run}) {
        $book //= { name => ($o{book} // 'Contacts'), href => undef };
        my %have;
        for my $b (@{ $books->{live} }, ($books->{trash} // ())) { $have{ $_->{uid} } = 1 for grep { length $_->{uid} } @{ Hearth::Contacts::Book::entries($dav, $email, [$b]) } }
        my %n = (added => 0, existed => 0, failed => 0);
        my $next = Hearth::Contacts::Import::cards(text => \$text, kind => $kind);
        while (my (undef, $card) = $next->()) {
            next unless $card;
            my ($uid, undef, $legacy) = Hearth::Contacts::Import::uid_of($card);
            if ($have{$uid}++ || (defined $legacy && $have{$legacy})) { $n{existed}++ } else { $n{added}++ }
        }
        return { %n, book => $book, book_new => $new };
    }
    $book //= Hearth::Contacts::Book::make_book($dav, $email, $o{book} // 'Contacts', $books);
    my $w = Hearth::Contacts::Import->new(dav => $dav, email => $email, book => $book->{slug}, files => ($self->calendar_held ? $self->import_files : undef));
    $w->prepare;
    my $st = $w->run(next => Hearth::Contacts::Import::cards(text => \$text, kind => $kind));
    $w->warm(timeout => IMPORT_WARM);       # Radicale reads the new cards once now, not at the page's next look
    # a card Radicale would not read is no card added: hidden, counted failed. A verify that cannot ask Radicale hides nothing
    # (`hearth contacts verify` looks again later)
    my $v = eval { $w->verify(state => $st) } // do { $self->say_err('could not check what Radicale shows after the import: ' . errmsg($@)); +{ broken => 0 } };
    return { added => $st->{added}, existed => $st->{skipped}, failed => $st->{failed}, broken => $v->{broken}, errors => $st->{errors}, book => $w->book, book_new => $new };
}
# ---- verify: the cards on disk Radicale does not show ------------------------------------------------------------------------
# For every address book of the account: the files in its directory (what Radicale would list: every regular file not starting
# with a dot) against what Radicale lists over CardDAV as the account; a file on disk that Radicale leaves out is a card its
# parser refused (its journal says "Skip broken item"), there and shown nowhere; the hidden .hearth-broken-* files are the
# ones an import already set aside (their cards are in the import's failed-cards download). Names of files, never a contact's
# name. Exit 1 when anything is found.
sub cmd_verify ($self, @args) {
    $self->getopts(\@args);
    my ($email) = @args;
    die "usage: hearth contacts verify <email> [--json]\n" if @args != 1 || $email !~ /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    $email = lc $email;
    my $files = $self->verify_files // die "this node cannot read Radicale's files as radicale (run as root on the node that runs the calendar feature)\n";
    my $dav = $self->dav;
    my $books = Hearth::Contacts::Book::books($dav, $email);
    my @out;
    for my $b (@{ $books->{live} }, ($books->{trash} // ())) {
        my $l = $files->listing($email, $b->{slug});
        my %listed = map { my ($f) = m{([^/]+)/?$}; (Hearth::Calendar::DAV::unesc($f // '') => 1) } @{ $dav->hrefs($email, $b->{href}) };
        push @out, { book => $b->{slug}, name => $b->{name}, files => scalar @{ $l->{files} }, listed => scalar keys %listed,
                     unlisted => [ grep { !$listed{$_} } @{ $l->{files} } ], hidden => [ map { s/^\.hearth-broken-//r } @{ $l->{broken} } ] };
    }
    my $bad = 0; $bad += @{ $_->{unlisted} } + @{ $_->{hidden} } for @out;
    if ($self->opt('json')) { $self->json({ email => $email, books => \@out, problems => $bad }); return $bad ? 1 : 0 }
    for my $o (@out) {
        $self->say(sprintf('%s "%s": %d file%s on disk, %d listed by Radicale%s', $email, $o->{name}, $o->{files}, $o->{files} == 1 ? '' : 's', $o->{listed},
                           (@{ $o->{unlisted} } || @{ $o->{hidden} }) ? '' : ' -- every card is shown'));
        $self->say("  not shown by Radicale (its parser refused it; journalctl -u radicale says why): $_") for @{ $o->{unlisted} };
        $self->say("  hidden by an import as .hearth-broken-* (in that import's failed-cards download): $_") for @{ $o->{hidden} };
    }
    $self->say('nothing is wrong') unless $bad;
    return $bad ? 1 : 0;
}
# the store's files for a read as radicale (the verify verb): root becomes radicale, a process that is radicale reads itself
sub verify_files ($self) {
    return $self->{files} if exists $self->{files};
    return undef unless $> == 0 || (getpwuid($>) // '') eq 'radicale';
    require Hearth::Contacts::Files;
    return Hearth::Contacts::Files->new(dir => collections_dir(), user => 'radicale', as_root => ($> == 0 ? 1 : 0));
}
# the store's files as the import's way in (Hearth::Contacts::Files), where this process may become Radicale's user;
# features.contacts.import_writer: dav keeps every import on CardDAV PUTs; not root: undef (CardDAV)
sub import_files ($self) {
    return undef if lc($self->fcfg->{import_writer} // '') eq 'dav';
    return $self->{files} if exists $self->{files};          # a test's
    return undef unless $> == 0;                              # only root may become Radicale's user (the worker, the verb)
    require Hearth::Contacts::Files;
    return Hearth::Contacts::Files->new(dir => collections_dir(), user => 'radicale');
}

# ---- a person's import, in the background: the kind contacts.import (docs/fleet.md "Admin requests and facts") ---------
# The page (Hearth::Contacts::App) queues an import too big for its request as a row of contacts.imports (the upload's
# bytes with it) and a fleet.requests row of this kind with { import_id, account_id }. The node that holds the calendar's
# vip (the one whose Radicale is live; a node of its own: always) takes it: the row under a lease, the cards from where the
# row's position says, written for import_budget seconds (45) with the place and the counts saved every 50 cards; then
# done -- or the next batch queued as a request of its own, taken in the same minute's run. A worker that stops (a
# restart, a crash) lets its lease run out and minutely() queues the import again: the cards it wrote are there by UID,
# so nothing is written twice. A cancel from the page stops it at the next save.
sub imports ($self) { return $self->{imports} //= do { require Hearth::Contacts::Imports; Hearth::Contacts::Imports->new(dbh => $self->dbh) } }
sub requests ($self) { return $self->{requests} //= do { require Hearth::Fleet::Requests; Hearth::Fleet::Requests->new(dbh => $self->dbh) } }
sub import_budget ($self) { my $b = $self->fcfg->{import_budget}; return (defined $b && $b =~ /^\d+$/ && $b >= 5) ? $b + 0 : IMPORT_BUDGET }
sub admin_requests ($self) {
    return ('contacts.import' => { summary => "a person's contact import (.vcf or Google CSV) queued from the contacts page, the API or hearth-cli: written into the account's address book on the node whose Radicale is live", code => 'request_import', serves => 'serves_import' },
            'contacts.merge'  => { summary => "a person's Merge all (Merge & fix, a whole tier of pairs) too big for the request: merged pair by pair over CardDAV as the account on the node whose Radicale is live", code => 'request_merge', serves => 'serves_import' });
}
sub serves_import ($self) { return $self->calendar_held ? 1 : 0 }
sub _hostname ($self) { return eval { $self->cli->node->hostname } // Sys::Hostname::hostname() }
sub request_import ($self, $args = {}) {
    my $id = ref $args eq 'HASH' ? $args->{import_id} : undef;
    die "contacts.import: import_id is required (a row of contacts.imports)\n" unless defined $id && $id =~ /^\d+$/;
    my $store = $self->imports;
    my $row = $store->get_any($id) or die "contacts.import: no import #$id (purged, or never made)\n";
    return ("import #$id for $row->{email} is $row->{state} already") if $row->{state} =~ /^(?:done|failed|cancelled)$/;
    $row = $store->take($id, node => $self->_hostname, lease => IMPORT_LEASE) or return ("import #$id for $row->{email}: another worker holds it");
    my $t0 = time;
    my $first = ($row->{position} // 0) == 0;       # the import's first batch
    my $r = eval {
        my $bytes = $self->import_spool($id, $row, $store) // die "the file of import #$id is gone\n";
        my $text = Hearth::Contacts::Import::decode_text($bytes);
        undef $bytes;
        my $w = Hearth::Contacts::Import->new(dav => $self->dav, email => $row->{email}, book => $row->{book}, files => $self->import_files, manifest => $id, ($self->{import_clock} ? (clock => $self->{import_clock}) : ()));
        $w->prepare;
        $store->save($id, book => $w->book->{slug}, book_name => $w->book->{name}, lease => IMPORT_LEASE);
        my $state = { (map { $_ => $row->{$_} } qw(position added skipped failed)), errors => $row->{errors}, failed_cards => $store->failed_cards($id, $row->{account_id}) };
        my $save = sub ($st) { return $store->save($id, (map { $_ => $st->{$_} } qw(position added skipped failed)), errors => $st->{errors}, failed_cards => $st->{failed_cards}, lease => IMPORT_LEASE) };
        my $r = $w->run(next => Hearth::Contacts::Import::cards(text => \$text, kind => $row->{kind}, skip => $row->{position}), state => $state, budget => $self->import_budget, save => $save);
        # the cards written into the files: Radicale reads the book once after the first batch (so a look at the list meanwhile is
        # quick) and once at the end, in the background, not at the person's next look; then every file this import wrote that
        # Radicale does not list is a card it could not read: hidden, counted failed, kept for the download (Import::verify)
        if (!$r->{stopped} && $w->writes_files && ($first || $r->{finished})) { $store->save($id, lease => IMPORT_WARM + 60); $r->{warm} = $w->warm(timeout => IMPORT_WARM) }
        if (!$r->{stopped} && $r->{finished}) {
            my $v = eval { $w->verify(state => $r) } // { broken => 0, error => errmsg($@) };     # Radicale not answering: nothing hidden, said in the line
            $r->{verify_error} = $v->{error} if $v->{error};
            if ($v->{broken}) { $r->{broken} = $v->{broken}; $save->($r) }
        }
        $r;
    };
    if (my $e = $@) {
        my $why = errmsg($e);
        $store->finish($id, ok => 0, error => $why);
        $self->import_spool_drop($id);
        die "import #$id for $row->{email} ($row->{file_name}): $why\n";
    }
    my $line = sprintf('import #%d for %s (%s): ', $id, $row->{email}, $row->{file_name});
    if ($r->{stopped}) { $self->import_spool_drop($id); return ($line . "cancelled at card $r->{position} of $row->{cards_found}: " . Hearth::Contacts::Import::summary($r)) }
    my $warm = defined $r->{warm} ? sprintf('; Radicale read the book in %.1f s', $r->{warm}) : '';
    my $broken = ($r->{verify_error} ? "; could not check what Radicale shows ($r->{verify_error}): sudo hearth contacts verify $row->{email}" : '') . ($r->{broken} ? sprintf('; %d card%s Radicale could not read %s set aside', $r->{broken}, $r->{broken} == 1 ? '' : 's', $r->{broken} == 1 ? 'is' : 'are') : '');
    if ($r->{finished}) { $store->finish($id, ok => 1); $self->import_spool_drop($id); return ($line . Hearth::Contacts::Import::summary($r) . sprintf(' (%d cards in %d s%s%s)', $row->{cards_found}, time - $t0, $warm, $broken), map { "  card $_->{card}: $_->{why}" } @{ $r->{errors} }) }
    # the budget is spent: the next batch is a request of its own (this minute's run takes it when it has room)
    $store->release($id);
    my $rid = $self->requests->add(kind => 'contacts.import', args => { import_id => $id + 0, account_id => $row->{account_id} + 0 }, asked_by => $row->{email});
    $store->set_request($id, $rid);
    return ($line . sprintf('%d of %d cards so far (%s); goes on as request #%d', $r->{position}, $row->{cards_found}, Hearth::Contacts::Import::summary($r), $rid));
}
# the upload's bytes for a batch: from the database the first time (the row keeps them), then from a copy kept on this
# node's disk (0600, root's) so the next batches of a 50 MB file do not fetch 50 MB each from the database; the copy goes when
# the import ends, and the minute's housekeeping removes one older than two days (an import given up on). Always the
# database's bytes when the copy is not there or not the row's size.
sub spool_dir { return $ENV{HEARTH_CONTACTS_SPOOL} // '/var/lib/hearth/contacts-imports' }
sub import_spool ($self, $id, $row, $store) {
    my $path = spool_dir() . "/$id.bin";
    if (-f $path && (-s _) == ($row->{size} // -1)) { my $b = eval { slurp($path) }; return $b if defined $b && length $b == $row->{size} }
    my $bytes = $store->bytes($id) // return undef;
    eval { mkdir spool_dir(), 0700 unless -d spool_dir(); spew_atomic($path, $bytes, 0600) };
    return $bytes;
}
sub import_spool_drop ($self, $id) { unlink spool_dir() . "/$id.bin" if defined $id && $id =~ /^\d+$/; return 1 }
sub import_spool_sweep ($self, $age = 2 * 86400) {
    opendir my $dh, spool_dir() or return 0;
    my $n = 0;
    for my $f (grep { /^\d+\.bin$/ } readdir $dh) { my @st = stat spool_dir() . "/$f" or next; $n++ if time - $st[9] > $age && unlink spool_dir() . "/$f" }
    return $n;
}
# ---- a person's Merge all, in the background: the kind contacts.merge (docs/contacts.md "Merge & fix") --------------------
# The page or the API keeps a tier too big for its request as a row of contacts.merges with its plan (the pairs, in the order
# the person saw them) and a request of this kind. The node whose Radicale is live takes it: the cards read fresh, then the
# plan pair by pair from `position` (Hearth::Contacts::Merge: the kept card written first, the other's copy into the trash,
# only then the other deleted), the place and the results saved after every pair; merge_budget seconds (45) a batch, then
# the next batch is a request of its own. A worker that stops lets its lease run out and minutely() queues the run again;
# the pair it was on is merged again harmlessly. A cancel stops it after the pair it is on.
sub merges ($self) { return $self->{merges} //= do { require Hearth::Contacts::Merges; Hearth::Contacts::Merges->new(dbh => $self->dbh) } }
sub merge_budget ($self) { my $b = $self->fcfg->{merge_budget}; return (defined $b && $b =~ /^\d+$/ && $b >= 5) ? $b + 0 : MERGE_BUDGET }
sub request_merge ($self, $args = {}) {
    my $id = ref $args eq 'HASH' ? $args->{merge_id} : undef;
    die "contacts.merge: merge_id is required (a row of contacts.merges)\n" unless defined $id && $id =~ /^\d+$/;
    my $store = $self->merges;
    my $row = $store->get_any($id) or die "contacts.merge: no merge #$id (purged, or never made)\n";
    return ("merge #$id for $row->{email} is $row->{state} already") if $row->{state} =~ /^(?:done|failed|cancelled)$/;
    $row = $store->take($id, node => $self->_hostname, lease => IMPORT_LEASE) or return ("merge #$id for $row->{email}: another worker holds it");
    my $t0 = time;
    my $st = eval {
        require Hearth::Contacts::Merge;
        my $dav = $self->dav;
        my $books = Hearth::Contacts::Book::books($dav, $row->{email});
        my $rows = [ map { Hearth::Contacts::Rows::row($_) } @{ Hearth::Contacts::Book::entries($dav, $row->{email}, $books->{live}) } ];
        my %trash = $books->{trash} ? (map { $_->{uid} => 1 } grep { length $_->{uid} } @{ Hearth::Contacts::Book::entries($dav, $row->{email}, [ $books->{trash} ]) }) : ();
        my $m = Hearth::Contacts::Merge->new(dav => $dav, email => $row->{email}, books => $books, trash_uids => \%trash);
        my $save = sub ($st) { return $store->save($id, (map { $_ => $st->{$_} } qw(position merged skipped results reasons)), lease => IMPORT_LEASE) };
        $m->run(plan => $row->{plan}, rows => $rows, tier => $row->{tier}, (map { $_ => $row->{$_} } qw(position merged skipped results reasons)), budget => $self->merge_budget, save => $save);
    };
    if (my $e = $@) {
        my $why = errmsg($e);
        $store->finish($id, ok => 0, error => $why);
        die "merge #$id for $row->{email} ($row->{tier}): $why\n";
    }
    my $line = sprintf('merge #%d for %s (%s tier): ', $id, $row->{email}, $row->{tier});
    my $sum = sprintf('%d merged, %d skipped', $st->{merged}, $st->{skipped});
    return ($line . "cancelled at pair $st->{position} of $row->{pairs_found}: $sum") if $st->{stopped};
    if ($st->{finished}) { $store->finish($id, ok => 1); return ($line . sprintf('%s (%d pairs in %d s)', $sum, $row->{pairs_found}, time - $t0)) }
    $store->release($id);
    my $rid = $self->requests->add(kind => 'contacts.merge', args => { merge_id => $id + 0, account_id => $row->{account_id} + 0 }, asked_by => $row->{email});
    $store->set_request($id, $rid);
    return ($line . sprintf('%d of %d pairs so far (%s); goes on as request #%d', $st->{position}, $row->{pairs_found}, $sum, $rid));
}

# the minute's housekeeping (Hearth::Fleet's requests run): an import whose worker stopped is queued again -- one node
# takes each (FOR UPDATE SKIP LOCKED), the request the stopped worker left running is closed as failed
sub minutely ($self) {
    my @l;
    # what imports leave behind on the node whose Radicale is live: a temporary file a killed write left in a book
    # (.hearth-import-<pid>-<n>, older than an hour), the manifest of an import long over, a spool copy older than two days
    if ($self->calendar_held) {
        my $n = 0;
        if (my $files = eval { $self->import_files }) { $n += eval { $files->sweep_all } // 0 }
        $n += $self->import_spool_sweep;
        push @l, "swept $n leftover file" . ($n == 1 ? '' : 's') . ' of earlier imports' if $n;
    }
    for my $k ([ imports => 'contacts.import', 'import_id', 'import' ], [ merges => 'contacts.merge', 'merge_id', 'merge' ]) {
        my ($what, $kind, $key, $word) = @$k;
        my $store = eval { $self->$what } or next;
        next unless $store->tables_ok;
        my $dbh = $self->dbh;
        $dbh->begin_work;
        my $ok = eval {
            for my $id ($store->stalled(minutes => 2)) {
                my $row = $store->get_any($id) or next;
                $self->requests->finish($row->{request_id}, ok => 0, result => "$kind: the worker stopped during $word #$id; queued again") if $row->{request_id};
                my $rid = $self->requests->add(kind => $kind, args => { $key => $id + 0, account_id => $row->{account_id} + 0 }, asked_by => $row->{email});
                $store->requeued($id, $rid);
                push @l, $word eq 'import' ? sprintf('import #%d for %s stopped at card %d of %d: queued again as request #%d', $id, $row->{email}, $row->{position}, $row->{cards_found}, $rid)
                                           : sprintf('merge #%d for %s stopped at pair %d of %d: queued again as request #%d', $id, $row->{email}, $row->{position}, $row->{pairs_found}, $rid);
            }
            1;
        };
        if ($ok) { $dbh->commit } else { my $e = errmsg($@); eval { $dbh->rollback }; push @l, "the stalled ${word}s could not be queued again: $e" }
    }
    return @l;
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
    # the imports that ended more than IMPORT_KEEP_DAYS ago, with the cards that failed in them
    my $gone = $self->dry_run ? 0 : eval { $self->imports->tables_ok ? $self->imports->purge(days => IMPORT_KEEP_DAYS) : 0 } // 0;
    $self->say(sprintf('dropped %d finished import%s (older than %d days)', $gone, $gone == 1 ? '' : 's', IMPORT_KEEP_DAYS)) if $gone;
    my $mgone = $self->dry_run ? 0 : eval { $self->merges->tables_ok ? $self->merges->purge(days => IMPORT_KEEP_DAYS) : 0 } // 0;
    $self->say(sprintf('dropped %d finished merge run%s (older than %d days)', $mgone, $mgone == 1 ? '' : 's', IMPORT_KEEP_DAYS)) if $mgone;
    return 0;
}
sub now_stamp () { my @t = gmtime; return sprintf('%04d-%02d-%02dT%02d:%02d:%02dZ', $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1], $t[0]) }
sub stamp_epoch ($s) {
    return undef unless defined $s && $s =~ /^(\d{4})-?(\d\d)-?(\d\d)(?:T(\d\d):?(\d\d):?(\d\d)?Z?)?$/;
    require Time::Local;
    return eval { Time::Local::timegm_posix($6 // 0, $5 // 0, $4 // 0, $3, $2 - 1, $1 - 1900) };
}

1;
