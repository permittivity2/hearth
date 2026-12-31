package Hearth::Contacts::Import;
use v5.36;
use Digest::SHA ();
use Time::HiRes ();
use Hearth::Contacts::VCard ();
use Hearth::Contacts::Book ();
use Hearth::Util qw(errmsg);

# A person's contact import (docs/contacts.md "Importing"): the reader every door shares -- the contacts page, the API's
# contacts-import, the requests worker (Hearth::Contacts::request_import, the kind contacts.import) and the root verb
# `hearth contacts import` -- and the writer.
#
# The reader never holds more than one card as an object: the file's text is walked card by card (a vCard's
# BEGIN:VCARD..END:VCARD block, a CSV's row), so 10,000 cards cost the text and one card, and a resumed run skips the
# cards it dealt with by counting blocks, not by parsing them.
#
#   my $scan = scan(bytes => $bytes, name => 'contacts.vcf');   # the upload's look, quick: { kind => vcard|csv, cards, with_email,
#                                                                #   with_phone, problems => [ first 20 sentences ], problem_count } -- dies
#                                                                #   with a sentence for a file that holds nothing; reads the BYTES (no copy)
#   scan_p(bytes => ..., name => ...)->then(sub ($scan) {...})  # the same on the event loop, a slice of the file per turn (the web daemon)
#   my $next = cards(text => \$text, kind => 'vcard', skip => $n);  # an iterator: ($number, $card, $text_of_the_card) per call, () at the end
#   my ($uid, $made, $legacy) = uid_of($card);                  # the card's UID, or one derived from it (made = 1); legacy: the 0.138 one
#   my $cuid = content_uid($card);                              # the derived UID of ANY card's content (its own UID set aside)
#
#   my $w = Hearth::Contacts::Import->new(dav => $dav, email => $email, files => $files | undef, book => $slug | undef, manifest => $import_id);
#   $w->prepare;                                                  # the book (the account's first, made when none) and the UIDs there already
#   my $st = $w->run(next => $next, state => { position, added, skipped, failed, errors, failed_cards }, budget => 45,
#                    save => sub ($st) { ... 1 | 0 });            # writes until the cards end (finished => 1), the budget is spent, or save
#                                                                 # answers 0 (cancelled); save is called every SAVE_EVERY cards and at the end
#   $w->warm(timeout => 600)                                      # after files were written: Radicale reads the book once (its cache), the seconds
#   $w->verify(state => $st)                                      # after warm: every file this import wrote that Radicale does not list is a
#                                                                 # failed card (hidden, kept for the download); { broken => n }
#
# The writer: a card whose UID is in any of the account's address books (the trash too) is skipped -- so a file imported
# twice, or a run taken again after a restart, adds nothing twice. A card without a UID gets one derived from its
# contents (uid_of): the same card in the same file always gets the same one; a card hearthd up to 0.138 imported under
# its older derived UID is known by the content of the stored card (content_uid), so a fresh export with a new REV is not
# imported again either. With `files` (Hearth::Contacts::Files: the worker, root, on the node whose Radicale is live) the
# cards go straight into the address book's directory under Radicale's own lock, a hundred at a time; without (the web
# daemon's small imports) one CardDAV PUT each, as the page writes a card. Why: Radicale checks every PUT for a UID clash
# by reading every card of the collection, so PUTs cost more the bigger the book -- 500 cards took 29 s into an empty
# book, 5,000 did not finish in ten minutes.
#
# What Radicale will not read is not imported. Over CardDAV Radicale refuses such a card with 400 and it is counted
# failed. Into the files Radicale sees the card only when it next reads the book, and one its parser (vobject) rejects is
# skipped with a line in its journal and shown nowhere (Radicale's skip_broken_item). So after the warm-up `verify`
# compares the files this import wrote with what Radicale lists: a file it does not list is renamed to a hidden
# `.hearth-broken-<file>` (Radicale ignores names that start with a dot; its UID is free again), counted failed with the
# reason "Radicale could not read this card", and kept for the download. Before that, Hearth's own parser smooths what it
# can (Hearth::Contacts::VCard::parse_vcards: a vCard 2.1 is written as 3.0, an empty parameter dropped), so a phone's
# export imports whole.

use constant MB          => 1024 * 1024;
use constant MAX_BYTES   => 50 * MB;
use constant INLINE_MAX  => 200;        # a file of this many cards or fewer may be imported inside the request
use constant ERRORS_KEPT => 20;
use constant FAILED_MAX  => 2 * MB;     # the failed cards kept for the download
use constant SAVE_EVERY  => 50;
use constant WRITE_BATCH => 100;
use constant SLICE_MS    => 25;         # the scan on the event loop: this long, then a turn of the loop

# ---- reading ---------------------------------------------------------------------------------------------------------
# the bytes as characters: UTF-8 when they are, else as they came (Latin-1); a BOM goes. One copy of the bytes (utf8::decode
# leaves a string it cannot read as it was)
sub decode_text ($bytes) {
    my $t = $bytes // '';
    utf8::decode($t) unless utf8::is_utf8($t);
    $t =~ s/^(?:\x{FEFF}|\xEF\xBB\xBF)//;
    return $t;
}
sub _bom_len ($tref) { return substr($$tref, 0, 1) eq "\x{FEFF}" ? 1 : substr($$tref, 0, 3) eq "\xEF\xBB\xBF" ? 3 : 0 }
# vCards or a CSV: by the name, else by the content (bytes or characters alike)
sub kind_of ($text, $name = '') {
    return 'csv' if ($name // '') =~ /\.csv$/i;
    return 'vcard' if ($name // '') =~ /\.vcf$/i || $text =~ /(?:\A(?:\xEF\xBB\xBF|\x{FEFF})?|\n)BEGIN:VCARD/i;
    return Hearth::Contacts::VCard::is_google_csv($text) ? 'csv' : 'vcard';
}

# the vCard blocks of a text, in order: a closure answering (start, end) offsets of the next whole card, or () at the end;
# a BEGIN:VCARD with no END:VCARD before the next BEGIN (or the end) is passed over and told to $bad->($offset); with
# yield => 1 the closure answers (undef, undef) for such a block instead of going on (the scan's slices: a file of nothing
# but broken blocks hands the event loop back between them too)
my $BEGIN = qr/(?:^|\G)BEGIN:VCARD[ \t]*\r?$/mi;
my $EDGE  = qr/^(BEGIN|END):VCARD[ \t]*\r?$/mi;
sub _blocks ($tref, $bad = undef, %o) {
    pos($$tref) = _bom_len($tref);
    return sub {
        while (1) {
            $$tref =~ /$BEGIN/gc or return ();
            my $start = $-[0];
            if ($$tref =~ /$EDGE/gc) {
                if (uc $1 eq 'END') { my $end = pos($$tref); $end++ if substr($$tref, $end, 1) eq "\n"; return ($start, $end) }
                $bad->($start) if $bad;
                pos($$tref) = $-[0];                 # the next BEGIN starts the next card
                return (undef, undef) if $o{yield};
                next;
            }
            $bad->($start) if $bad;
            pos($$tref) = length $$tref;
            return ();
        }
    };
}
# line numbers for offsets asked in increasing order: the newlines are counted from the last offset asked, never from the
# start (a file of 100,000 broken blocks is read once, not 100,000 times)
sub _line_counter ($tref) {
    my ($at, $line) = (0, 1);
    return sub ($off) {
        if ($off < $at) { ($at, $line) = (0, 1) }
        $line += substr($$tref, $at, $off - $at) =~ tr/\n// if $off > $at;
        $at = $off;
        return $line;
    };
}

# the upload's look: counts, and the first problems -- quick on 50 MB (no card is parsed whole, the bytes are read as they
# are: no decoded copy). scan() does it now; scan_p() does the same work a slice at a time on Mojo's event loop so a daemon
# answers everyone else meanwhile (the problems' line numbers are found only for the problems kept, so a file of nothing but
# broken blocks costs one pass).
sub scan (%o) { my $s = scanner(%o); 1 while $s->{step}->(); return $s->{result}->() }
sub scan_p (%o) {
    require Mojo::Promise; require Mojo::IOLoop;
    my $p = Mojo::Promise->new;
    my $s = eval { scanner(%o) } or return $p->reject($@);
    my $step; $step = sub {
        my $more = eval { $s->{step}->(SLICE_MS / 1000) };
        if ($@) { my $e = $@; undef $step; return $p->reject($e) }
        return Mojo::IOLoop->timer(0 => $step) if $more;
        undef $step;
        my $r = eval { $s->{result}->() };
        return $@ ? $p->reject($@) : $p->resolve($r);
    };
    Mojo::IOLoop->timer(0 => $step);
    return $p;
}
# the stepper behind both: { step => sub ($seconds = undef) -> 1 while there is more, result => sub -> the scan (dies as scan does) }
sub scanner (%o) {
    my $bytes = $o{bytes} // '';
    die "nothing to import: the file is empty\n" unless length $bytes && $bytes =~ /\S/;
    die sprintf("the file is bigger than %d MB\n", ($o{max_bytes} // MAX_BYTES) / MB) if length $bytes > ($o{max_bytes} // MAX_BYTES);
    my $tref = \$bytes;
    my $kind = kind_of($$tref, $o{name});
    my (@problems, $count);
    my $problem = sub ($s) { $count++; push @problems, $s if @problems < ERRORS_KEPT };
    my %n = (cards => 0, with_email => 0, with_phone => 0);
    my ($one, $finish);
    if ($kind eq 'csv') {
        my $rows = Hearth::Contacts::VCard::csv_rows($tref, yield => 1);     # an empty row answers [] (a turn of the loop between)
        my $head; do { $head = $rows->() } while ($head && !@$head);
        die "nothing to import: the file is empty\n" unless $head;
        die "nothing to import: the file is neither vCards (BEGIN:VCARD) nor a Google Contacts CSV export (its first row names no Google column)\n"
            unless grep { /^(?:E-mail 1 - Value|Phone 1 - Value|Given Name|First Name|Group Membership|Labels|Name)$/ } map { s/^\s+|\s+$//gr } @$head;
        my @h = map { s/^\s+|\s+$//gr } @$head;
        my @em = grep { $h[$_] =~ /^E-mail \d+ - Value$/ } 0 .. $#h;
        my @tel = grep { $h[$_] =~ /^Phone \d+ - Value$/ } 0 .. $#h;
        my @name = grep { $h[$_] =~ /^(?:Name|Given Name|First Name|Family Name|Last Name|Organization 1 - Name|Organization Name)$/ } 0 .. $#h;
        my $row_no = 1;
        $one = sub {
            my $r = $rows->() or return 0;
            return 1 unless @$r;      # an empty row: passed over, as it always was
            $row_no++;
            my $has_em = grep { ($r->[$_] // '') =~ /\S/ } @em;
            my $has_tel = grep { ($r->[$_] // '') =~ /\S/ } @tel;
            my $has_name = grep { ($r->[$_] // '') =~ /\S/ } @name;
            $problem->(sprintf('row %d has %d fields, the header %d', $row_no, scalar @$r, scalar @h)) if @$r != @h;
            unless ($has_em || $has_tel || $has_name) { $problem->("row $row_no has no name, email or phone: it is left out"); return 1 }
            $n{cards}++; $n{with_email}++ if $has_em; $n{with_phone}++ if $has_tel;
            return 1;
        };
        $finish = sub { };
    }
    else {
        my $line_of = _line_counter($tref);
        my $next = _blocks($tref, sub ($off) { $count++; push @problems, 'line ' . $line_of->($off) . ': BEGIN:VCARD without END:VCARD -- that card is left out' if @problems < ERRORS_KEPT }, yield => 1);
        $one = sub {
            my ($s, $e) = $next->() or return 0;
            return 1 unless defined $s;      # a broken block passed over (counted above)
            $n{cards}++;
            my $card = substr($$tref, $s, $e - $s);
            $n{with_email}++ if $card =~ /^(?:[A-Za-z0-9-]+\.)?EMAIL[;:]/mi;
            $n{with_phone}++ if $card =~ /^(?:[A-Za-z0-9-]+\.)?TEL[;:]/mi;
            $problem->("card $n{cards}: no FN, N, EMAIL, TEL or ORG line") unless $card =~ /^(?:[A-Za-z0-9-]+\.)?(?:FN|N|EMAIL|TEL|ORG)[;:]/mi;
            return 1;
        };
        $finish = sub { die "nothing to import: the file holds no vCard (BEGIN:VCARD ... END:VCARD) and is not a Google Contacts CSV export\n" unless $n{cards} || $count };
    }
    my $done = 0;
    return {
        step => sub ($budget = undef) {
            return 0 if $done;
            my $t0 = defined $budget ? Time::HiRes::time() : undef;
            while (1) {
                unless ($one->()) { $done = 1; return 0 }
                return 1 if defined $budget && Time::HiRes::time() - $t0 >= $budget;
            }
        },
        result => sub {
            1 while !$done && $one->(); $done = 1;
            $finish->();
            die "nothing to import: " . ($problems[0] // 'no card in the file') . "\n" unless $n{cards};
            return { kind => $kind, %n, problems => \@problems, problem_count => $count // 0 };
        },
    };
}

# the cards one at a time: (number, card, its text as the file had it) -- the number counts from 1 over the cards the
# reader takes (the scan's count); skip => n passes the first n without parsing them (a resumed run)
sub cards (%o) {
    my $tref = ref $o{text} ? $o{text} : \(my $copy = $o{text});     # a reference spares a copy of 50 MB
    my $skip = $o{skip} // 0;
    my $n = 0;
    if (($o{kind} // 'vcard') eq 'csv') {
        my $rows = Hearth::Contacts::VCard::csv_rows($tref);
        my $head = $rows->() or return sub { () };
        my @h = map { s/^\s+|\s+$//gr } @$head;
        return sub {
            while (my $r = $rows->()) {
                my $card = Hearth::Contacts::VCard::google_csv_card(\@h, $r) or next;
                $n++;
                next if $n <= $skip;
                return ($n, $card, $card->to_string);
            }
            return ();
        };
    }
    my $blocks = _blocks($tref);
    return sub {
        while (my ($s, $e) = $blocks->()) {
            $n++;
            next if $n <= $skip;
            my $raw = substr($$tref, $s, $e - $s);
            my ($card) = Hearth::Contacts::VCard::parse_vcards($raw);
            return ($n, $card, $raw);
        }
        return ();
    };
}

# A card's UID, or one derived from what it says: 'hearth-' and 32 hex digits of a SHA-1 over its version and its property
# lines as they came (unfolded, trailing blanks gone), without REV and PRODID (an exporter stamps those anew each time) and
# without Hearth's own X-HEARTH- lines. The same card in the same file -- or in tomorrow's export of the same address book --
# gets the same UID. A line the parser smoothed (a vCard 2.1 written as 3.0) counts as it came, so the UID does not change
# with the smoothing. $legacy is what hearthd up to 0.138 derived (a hash of the card as Hearth wrote it): looked for too,
# so a file imported before is not imported twice now.
sub uid_of ($card) {
    my $uid = $card->uid;
    return ($uid, 0, undef) if defined $uid && $uid =~ /\S/;
    my $l = $card->to_string; utf8::encode($l);
    return (content_uid($card), 1, 'hearth-' . substr(Digest::SHA::sha1_hex($l), 0, 32));
}
# the derived UID of a card's content, whatever UID line it carries: what uid_of gives a card without one. Of a card
# Hearth's import wrote, it is the UID the same card gets from its file today -- so a card stored under an older derived UID
# (0.138's) is still known when its export comes again
sub content_uid ($card) {
    my @lines = ('VERSION:' . ($card->{orig_version} // $card->version // ''), map { ($_->{orig} // $_->{raw} // Hearth::Contacts::VCard::_prop_line($_)) =~ s/\s+$//r } grep { $_->{name} !~ /^(?:REV|PRODID|UID|X-HEARTH-.*)$/ } @{ $card->props });
    my $t = join "\n", @lines; utf8::encode($t);
    return 'hearth-' . substr(Digest::SHA::sha1_hex($t), 0, 32);
}
# what a card is called in an error line: its name, else its first email or number, else "card <n>"
sub card_name ($card, $n) { my $d = eval { $card->display_name } // ''; return length $d ? $d : "card $n" }

# ---- writing ---------------------------------------------------------------------------------------------------------
sub new ($class, %o) { return bless { dav => $o{dav}, files => $o{files}, email => lc($o{email} // ''), book_slug => $o{book}, manifest => $o{manifest}, clock => $o{clock} // \&Time::HiRes::time, written => [] }, $class }
sub book ($self) { return $self->{book} }
sub have ($self) { return $self->{have} }
sub writes_files ($self) { return $self->{files} ? 1 : 0 }
sub written ($self) { return $self->{written} }

# the address book the cards go into (the one asked for by slug, else the account's first; "Contacts" made when there is
# none) and the UIDs of every card the account has, the trash's too -- and, for the cards Hearth's import gave their UID
# (hearth-...), the UID the same content gets today. Temporary files an earlier run left in the book are swept first.
sub prepare ($self) {
    my ($dav, $email) = @$self{qw(dav email)};
    my $books = Hearth::Contacts::Book::books($dav, $email);
    my $book;
    if (defined $self->{book_slug} && length $self->{book_slug}) {
        ($book) = grep { $_->{slug} eq $self->{book_slug} } @{ $books->{live} };
        die "No such address book.\n" unless $book;
    }
    $book //= $books->{live}[0] // Hearth::Contacts::Book::make_book($dav, $email, 'Contacts', $books);
    $self->{book} = $book;
    # the files only where this process may write the account's directory (the book above made it, if it was not there)
    $self->{files} = undef if $self->{files} && !$self->{files}->usable($email);
    my %have;
    if ($self->{files}) {
        eval { $self->{files}->sweep($email) };
        my $u = $self->{files}->uids($email);
        %have = map { $_ => 1 } @{ $u->{uids} }, @{ $u->{hashes} // [] };
    }
    else {
        for my $b (@{ $books->{live} }, ($books->{trash} // ())) {
            for my $e (grep { length $_->{uid} } @{ Hearth::Contacts::Book::entries($dav, $email, [$b]) }) {
                $have{ $e->{uid} } = 1;
                $have{ content_uid($e->{card}) } = 1 if $e->{uid} =~ /^hearth-/;
            }
        }
    }
    $self->{have} = \%have;
    return $self;
}

# write until the cards end, the budget (seconds) is spent, or save says stop; the state carries the place and the counts
sub run ($self, %o) {
    my $st = $o{state} // {};
    $st->{$_} //= 0 for qw(position added skipped failed);
    $st->{errors} //= [];
    $st->{failed_cards} //= undef;
    my $save = $o{save} // sub ($s) { 1 };
    my $t0 = $self->{clock}->();
    my $budget = $o{budget};
    my $have = $self->{have} // die "prepare first\n";
    my ($since, $last, @pending) = (0, $st->{position});
    my $fail = sub ($n, $card, $raw, $why) {
        $st->{failed}++;
        push @{ $st->{errors} }, { card => $n + 0, name => ($card ? card_name($card, $n) : "card $n"), why => $why } if @{ $st->{errors} } < ERRORS_KEPT;
        my $t = $raw // ''; $t .= "\r\n" unless $t =~ /\n\z/;
        $st->{failed_cards} .= $t if length($st->{failed_cards} // '') + length $t <= FAILED_MAX;
    };
    # the cards waiting are written; every card up to the last one read is then dealt with
    my $flush = sub {
        if (@pending && $self->{files}) {
            my $res = eval { $self->{files}->write($self->{email}, $self->{book}{slug}, [ map { [ $_->{file}, $_->{text} ] } @pending ]) };
            my $err = $@ ? errmsg($@) : undef;
            my @ok;
            for my $i (0 .. $#pending) {
                my $p = $pending[$i];
                my $r = $err ? "error: $err" : ($res->[$i] // 'error: no answer');
                if ($r eq 'ok') { $st->{added}++; $self->{wrote_files} = 1; push @ok, $p } elsif ($r eq 'exists') { $st->{skipped}++ } else { $fail->($p->{n}, $p->{card}, $p->{raw}, $r =~ s/^error: //r) }
            }
            if (@ok) {
                push @{ $self->{written} }, map { { file => $_->{file}, uid => $_->{uid}, n => $_->{n}, name => card_name($_->{card}, $_->{n}) } } @ok;
                eval { $self->{files}->manifest_add($self->{email}, $self->{book}{slug}, $self->{manifest}, [ map { $_->{file} } @ok ]) } if defined $self->{manifest};
            }
        }
        elsif (@pending) {
            for my $p (@pending) {
                my $r = eval { $self->{dav}->put($self->{email}, $self->{book}{href} . Hearth::Contacts::Book::card_file($p->{uid}), $p->{text}, create => 1) };
                if ($r && !$r->{stale}) { $st->{added}++ } elsif ($r) { $st->{skipped}++ } else { $fail->($p->{n}, $p->{card}, $p->{raw}, 'the contacts server refused it: ' . errmsg($@)) }
            }
        }
        @pending = ();
        $st->{position} = $last;
    };
    my ($finished, $stopped) = (0, 0);
    while (1) {
        my ($n, $card, $raw) = $o{next}->();
        unless (defined $n) { $finished = 1; last }
        $last = $n;
        if (!$card) { $fail->($n, undef, $raw, 'the card cannot be read') }
        else {
            my ($uid, $made, $legacy) = uid_of($card);
            if ($have->{$uid} || (defined $legacy && $have->{$legacy})) { $st->{skipped}++ }
            else {
                $have->{$uid} = 1;
                $card->add('UID', $uid) if $made;
                my $text = $card->to_string;
                utf8::encode($text) if $self->{files};       # the files are bytes; the DAV client encodes its own
                push @pending, { n => $n, uid => $uid, card => $card, raw => $raw, text => $text, file => Hearth::Contacts::Book::card_file($uid) };
            }
        }
        $flush->() if !@pending || @pending >= ($self->{files} ? WRITE_BATCH : 1);
        $since++;
        if (!@pending && $since >= SAVE_EVERY) { $since = 0; unless ($save->($st)) { $stopped = 1; last } }
        last if defined $budget && $self->{clock}->() - $t0 >= $budget;
    }
    unless ($stopped) { $flush->(); $stopped = $save->($st) ? 0 : 1 }
    return { %$st, finished => ($stopped ? 0 : $finished), stopped => $stopped };
}

# after cards went into the files: Radicale reads the book once so that the next look at it (the page, a phone) finds its
# cache ready (Hearth::Contacts::DAV::warm); the seconds it took, or undef (nothing to do, or it did not answer in time --
# no harm: Radicale reads them at the next request instead)
sub warm ($self, %o) {
    return undef unless $self->{wrote_files} && $self->{dav}->can('warm');
    my $s = eval { $self->{dav}->warm($self->{email}, $self->{book}{href}, timeout => $o{timeout} // 600) };
    $self->{wrote_files} = 0 if defined $s;
    return $s;
}

# After the warm-up, what Radicale will never show: every file this import wrote -- this run's (written) and, with a
# manifest, every earlier batch's -- that Radicale does not list in the book is a card its parser refused. Each is renamed
# to a hidden name (Hearth::Contacts::Files::hide: Radicale ignores it, the UID is free again), taken out of `added`, counted
# `failed` with the reason, named in the errors and kept for the download with the card as the file had it. Answers
# { broken => n, files => [...] }; nothing to do without files (over CardDAV a refused card was counted at its PUT).
use constant BROKEN_WHY => 'Radicale could not read this card';
sub verify ($self, %o) {
    my $st = $o{state} // {};
    return { broken => 0, files => [] } unless $self->{files};
    my $files = $self->{files};
    my %wrote = map { $_->{file} => $_ } @{ $self->{written} };
    if (defined $self->{manifest}) { my $m = eval { $files->manifest_read($self->{email}, $self->{book}{slug}, $self->{manifest}) } // []; $wrote{$_} //= { file => $_ } for @$m }
    return { broken => 0, files => [] } unless %wrote;
    my $listed = $self->_listed;
    my @broken = sort grep { !$listed->{$_} } keys %wrote;
    if (@broken) {
        my $hidden = $files->hide($self->{email}, $self->{book}{slug}, \@broken);
        for my $f (@broken) {
            next unless exists $hidden->{$f};
            my $w = $wrote{$f};
            my $raw = $hidden->{$f};
            my $card = Hearth::Contacts::VCard->parse(decode_text($raw));
            my $n = $w->{n} // 0;
            $st->{added}-- if ($st->{added} // 0) > 0;
            $st->{failed}++;
            my $name = $w->{name} // ($card ? card_name($card, $n) : $f);
            push @{ $st->{errors} //= [] }, { card => $n + 0, name => $name, why => BROKEN_WHY } if @{ $st->{errors} // [] } < ERRORS_KEPT;
            my $t = $card ? $card->export_string : decode_text($raw); $t .= "\r\n" unless $t =~ /\n\z/;
            $st->{failed_cards} .= $t if length($st->{failed_cards} // '') + length $t <= FAILED_MAX;
            delete $self->{have}{ $w->{uid} } if defined $w->{uid};
        }
        @broken = grep { exists $hidden->{$_} } @broken;
    }
    eval { $files->manifest_remove($self->{email}, $self->{book}{slug}, $self->{manifest}) } if defined $self->{manifest};
    return { broken => scalar @broken, files => \@broken };
}
# the files Radicale lists in the book, by name: a PROPFIND of the ETags (Hearth::Contacts::DAV::hrefs), the cards themselves
# where the client has no such thing (a test's fake)
sub _listed ($self) {
    my ($dav, $email, $href) = ($self->{dav}, $self->{email}, $self->{book}{href});
    my @h = $dav->can('hrefs') ? @{ $dav->hrefs($email, $href) } : map { $_->{href} } @{ $dav->cards($email, $href) };
    return { map { my ($f) = m{([^/]+)/?$}; (Hearth::Calendar::DAV::unesc($f // '') => 1) } @h };
}

# the counts in a sentence
sub summary ($r) {
    return sprintf('%d added, %d already there, %d failed', $r->{added} // 0, $r->{skipped} // 0, $r->{failed} // 0);
}

1;
