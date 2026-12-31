package Hearth::Contacts::Duplicates;
use v5.36;
use utf8;
use Unicode::Normalize ();
use Hearth::Contacts::VCard qw(normal_phone normal_email);

# Which cards of an address book may be one person, by rules -- the engine behind Merge & fix (Hearth::Contacts::App)
# and the API's contacts-duplicates. Pure: rows in, pairs out, no I/O. Every pair is { a, b, tier, why, confidence }:
# `a` the card to keep (the one updated most recently: the later REV; a card without a REV counts as the older; the same
# REV: the card with more lines, then the lower UID), `b` the one to fold into it, `tier` sure or likely, `why` a list of
# short sentences a person understands, `confidence` the strongest rule's number (0 to 1). The `ai` tier is not made
# here: Hearth::Contacts::AI asks the model and the app checks its answer against these rows.
#
#   sure    ONLY the same email address with names that agree (names_agree below: the same name once case, accents,
#           punctuation and the order of the words are set aside, one card without a name, one name the other with a
#           middle name or an initial more ("José Bronté" / "José Q. Bronté"), or the same last name with
#           first names that are one name written two ways -- an initial, a shorter spelling, a short form of the table).
#           Merge all merges this tier and nothing else, so nothing that can be two people is in it: a shared phone
#           number is a household's or an office's line as often as one person's, a shared name is two people as often
#           as one, and an email address under two different names (Dad and Mom at family@) is a shared mailbox.
#           (Two cards with the same vCard UID are one contact copied into two address books: not paired at all --
#           the merge engine works by UID.)
#   likely  everything else, each with its sentence:
#             the same email address, though the names differ
#             the same phone number (its last ten digits: a country code or a trunk prefix in front is tolerated)
#             the same name (case and punctuation aside)
#             the same name once accents and punctuation are set aside ("Zoë Example" / "Zoe Example")
#             the same words of the name in another order ("Kelly Kristine" / "Kristine Kelly")
#             an initial against a full first name, with the same last name ("A. Becker" / "Aaron Becker")
#             a short form of a first name, with the same last name ("Bill Jones" / "William Jones"; the table below)
#             the same phone number without its area code (a seven-digit number against the last seven of a longer one)
#             the same email name at a different domain ("ann.other@" at two domains; role names like info@ do not count)
#             the same last name and the same birthday
#             the same first name at the same company
#   A pair someone marked Not duplicates (X-HEARTH-NOT-DUP on either card) is left out of every tier.
#   A key shared by too many cards says nothing about one person: a phone number on 40 cards is a switchboard, "Anna" at
#   one company of hundreds is a colleague, ten "John Smith"s are ten people. A bucket of more than CROWD cards (8) is
#   left out of every rule that would pair its cards (the counts in stats => \%s: crowded => { rule => buckets }); the
#   last-name bucket the initial and short-form rules look inside is only a place to look and holds up to BLOCK (200).
#   So the work grows with the number of cards, not with its square: 10,000 cards in well under a second.
#
#   my @pairs = Hearth::Contacts::Duplicates::pairs(\@rows);                 # the app's rows (Hearth::Contacts::App::_row)
#   my @sure  = Hearth::Contacts::Duplicates::pairs(\@rows, tiers => ['sure']);
#   my @all   = Hearth::Contacts::Duplicates::pairs(\@rows, stats => \my %st);   # $st{crowded}{phone}: buckets left out
#   Hearth::Contacts::Duplicates::names_agree($row_x, $row_y) -> 1 | 0      # may these two names be one person's
#   Hearth::Contacts::Duplicates::keep_first($row_x, $row_y) -> ($keep, $drop)   # the card to keep: updated most recently
#   Hearth::Contacts::Duplicates::sure_pair($row_x, $row_y) -> 1 | 0       # the sure rule for one pair (Merge all checks each again)
#   Hearth::Contacts::Duplicates::nickname_root('Bill')   -> 'william'  (undef when the table has no such short form)
#   Hearth::Contacts::Duplicates::same_root('Bill', 'William') -> 1
#
# A row carries: uid, name, named, sort, emails => [{value}], tels => [{value}], org, nickname, bday, not_dup => {uid => 1},
# card (a Hearth::Contacts::VCard: rev, n). Only those fields are read.

# ---- the short forms of first names: a few dozen common ones, one root per group ----------------------------------------
# a short form may belong to two roots (Harry: Harold and Henry; Chris: Christopher and Christina; Alex: Alexander and
# Alexandra); same_root looks both ways, so either pairing is found
my @NICKNAMES = (
    [ william => qw(bill will billy willy liam) ], [ robert => qw(bob rob bobby bert robbie) ], [ elizabeth => qw(liz beth betsy eliza lizzie betty libby) ],
    [ margaret => qw(peggy maggie meg marge margie greta) ], [ james => qw(jim jimmy jamie) ], [ richard => qw(dick rick rich ricky richie) ],
    [ jennifer => qw(jen jenny jenni) ], [ michael => qw(mike mikey mick micky) ], [ katherine => qw(catherine kate kathy katie kat cathy kay kathryn kitty) ],
    [ thomas => qw(tom tommy) ], [ edward => qw(ed eddie ted teddy ned) ], [ charles => qw(charlie chuck chas charley) ], [ joseph => qw(joe joey jo) ],
    [ john => qw(jack johnny jon) ], [ christopher => qw(chris kit topher) ], [ daniel => qw(dan danny) ], [ matthew => qw(matt matty) ],
    [ anthony => qw(tony ant) ], [ andrew => qw(andy drew) ], [ steven => qw(stephen steve stevie) ], [ david => qw(dave davy davey) ],
    [ nicholas => qw(nick nicky) ], [ benjamin => qw(ben benny benji) ], [ samuel => qw(sam sammy) ], [ alexander => qw(alex xander sasha al) ],
    [ jonathan => qw(jon jonny) ], [ timothy => qw(tim timmy) ], [ patricia => qw(pat patty tricia trish patsy) ], [ susan => qw(sue susie suzy suzie) ],
    [ deborah => qw(deb debbie debby) ], [ rebecca => qw(becky becca bec) ], [ jessica => qw(jess jessie) ], [ kimberly => qw(kim kimmy) ],
    [ victoria => qw(vicky vicki tori vic) ], [ christina => qw(christine chris tina chrissy) ], [ barbara => qw(barb babs barbie) ],
    [ dorothy => qw(dot dottie dolly) ], [ sandra => qw(sandy) ], [ pamela => qw(pam pammy) ], [ cynthia => qw(cindy cyndi) ],
    [ stephanie => qw(steph steffi) ], [ amanda => qw(mandy amy) ], [ theodore => qw(ted teddy theo) ], [ frederick => qw(fred freddie freddy) ],
    [ lawrence => qw(larry laurence) ], [ gerald => qw(gerry jerry) ], [ ronald => qw(ron ronnie) ], [ donald => qw(don donnie) ],
    [ kenneth => qw(ken kenny) ], [ raymond => qw(ray) ], [ walter => qw(walt wally) ], [ harold => qw(harry hal) ], [ henry => qw(harry hank hal) ],
    [ peter => qw(pete) ], [ philip => qw(phil phillip) ], [ gregory => qw(greg gregg) ], [ jeffrey => qw(jeff geoff geoffrey) ], [ zachary => qw(zach zack zac) ],
    [ abigail => qw(abby abbie gail) ], [ alexandra => qw(alex lexi sandra sasha) ], [ allison => qw(ally allie alison) ], [ caroline => qw(carrie carol carolyn) ],
    [ eleanor => qw(ellie nell nora) ], [ emily => qw(em emmy) ], [ florence => qw(flo flossie) ], [ gabriel => qw(gabe) ], [ isabella => qw(bella izzy isabel) ],
    [ jacob => qw(jake) ], [ joshua => qw(josh) ], [ leonard => qw(leo len lenny) ], [ louis => qw(lou louie) ], [ madeline => qw(maddie maddy) ],
    [ nathaniel => qw(nate nathan nat) ], [ oliver => qw(ollie) ], [ penelope => qw(penny) ], [ sophia => qw(sophie) ], [ vincent => qw(vince vinny) ],
    [ albert => qw(al bert bertie) ], [ arthur => qw(art artie) ], [ douglas => qw(doug) ], [ eugene => qw(gene) ], [ francis => qw(frank frankie fran) ],
    [ martha => qw(marty mattie) ], [ nancy => qw(nan) ], [ virginia => qw(ginny ginger) ], [ judith => qw(judy jude) ], [ carolyn => qw(carol lyn) ],
);
my %ROOTS;    # a lowercased name -> the roots it stands for (a root stands for itself)
for my $g (@NICKNAMES) { my ($root, @short) = @$g; $ROOTS{$root}{$root} = 1; $ROOTS{$_}{$root} = 1 for @short }

# the root(s) a first name stands for: 'bill' -> william; a full name is its own root; undef for a name the table does not know
sub nickname_root ($name) {
    my $k = _word($name) // return undef;
    my $r = $ROOTS{$k} or return undef;
    my @r = sort keys %$r;
    return wantarray ? @r : $r[0];
}
# do two first names share a root in the table (Bill / William, Harry / Henry), being different words themselves
sub same_root ($x, $y) {
    my ($a, $b) = (_word($x), _word($y));
    return 0 unless defined $a && defined $b && $a ne $b;
    my ($ra, $rb) = ($ROOTS{$a}, $ROOTS{$b});
    return 0 unless $ra && $rb;
    return (grep { $rb->{$_} } keys %$ra) ? 1 : 0;
}
# the sentence for two first names that share a root: "Bill is a short form of William", "Harry is a short form of Henry" (Harry
# stands for Harold and Henry both), "Hal and Harry are both short forms of Harold"
sub nickname_sentence ($x, $y) {
    my ($a, $b) = (_word($x), _word($y));
    return ucfirst($a) . ' is a short form of ' . ucfirst($b) if $ROOTS{$a}{$b};
    return ucfirst($b) . ' is a short form of ' . ucfirst($a) if $ROOTS{$b}{$a};
    my ($root) = sort grep { $ROOTS{$b}{$_} } keys %{ $ROOTS{$a} };
    return ucfirst($a) . ' and ' . ucfirst($b) . ' are both short forms of ' . ucfirst($root);
}
# the first word of a name, lowercased and stripped of accents and punctuation ('Zoë.' -> 'zoe')
sub _word ($s) { my $w = fold($s); return undef unless defined $w && length $w; ($w) = split ' ', $w; return $w }

# a name folded for comparison: lowercase, accents taken off (NFD, then the combining marks dropped), everything but
# letters, digits and spaces removed, one space between words. 'Dr. Zoë  Q. Example' -> 'dr zoe q example'
sub fold ($s) {
    return undef unless defined $s;
    my $t = Unicode::Normalize::NFD(lc $s);
    $t =~ s/\p{M}//g;
    $t =~ s/[^\p{L}\p{N}\s]+/ /g;
    $t =~ s/\s+/ /g; $t =~ s/^\s+|\s+$//g;
    return $t;
}
# role addresses: the same local part at two domains says nothing about the person
my %ROLE = map { $_ => 1 } qw(info admin administrator contact office hello hi mail sales support help service team news newsletter
                               noreply no-reply postmaster webmaster hostmaster abuse billing jobs careers press media marketing hr);

# ---- the names of a row, as the rules read them ------------------------------------------------------------------------
# given and family: from N when the card has them, else the display name split as "First ... Last" (one word: a first name)
sub names ($r) {
    my $n = eval { $r->{card}->n } // {};
    my ($given, $family) = (fold($n->{given}), fold($n->{family}));
    if (!length($given // '') && !length($family // '') && $r->{named}) {
        my @w = split ' ', fold($r->{name}) // '';
        ($given, $family) = @w > 1 ? ($w[0], $w[-1]) : (@w ? ($w[0], '') : ('', ''));
    }
    return ($given // '', $family // '');
}
sub _initial ($given) { return $given =~ /^(\p{L})$/ ? $1 : undef }     # one letter: an initial (the dot is gone with fold)

# may two cards' names belong to one person: one card has no name; the names are the same once case, accents, punctuation
# and the order of the words are set aside ("Kelly Kristine" / "Kristine Kelly"); or the last names agree (the same, or one
# card has none) and the first names are one name written two ways -- the same, one missing, an initial against the name it
# starts ("A." / "Aaron"), a shorter spelling that begins the longer ("Chris" / "Christopher"), a short form of the table
# ("Bill" / "William"). Different last names, or two first names under one last name ("Dad Example" / "Mom Example"), say
# two people -- whatever else the cards share.
# a card's own name, folded: its FN, else its N's parts -- never the email address or the number a nameless card is shown by
sub _own_name ($r) {
    my $c = $r->{card} or return fold($r->{named} ? $r->{name} : '') // '';
    my $fn = fold(eval { $c->fn } // '') // '';
    return $fn if length $fn;
    my $n = eval { $c->n } // {};
    return fold(join ' ', grep { defined && length } @$n{qw(given additional family)}) // '';
}
sub names_agree ($x, $y) {
    my ($fx, $fy) = map { _own_name($_) } $x, $y;
    return 1 unless length $fx && length $fy;      # a card without a name of its own
    return 1 if $fx eq $fy || join(' ', sort split ' ', $fx) eq join(' ', sort split ' ', $fy);
    # one name is the other with a middle name or an initial more ("José Bronté" / "José Q. Bronté"): the first and the last
    # words the same, every word of the shorter in the longer in order -- two words at least
    {
        my ($s, $l) = map { [ split ' ', $_ ] } sort { length $a <=> length $b } $fx, $fy;
        if (@$s >= 2 && @$l > @$s && $s->[0] eq $l->[0] && $s->[-1] eq $l->[-1]) {
            my $i = 0; for my $w (@$l) { $i++ if $i < @$s && $w eq $s->[$i] }
            return 1 if $i == @$s;
        }
    }
    my ($gx, $famx) = names($x);
    my ($gy, $famy) = names($y);
    return 0 if length $famx && length $famy && $famx ne $famy;
    return 1 if !length $gx || !length $gy || $gx eq $gy;
    return 1 if (defined _initial($gx) && substr($gy, 0, 1) eq $gx) || (defined _initial($gy) && substr($gx, 0, 1) eq $gy);
    return 1 if length $gx >= 2 && length $gy >= 2 && (index($gx, $gy) == 0 || index($gy, $gx) == 0);
    return 1 if same_root($gx, $gy);
    return 0;
}
# the card to keep of two: the one updated most recently -- the later REV (a vCard 3.0 stamp 2020-01-01T00:00:00Z and a 4.0
# stamp 20200101T000000Z compared by their digits; a card without one counts as the older), the same REV: the card with more
# lines (it has more to lose), then the lower UID so the choice is steady
sub _rev_key ($r) { my $v = eval { $r->{card}->rev } // ''; $v =~ s/\D//g; return $v }
sub _size ($r) { my $p = eval { $r->{card}->props }; return ref $p eq 'ARRAY' ? scalar @$p : 0 }
sub keep_first ($x, $y) { return sort { _rev_key($b) cmp _rev_key($a) || _size($b) <=> _size($a) || $a->{uid} cmp $b->{uid} } $x, $y }
# is this pair sure by today's rule: an email address on both cards and names that agree (a run of Merge all checks every pair
# again before it merges it, so a plan made by an older, looser rule never fuses two people)
sub sure_pair ($x, $y) {
    return 0 if $x->{not_dup}{ $y->{uid} } || $y->{not_dup}{ $x->{uid} };
    my %em = map { normal_email($_->{value}) => 1 } grep { length $_->{value} } @{ $x->{emails} // [] };
    return 0 unless grep { $em{ normal_email($_->{value}) } } grep { length $_->{value} } @{ $y->{emails} // [] };
    return names_agree($x, $y);
}

# ---- the rules -------------------------------------------------------------------------------------------------------------
# each rule: ($x, $y) -> a reason { why, confidence } or nothing. The one-key rules are indexed (one bucket per key: emails,
# phones, names, email names, family+birthday, org+given); the initial and the short form are compared pairwise within the
# bucket of the folded family name. Only the email rule makes a pair sure, and only when the names agree (names_agree).
use constant CROWD => 8;      # more cards than this under one key: the key is not evidence (above)
use constant BLOCK => 200;    # the last-name bucket compared pair by pair: at most this many cards
my %CONF = (email => 1, email_differ => 0.8, phone => 0.9, phone_differ => 0.6, name => 0.9, folded => 0.8, swapped => 0.7, nickname => 0.7, initial => 0.6, local_phone => 0.6, email_name => 0.5, family_bday => 0.7, org_given => 0.5);
my $DIFFER = ', though the names differ';     # a shared key under two names: two people share a line or a mailbox as often as one has two cards

# pairs(\@rows, tiers => ['sure', 'likely']) -> the pairs of those tiers, in a steady order (the kept card's sort key, then the
# other's). Every rule runs whatever is asked for, so a pair the sure rule finds is sure even when only `likely` is wanted
# (and then left out), and its `why` carries every reason that applies.
sub pairs ($rows, %o) {
    my %want = map { $_ => 1 } @{ $o{tiers} // [ 'sure', 'likely' ] };
    my (%by, %pair);
    my $add = sub ($x, $y, $rule, $why) {
        return if $x->{uid} eq $y->{uid};
        # a pair someone said is not one person: either card naming the other is enough (one write may have failed)
        return if $x->{not_dup}{ $y->{uid} } || $y->{not_dup}{ $x->{uid} };
        my ($keep, $drop) = keep_first($x, $y);
        my $p = $pair{"$keep->{uid}\0$drop->{uid}"} //= { a => $keep, b => $drop, why => [], seen => {}, confidence => 0, tier => 'likely' };
        return if $p->{seen}{$why}++;
        push @{ $p->{why} }, $why;
        $p->{confidence} = $CONF{$rule} if $CONF{$rule} > $p->{confidence};
        $p->{tier} = 'sure' if $rule eq 'email';     # the email rule is told apart from email_differ by names_agree below
    };
    my %key;    # per rule: key -> [ rows ]
    for my $r (@$rows) {
        my ($given, $family) = names($r);
        $key{$r->{uid}} = { given => $given, family => $family };
        for my $e (grep { length $_->{value} } @{ $r->{emails} // [] }) {
            my $em = normal_email($e->{value});
            push @{ $by{email}{$em} }, $r;
            my ($local, $domain) = $em =~ /^([^@]+)@(.+)$/ or next;
            push @{ $by{email_name}{$local} }, $r if length $local >= 4 && !$ROLE{$local};
        }
        for my $t (@{ $r->{tels} // [] }) {
            my $d = normal_phone($t->{value});
            next unless length $d >= 7;
            push @{ $by{phone}{$d} }, $r;
            push @{ $by{local_phone}{ substr($d, -7) } }, $r;
        }
        if ($r->{named}) {
            my $n = Hearth::Contacts::VCard::normal_name($r->{name});
            push @{ $by{name}{$n} }, $r if length $n >= 2;
            my $f = fold($r->{name});
            if (defined $f && length $f >= 2) {
                push @{ $by{folded}{$f} }, $r;
                push @{ $by{swapped}{ join ' ', sort split ' ', $f } }, $r if $f =~ / /;
            }
        }
        if (length $family) {
            push @{ $by{family}{$family} }, $r;
            my ($md) = ($r->{bday} // '') =~ /^(?:\d{4}|-)-(\d\d-\d\d)$/;
            push @{ $by{family_bday}{"$family $md"} }, $r if defined $md;
        }
        my $org = fold($r->{org});
        push @{ $by{org_given}{"$org\0$given"} }, $r if length($org // '') && length $given && !_initial($given);
    }
    my $each = sub ($rule, $code) {
        for my $k (sort keys %{ $by{$rule} // {} }) {
            my %seen; my @g = grep { !$seen{ $_->{uid} }++ } @{ $by{$rule}{$k} };
            next if @g < 2;
            if (@g > ($rule eq 'family' ? BLOCK : CROWD)) { $o{stats}{crowded}{$rule}++ if ref $o{stats} eq 'HASH'; next }
            for my $i (0 .. $#g) { for my $j ($i + 1 .. $#g) { $code->($g[$i], $g[$j], $k) } }
        }
    };
    {
        $each->(name  => sub ($x, $y, $k) { $add->($x, $y, name => 'the same name') });
        $each->(email => sub ($x, $y, $k) { names_agree($x, $y) ? $add->($x, $y, email => "the same email address, $k") : $add->($x, $y, email_differ => "the same email address, $k$DIFFER") });
        $each->(phone => sub ($x, $y, $k) {
            # written the same way on both cards: "the same phone number"; else the dashes, spaces or a country code differ
            my %raw = map { ($_->{value} =~ s/\D//gr) => 1 } grep { normal_phone($_->{value}) eq $k } @{ $x->{tels} };
            my $alike = grep { $raw{ $_->{value} =~ s/\D//gr } } grep { normal_phone($_->{value}) eq $k } @{ $y->{tels} };
            my $why = $alike ? 'the same phone number' : 'the same phone number once the punctuation and a country code are set aside';
            names_agree($x, $y) ? $add->($x, $y, phone => $why) : $add->($x, $y, phone_differ => $why . $DIFFER);
        });
    }
    {
        my $same_name = sub ($x, $y) { my ($a, $b) = map { Hearth::Contacts::VCard::normal_name($_->{name}) } $x, $y; return length $a >= 2 && $a eq $b };
        $each->(folded  => sub ($x, $y, $k) { $add->($x, $y, folded => 'the same name once accents and punctuation are set aside') unless $same_name->($x, $y) });
        $each->(swapped => sub ($x, $y, $k) { $add->($x, $y, swapped => 'the same words of the name in another order') unless $same_name->($x, $y) || fold($x->{name}) eq fold($y->{name}) });
        $each->(family  => sub ($x, $y, $k) {
            my ($gx, $gy) = map { $key{ $_->{uid} }{given} } $x, $y;
            return unless length $gx && length $gy && $gx ne $gy;
            my ($ix, $iy) = (_initial($gx), _initial($gy));
            if (defined $ix && !defined $iy && substr($gy, 0, 1) eq $ix) { return $add->($x, $y, initial => "the initial $x->{name} could stand for " . ucfirst($gy) . ', with the same last name') }
            if (defined $iy && !defined $ix && substr($gx, 0, 1) eq $iy) { return $add->($x, $y, initial => "the initial $y->{name} could stand for " . ucfirst($gx) . ', with the same last name') }
            return $add->($x, $y, nickname => nickname_sentence($gx, $gy) . ', with the same last name') if !defined $ix && !defined $iy && same_root($gx, $gy);
        });
        $each->(local_phone => sub ($x, $y, $k) {
            my @dx = map { normal_phone($_->{value}) } @{ $x->{tels} }; my @dy = map { normal_phone($_->{value}) } @{ $y->{tels} };
            return if grep { my $d = $_; grep { $_ eq $d } @dy } @dx;                                 # the same number in full: the sure rule has it
            return unless grep { length == 7 } @dx, @dy;                                                # one of them is a local number
            $add->($x, $y, local_phone => 'the same phone number without the area code');
        });
        $each->(email_name => sub ($x, $y, $k) {
            my %ex = map { normal_email($_->{value}) => 1 } @{ $x->{emails} };
            return if grep { $ex{ normal_email($_->{value}) } } @{ $y->{emails} };                     # an address in common: the sure rule has it
            $add->($x, $y, email_name => "the same email name, $k\@, at different domains");
        });
        $each->(family_bday => sub ($x, $y, $k) { $add->($x, $y, family_bday => 'the same last name and the same birthday') });
        $each->(org_given => sub ($x, $y, $k) {
            return if $key{ $x->{uid} }{family} eq $key{ $y->{uid} }{family} && length $key{ $x->{uid} }{family};    # the same full name: another rule says so
            $add->($x, $y, org_given => 'the same first name at the same company, ' . ($x->{org} // $y->{org}));
        });
    }
    my @out = sort { $a->{a}{sort} cmp $b->{a}{sort} || $a->{b}{sort} cmp $b->{b}{sort} || $a->{b}{uid} cmp $b->{b}{uid} } values %pair;
    for my $p (@out) { delete $p->{seen}; $p->{confidence} += 0 }
    return grep { $want{ $_->{tier} } } @out;
}

1;
