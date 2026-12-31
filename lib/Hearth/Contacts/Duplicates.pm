package Hearth::Contacts::Duplicates;
use v5.36;
use utf8;
use Unicode::Normalize ();
use Hearth::Contacts::VCard qw(normal_phone normal_email);

# Which cards of an address book may be one person, by rules -- the engine behind Merge & fix (Hearth::Contacts::App)
# and the API's contacts-duplicates. Pure: rows in, pairs out, no I/O. Every pair is { a, b, tier, why, confidence }:
# `a` the card to keep (the older by REV, as the page has always done; a card without a REV counts as older), `b` the
# one to fold into it, `tier` sure or likely, `why` a list of short sentences a person understands, `confidence` the
# strongest rule's number (0 to 1). The `ai` tier is not made here: Hearth::Contacts::AI asks the model and the app
# checks its answer against these rows.
#
#   sure    the page's rule since the first day: the same email address, the same phone number (its last ten digits:
#           a country code or a trunk prefix in front is tolerated), or exactly the same name (case and punctuation aside)
#   likely  the rules below, each with its sentence:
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

# ---- the rules -------------------------------------------------------------------------------------------------------------
# each rule: ($x, $y) -> a reason { why, confidence } or nothing. The sure rules are indexed (one bucket per key, as the
# page did); the likely ones are indexed too where a key exists (names, phones, email names, family+birthday, org+given) and
# compared pairwise where not (the initial, the short form: within the bucket of the folded family name).
use constant CROWD => 8;      # more cards than this under one key: the key is not evidence (above)
use constant BLOCK => 200;    # the last-name bucket compared pair by pair: at most this many cards
my %CONF = (email => 1, phone => 1, name => 0.9, folded => 0.8, swapped => 0.7, nickname => 0.7, initial => 0.6, local_phone => 0.6, email_name => 0.5, family_bday => 0.7, org_given => 0.5);

# pairs(\@rows, tiers => ['sure', 'likely']) -> the pairs of those tiers, in a steady order (the kept card's sort key, then the
# other's). Every rule runs whatever is asked for, so a pair the sure rules find is sure even when only `likely` is wanted
# (and then left out), and its `why` carries every reason that applies.
sub pairs ($rows, %o) {
    my %want = map { $_ => 1 } @{ $o{tiers} // [ 'sure', 'likely' ] };
    my (%by, %pair);
    my $add = sub ($x, $y, $rule, $why) {
        return if $x->{uid} eq $y->{uid};
        # a pair someone said is not one person: either card naming the other is enough (one write may have failed)
        return if $x->{not_dup}{ $y->{uid} } || $y->{not_dup}{ $x->{uid} };
        my ($keep, $drop) = sort { (eval { $a->{card}->rev } // '') cmp (eval { $b->{card}->rev } // '') || $a->{uid} cmp $b->{uid} } $x, $y;
        my $p = $pair{"$keep->{uid}\0$drop->{uid}"} //= { a => $keep, b => $drop, why => [], seen => {}, confidence => 0, tier => 'likely' };
        return if $p->{seen}{$why}++;
        push @{ $p->{why} }, $why;
        $p->{confidence} = $CONF{$rule} if $CONF{$rule} > $p->{confidence};
        $p->{tier} = 'sure' if $rule =~ /^(?:email|phone|name)$/;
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
        $each->(email => sub ($x, $y, $k) { $add->($x, $y, email => "the same email address, $k") });
        $each->(phone => sub ($x, $y, $k) {
            # written the same way on both cards: "the same phone number"; else the dashes, spaces or a country code differ
            my %raw = map { ($_->{value} =~ s/\D//gr) => 1 } grep { normal_phone($_->{value}) eq $k } @{ $x->{tels} };
            my $alike = grep { $raw{ $_->{value} =~ s/\D//gr } } grep { normal_phone($_->{value}) eq $k } @{ $y->{tels} };
            $add->($x, $y, phone => $alike ? 'the same phone number' : 'the same phone number once the punctuation and a country code are set aside');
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
