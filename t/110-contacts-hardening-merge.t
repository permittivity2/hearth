# Fable review 3 (tracker open/2026-12-31_infra_fable-reviews/fable-3-contacts-safety.md), the merge half:
#   F2  the sure tier -- the one Merge all merges -- never holds two people: a household landline, two John Smiths, Mom and Dad
#       at the family's address are likely; only one email address under names that agree is sure; a run of Merge all checks
#       every pair again before it merges it (a plan queued by the old rule)
#   F3  a merge never rewrites the kept card's lines: itemN groups, X-ABLabel, TYPE=IPHONE, TYPE=INTERNET, LABEL= stay byte
#       for byte; the other card's lines come over as new lines, a colliding group renamed
#   F4  everything else of the other card comes over (X-ANDROID-CUSTOM, X-ABDATE, X-ABRELATEDNAMES, IMPP, GEO, ...); a single
#       field keeps the kept card's value; the card updated most recently is the one kept (a tie: the card with more lines)
use v5.36;
use utf8;
use Test::More;
use FindBin ();
binmode(Test::More->builder->$_, ':encoding(UTF-8)') for qw(output failure_output todo_output);
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/lib";
use Hearth::Contacts::VCard ();
use Hearth::Contacts::Rows ();
use Hearth::Contacts::Duplicates ();
use Hearth::Contacts::Merge ();

sub vcf (@lines) { return join '', map { "$_\r\n" } 'BEGIN:VCARD', 'VERSION:3.0', @lines, 'END:VCARD' }
sub row ($uid, @lines) {
    my $c = Hearth::Contacts::VCard->parse(vcf("UID:$uid", @lines));
    return Hearth::Contacts::Rows::row({ card => $c, uid => $uid, href => "/ann%40home.test/contacts/$uid.vcf", file => "$uid.vcf", etag => '"e"', book => { slug => 'contacts', name => 'Contacts' } });
}
sub pairs_of (@rows) { return map { [ $_->{a}{uid}, $_->{b}{uid}, $_->{tier}, join('; ', @{ $_->{why} }) ] } Hearth::Contacts::Duplicates::pairs(\@rows) }
sub tiers (@rows) { return join ',', map { $_->{tier} } Hearth::Contacts::Duplicates::pairs(\@rows) }

# ================================================================================================================
# F2: the sure tier
# ================================================================================================================
# PoC A as the review ran it: the household landline, two colleagues of one name
is_deeply [ pairs_of(row('dad', 'FN:Dad Example', 'N:Example;Dad;;;', 'TEL;TYPE=HOME:+1 816 555 0100', 'REV:2020-01-01T00:00:00Z'),
                     row('mom', 'FN:Mom Example', 'N:Example;Mom;;;', 'TEL:(816) 555-0100', 'REV:2021-01-01T00:00:00Z')) ],
    [ [ 'mom', 'dad', 'likely', 'the same phone number once the punctuation and a country code are set aside, though the names differ' ] ],
    'Mom and Dad on one landline: likely, "though the names differ" -- before: sure, fused by Merge all';
is_deeply [ pairs_of(row('js1', 'FN:John Smith', 'ORG:Acme'), row('js2', 'FN:John Smith', 'ORG:Globex')) ], [ [ 'js1', 'js2', 'likely', 'the same name' ] ],
    'two John Smiths at two companies: likely -- before: sure';
is tiers(row('g1', 'FN:Grandma Lee', 'TEL:555 0100 200'), row('g2', 'FN:Grandpa Lee', 'TEL:555 0100 200')), 'likely', 'Grandma and Grandpa with one number: likely';
is tiers(row('f1', 'FN:Dad Example', 'EMAIL:family@example.com'), row('f2', 'FN:Mom Example', 'EMAIL:Family@Example.com')), 'likely', 'Mom and Dad at the family\'s address: likely (a shared mailbox)';
like((pairs_of(row('f1', 'FN:Dad Example', 'EMAIL:family@example.com'), row('f2', 'FN:Mom Example', 'EMAIL:family@example.com')))[0][3], qr/^the same email address, family\@example\.com, though the names differ$/, 'and said so');
is tiers(row('s1', 'FN:Ann Smith', 'EMAIL:a@example.com'), row('s2', 'FN:Ann Jones', 'EMAIL:a@example.com')), 'likely', 'one address, two last names: likely';
# what stays sure: one address under names that agree
is tiers(row('e1', 'FN:Ann Other', 'EMAIL:ann@example.com'), row('e2', 'FN:ann other.', 'EMAIL:ANN@example.com')), 'sure', 'the same name, case and punctuation aside';
is tiers(row('e3', 'FN:Ann Other', 'EMAIL:ann@example.com'), row('e4', 'EMAIL:ann@example.com', 'TEL:+1 555 0100')), 'sure', 'one card without a name';
is tiers(row('e5', 'FN:José Bronté', 'EMAIL:jb@example.com'), row('e6', 'FN:José Q. Bronté', 'EMAIL:jb@example.com')), 'sure', 'a middle initial more';
is tiers(row('e7', 'FN:A. Becker', 'EMAIL:ab@example.com'), row('e8', 'FN:Aaron Becker', 'N:Becker;Aaron;;;', 'EMAIL:ab@example.com')), 'sure', 'an initial';
is tiers(row('e9', 'FN:Bill Jones', 'EMAIL:wj@example.com'), row('e10', 'FN:William Jones', 'EMAIL:wj@example.com')), 'sure', 'a short form of the table';
is tiers(row('e11', 'FN:Chris Lane', 'EMAIL:cl@example.com'), row('e12', 'FN:Christopher Lane', 'EMAIL:cl@example.com')), 'sure', 'a shorter spelling that begins the longer';
is tiers(row('e13', 'FN:Kelly Kristine', 'EMAIL:kk@example.com'), row('e14', 'FN:Kristine Kelly', 'EMAIL:kk@example.com')), 'sure', 'the words in another order';
is tiers(row('e15', 'FN:John Smith', 'EMAIL:js@example.com'), row('e16', 'FN:John Smith Jr', 'EMAIL:js@example.com')), 'likely', 'father and son on one address (a word more at the end): likely';
# a shared phone AND a shared name: still not sure (two people of one name at one office)
is tiers(row('p1', 'FN:Sam Hill', 'TEL:+1 555 0100 200'), row('p2', 'FN:Sam Hill', 'TEL:555 0100 200')), 'likely', 'the same name and the same number, no email: likely';
# the same UID twice (one contact copied into two books) is not a pair at all
is scalar(Hearth::Contacts::Duplicates::pairs([ row('same', 'FN:One', 'EMAIL:o@example.com'), row('same', 'FN:One', 'EMAIL:o@example.com') ])), 0, 'the same UID: not paired (one contact)';
# the crowded key still pairs nothing
is scalar(Hearth::Contacts::Duplicates::pairs([ map { row("c$_", "FN:Pat Example", 'EMAIL:team@example.com') } 1 .. 9 ])), 0, 'nine cards of one name on one address: crowded, nothing';
# sure_pair, the check Merge all makes again
ok Hearth::Contacts::Duplicates::sure_pair(row('x1', 'FN:Ann Other', 'EMAIL:ann@example.com'), row('x2', 'FN:A. Other', 'EMAIL:ann@example.com')), 'sure_pair: yes';
ok !Hearth::Contacts::Duplicates::sure_pair(row('x1', 'FN:Dad Example', 'TEL:555 0100 200'), row('x2', 'FN:Mom Example', 'TEL:555 0100 200')), 'sure_pair: a phone is not';
ok !Hearth::Contacts::Duplicates::sure_pair(row('x1', 'FN:Ann Other', 'EMAIL:ann@example.com', 'X-HEARTH-NOT-DUP:x2'), row('x2', 'FN:Ann Other', 'EMAIL:ann@example.com')), 'sure_pair: marked not duplicates';

# a Merge all run of the sure tier with a plan an older hearthd made (the household pair was sure then): checked again, skipped
{
    package PlanDAV;
    use v5.36;
    sub new ($c) { bless { puts => [], dels => [] }, $c }
    sub put ($s, $e, $h, $v, %o) { push @{ $s->{puts} }, $h; return { status => 204, etag => '"n"' } }
    sub delete ($s, $e, $h, %o) { push @{ $s->{dels} }, $h; return { status => 204 } }
}
{
    my $dav = PlanDAV->new;
    my @rows = (row('dad', 'FN:Dad Example', 'TEL:+1 816 555 0100'), row('mom', 'FN:Mom Example', 'TEL:+1 816 555 0100'));
    my $plan = [ { keep => 'dad', drop => 'mom', keep_name => 'Dad Example', drop_name => 'Mom Example', why => 'the same phone number' } ];
    my $m = Hearth::Contacts::Merge->new(dav => $dav, email => 'ann@home.test', books => { live => [ { slug => 'contacts', href => '/ann%40home.test/contacts/' } ], trash => { slug => 'trash', href => '/ann%40home.test/trash/' } });
    my $st = $m->run(plan => $plan, rows => \@rows, tier => 'sure');
    is_deeply [ @$st{qw(merged skipped)} ], [ 0, 1 ], 'a queued sure plan of the old rule: the household pair is skipped';
    like $st->{reasons}[0], qr/^Mom Example into Dad Example: not merged: the two cards no longer share an email address under names that agree$/, 'said why';
    is_deeply [ $dav->{puts}, $dav->{dels} ], [ [], [] ], 'nothing written';
    my $st2 = Hearth::Contacts::Merge->new(dav => $dav, email => 'ann@home.test', books => $m->{books})->run(plan => $plan, rows => \@rows, tier => 'likely');
    is $st2->{merged}, 1, 'the likely tier asked for by name merges what the person was shown';
}

# ================================================================================================================
# F3 + F4: absorb keeps the kept card's lines and carries the rest of the other card
# ================================================================================================================
my @keep_lines = (
    'UID:k1', 'FN:Dad Example', 'N:Example;Dad;;;',
    'item1.TEL;type=pref:+1 816 555 0100', 'item1.X-ABLabel:Landline',
    'TEL;type=IPHONE;type=CELL:+1 816 555 0199',
    'item2.EMAIL;type=INTERNET;type=pref:dad@example.com', 'item2.X-ABLabel:_$!<Other>!$_',
    'item3.URL;type=pref:https://dad.example', 'item3.X-ABLabel:Blog',
    'ADR;type=HOME;type=pref;LABEL="1 Main St\nTown":;;1 Main St;Town;MO;64000;USA',
    'item4.X-ABDATE;type=pref:1990-06-01', 'item4.X-ABLabel:_$!<Anniversary>!$_',
    'ORG:Dad Co', 'BDAY:1960-01-01', 'NOTE:Likes golf',
    'REV:2022-01-01T00:00:00Z',
);
my @drop_lines = (
    'UID:d1', 'FN:Dad E.', 'N:Example;Dad;;;',
    'EMAIL;TYPE=HOME:dad@home.example', 'EMAIL;type=INTERNET:DAD@example.com',
    'item1.TEL;type=WORK:+1 816 555 0177', 'item1.X-ABLabel:Office',
    'item2.EMAIL;type=INTERNET:dad.work@example.com', 'item2.X-ABLabel:Work',
    'X-ANDROID-CUSTOM:vnd.android.cursor.item/contact_event;1962-03-04;3;;;;;;;;;;;;;',
    'item7.X-ABRELATEDNAMES;type=pref:Mom Example', 'item7.X-ABLabel:_$!<Spouse>!$_',
    'IMPP;X-SERVICE-TYPE=Skype:skype:dad.example', 'GEO:39.0;-94.5', 'ROLE:Retired',
    'ORG:Other Co', 'TITLE:Chairman', 'BDAY:1961-02-02', 'NOTE:Allergic to peanuts',
    'PHOTO;ENCODING=b;TYPE=JPEG:/9j/4AAQSkZJRg==', 'CATEGORIES:Family',
    'X-HEARTH-NOT-DUP:someone', 'REV:2020-01-01T00:00:00Z', 'PRODID:-//Other//EN',
);
{
    my $keep = Hearth::Contacts::VCard->parse(vcf(@keep_lines));
    my $drop = Hearth::Contacts::VCard->parse(vcf(@drop_lines));
    my $before = $keep->to_string;
    $keep->absorb($drop);
    my $after = $keep->to_string;
    # every line the kept card had is still there, as it was (NOTE aside: the notes are joined)
    my %after = map { $_ => 1 } split /\r\n/, Hearth::Contacts::VCard->parse($after)->to_string =~ s/\r\n[ \t]//gr;
    for my $l (grep { !/^NOTE:/ } @keep_lines) { ok $after{$l}, "kept as it was: $l" }
    my ($old_part) = $before =~ /\A(.*?)NOTE:/s;
    is substr($after, 0, length $old_part), $old_part, 'the kept card\'s lines before its note are byte for byte the same, in the same order';
    # carried, as new lines
    like $after, qr/\r\nEMAIL;TYPE=HOME:dad\@home\.example\r\n/, 'a new email, with its own TYPE';
    unlike $after, qr/DAD\@example\.com/, 'an email the kept card has (another case) is not added twice';
    like $after, qr/\r\nitem5\.TEL;type=WORK:\+1 816 555 0177\r\nitem5\.X-ABLabel:Office\r\n/, 'item1 of the other card collides: renamed to a free item5 with its label';
    like $after, qr/\r\nitem6\.EMAIL;type=INTERNET:dad\.work\@example\.com\r\nitem6\.X-ABLabel:Work\r\n/, 'item2 too, item6';
    like $after, qr/\r\nitem7\.X-ABRELATEDNAMES;type=pref:Mom Example\r\nitem7\.X-ABLabel:_\$!<Spouse>!\$_\r\n/, 'a group name the kept card does not use: as it came';
    like $after =~ s/\r\n[ \t]//gr, qr/\r\nX-ANDROID-CUSTOM:vnd\.android\.cursor\.item\/contact_event;1962-03-04;3;;;;;;;;;;;;;\r\n/, 'the Android anniversary carried (before: dropped)';
    like $after, qr/\r\nIMPP;X-SERVICE-TYPE=Skype:skype:dad\.example\r\n/, 'IMPP carried';
    like $after, qr/\r\nGEO:39\.0;-94\.5\r\n/, 'GEO carried'; like $after, qr/\r\nROLE:Retired\r\n/, 'ROLE (the kept card has none) carried'; like $after, qr/\r\nTITLE:Chairman\r\n/, 'TITLE (none on the kept card) carried';
    like $after, qr/\r\nPHOTO;ENCODING=b;TYPE=JPEG:\/9j\/4AAQSkZJRg==\r\n/, 'a photo the kept card lacks carried';
    unlike $after, qr/Other Co|1961-02-02/, 'a single field the kept card has (company, birthday) keeps the kept card\'s value';
    is scalar(() = $after =~ /\nFN:/g), 1, 'one FN'; is scalar(() = $after =~ /\nN:/g), 1, 'one N';
    like $after, qr/\r\nNOTE:Likes golf\\nAllergic to peanuts\r\n/, 'the notes joined with a line break';
    like $after, qr/\r\nCATEGORIES:Family\r\n/, 'the labels joined';
    unlike $after, qr/UID:d1|X-HEARTH-NOT-DUP|PRODID|REV:2020/, 'the other card\'s own lines (UID, REV, PRODID) and Hearth\'s memory are not carried';
    # absorbing again adds nothing (a re-run of a merge stopped after its first write)
    my $again = Hearth::Contacts::VCard->parse($after); $again->absorb($drop);
    is $again->to_string, $after, 'absorbing the same card twice changes nothing';
    # a photo of ours that reads as no picture gives way
    my $k2 = Hearth::Contacts::VCard->parse(vcf('UID:k2', 'FN:A', 'PHOTO;VALUE=uri:'));
    $k2->absorb(Hearth::Contacts::VCard->parse(vcf('UID:d2', 'FN:A', 'PHOTO;ENCODING=b;TYPE=JPEG:/9j/4AAQSkZJRg==')));
    is scalar(() = $k2->to_string =~ /PHOTO/g), 1, 'an empty photo line gives way to the other\'s picture';
}

# ================================================================================================================
# F4: which card is kept
# ================================================================================================================
{
    my ($k, $d) = Hearth::Contacts::Duplicates::keep_first(row('old', 'FN:Ann Other', 'TITLE:Intern', 'REV:2019-01-01T00:00:00Z'), row('new', 'FN:Ann Other', 'TITLE:Director', 'REV:20240101T000000Z'));
    is $k->{uid}, 'new', 'the later REV is kept (a 3.0 and a 4.0 stamp compared by their digits) -- before: the older card won';
    ($k) = Hearth::Contacts::Duplicates::keep_first(row('norev', 'FN:Ann Other'), row('rev', 'FN:Ann Other', 'REV:2001-01-01T00:00:00Z'));
    is $k->{uid}, 'rev', 'a card without a REV counts as the older';
    ($k) = Hearth::Contacts::Duplicates::keep_first(row('a', 'FN:Ann Other'), row('b', 'FN:Ann Other', 'TEL:1', 'EMAIL:x@y.z'));
    is $k->{uid}, 'b', 'the same REV: the card with more lines';
    ($k) = Hearth::Contacts::Duplicates::keep_first(row('b', 'FN:Ann Other'), row('a', 'FN:Ann Other'));
    is $k->{uid}, 'a', 'then the lower UID, so the choice is steady';
    my ($p) = Hearth::Contacts::Duplicates::pairs([ row('old', 'FN:Ann Other', 'EMAIL:ann@example.com', 'REV:2019-01-01T00:00:00Z'), row('new', 'FN:Ann Other', 'EMAIL:ann@example.com', 'REV:2024-01-01T00:00:00Z') ]);
    is_deeply [ $p->{a}{uid}, $p->{b}{uid}, $p->{tier} ], [ 'new', 'old', 'sure' ], 'the pair proposes the newer card to keep';
}

done_testing;
