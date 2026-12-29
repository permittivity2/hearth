package Hearth::Calendar::Replies;
use v5.36;
use Hearth::Calendar::Invite ();
use Hearth::Calendar::DAV ();
use Hearth::Calendar::ICal ();
use Encode ();
use Hearth::Util qw(errmsg);

# The reply runner: a guest's answer by mail -- Accept / Maybe / Decline in Gmail, Outlook, Apple Mail, Thunderbird, sent as an
# iTIP REPLY (RFC 5546) to the organizer's address -- set on the organizer's event (docs/calendar.md "Guests and invitations").
# `hearth calendar invite-replies` builds one of these and calls run(); hearth-calendar-propose.service runs it every minute on
# every calendar node, and a PostgreSQL advisory lock lets one node of a pool work at a time.
#
# One run, per organizer with an event that has guests and has not ended a week ago (calendar.invites):
#   1. the INBOX opened read-only, as the organizer (Hearth::Calendar::Post: IMAP with a two-minute token of hearth-calendar);
#   2. the messages after the cursor (calendar.reply_cursor; the last 200 the first time, or after the mailbox was rebuilt --
#      UIDVALIDITY changed), at most `per_account` a run: a message that is multipart or text/calendar and under 1 MB is read
#      (BODY.PEEK: nothing is marked read), every other one only counted;
#   3. each text/calendar part with METHOD:REPLY: the event is found by its UID in calendar.invites (an answer for a UID this
#      suite never sent changes nothing), each guest in it whose address is the message's From gets the PARTSTAT it says --
#      a PUT with If-Match over CalDAV as the organizer (once more when someone wrote in between); an answer for one
#      occurrence (RECURRENCE-ID) goes to that occurrence when it has its own VEVENT. Nothing else of the event changes.
#   4. the cursor moves past what was looked at.
# Nothing of a message is kept or logged: counts only.
#
#   my $r = Hearth::Calendar::Replies->new(store => $invites, post => $post, dav => $dav, log => sub (@l) { ... })->run;
#   -> { organizers => N, messages => N, replies => N, applied => N, failed => N }

use constant FIRST_LOOK   => 200;
use constant PER_ACCOUNT  => 200;
use constant MAX_BYTES    => 1024 * 1024;

sub new ($class, %o) { return bless { per_account => PER_ACCOUNT, log => sub (@) { }, %o }, $class }
sub log ($self, @l) { $self->{log}->(@l) }

sub run ($self) {
    my %r = (organizers => 0, messages => 0, replies => 0, applied => 0, failed => 0);
    my $store = $self->{store};
    my $list = $store->open_organizers(days => 7);
    for my $acct (@$list) {
        $r{organizers}++;
        my ($imap, $done) = eval { $self->{post}->imap($acct) };
        unless ($imap) { $r{failed}++; $self->log('could not open a mailbox for replies: ' . errmsg($@)); next }
        my $ok = eval { $self->_account($acct, $imap, \%r); 1 };
        my $err = $@;
        $done->();
        unless ($ok) { $r{failed}++; $self->log('reading replies failed: ' . errmsg($err)) }
    }
    return \%r;
}

sub _account ($self, $acct, $imap, $r) {
    my $st = $imap->status('INBOX');
    my $cur = $self->{store}->cursor($acct->{account_id});
    my $next = $st->{uidnext} // 1;
    my $from = ($cur && ($cur->{uidvalidity} // -1) == ($st->{uidvalidity} // -2)) ? $cur->{last_uid} + 1 : ($next > FIRST_LOOK ? $next - FIRST_LOOK : 1);
    my $last = $from - 1;
    if ($from < $next) {
        $imap->open('INBOX');
        my $uids = $imap->uids_from($from, limit => $self->{per_account});
        if (@$uids) {
            my %sum = map { $_->{uid} => $_ } $imap->summaries(@$uids);
            for my $uid (@$uids) {
                $r->{messages}++;
                $last = $uid if $uid > $last;
                my $s = $sum{$uid} or next;
                next unless ($s->{content_type} // '') =~ m{^\s*(?:multipart/|text/calendar|application/ics)}i && ($s->{size} // 0) <= MAX_BYTES;
                my $raw = eval { $imap->message($uid) } // next;
                for my $reply (replies_in($raw)) {
                    $r->{replies}++;
                    my $n = eval { $self->apply($acct, $reply) };
                    if (!defined $n) { $r->{failed}++; $self->log('an answer could not be applied: ' . errmsg($@)) }
                    else { $r->{applied} += $n }
                }
            }
        }
    }
    $self->{store}->set_cursor($acct->{account_id}, $st->{uidvalidity} // 0, $last < 0 ? 0 : $last);
    return 1;
}

# the iTIP REPLYs a message carries: ({ itip..., from => the From address }, ...) -- every text/calendar (or application/ics) part
sub replies_in ($raw) {
    require Email::MIME; require Hearth::Mail::Client;
    my $mime = eval { Email::MIME->new($raw) } or return ();
    my ($from) = Hearth::Mail::Client::addresses_of(scalar $mime->header('From') // '');
    return () unless $from;
    my @out;
    $mime->walk_parts(sub ($part) {
        return if $part->subparts;
        my $ct = lc($part->content_type // '');
        return unless $ct =~ m{^\s*(?:text/calendar|application/ics)};
        my $body = eval { $part->body } // return;
        my $text = eval { Encode::decode('UTF-8', $body) } // $body;
        my $it = Hearth::Calendar::Invite::parse_itip($text) or return;
        return unless $it->{method} eq 'REPLY';
        push @out, { %$it, from => lc $from };
    });
    # one answer per UID and guest: a message with the same REPLY inline and attached counts once
    my %seen;
    return grep { !$seen{ join "\0", $_->{uid}, map { "$_->{email}=$_->{rsvp_status}" } @{ $_->{attendees} } }++ } @out;
}

# one REPLY onto the organizer's event: the number of guests whose answer changed (0: nothing to do), dies on a failure
sub apply ($self, $acct, $reply) {
    my $ev = $self->{store}->event($acct->{account_id}, $reply->{uid}) or return 0;          # not an event this suite sent
    my @answers = grep { $_->{email} eq $reply->{from} && $_->{rsvp_status} =~ /^(?:accepted|declined|tentative)$/ } @{ $reply->{attendees} } or return 0;
    my $dav = $self->{dav};
    my $href = Hearth::Calendar::DAV::user_path($acct->{email}) . Hearth::Calendar::DAV::esc($ev->{cal_slug}) . '/' . Hearth::Calendar::DAV::esc($ev->{file});
    my $rid = $reply->{recurrence_id} ? Hearth::Calendar::ICal::fmt_dt($reply->{recurrence_id}) : undef;
    for my $try (1 .. 2) {
        my $have = $dav->get($acct->{email}, $href) or return 0;          # the event is gone
        # the answers that change something: the guest is on the event (the series, or the occurrence answered) with another answer
        my $v = Hearth::Calendar::ICal::parse_vobject($have->{ics});
        my %now;
        for my $it (grep { $_->{tag} eq 'VEVENT' } @{ $v->{items} }) {
            my $p = Hearth::Calendar::ICal::parse_props($it->{lines});
            next if defined $rid ? ($p->{'RECURRENCE-ID'}[0]{value} // '') ne $rid : $p->{'RECURRENCE-ID'};
            $now{ $_->{email} } = $_->{rsvp_status} for @{ Hearth::Calendar::Invite::attendees_of($p) };
        }
        my @change = grep { exists $now{ $_->{email} } && $now{ $_->{email} } ne $_->{rsvp_status} } @answers or return 0;
        my $text = $have->{ics};
        for my $a (@change) { ($text) = Hearth::Calendar::Invite::set_partstat($text, $a->{email}, $a->{rsvp_status}, (defined $rid ? (rid => $rid) : ())) }
        my $r = $dav->put($acct->{email}, $href, $text, etag => $have->{etag});
        return scalar @change unless $r->{stale};
    }
    die "the event was changed twice while the answer was set\n";
}

1;
