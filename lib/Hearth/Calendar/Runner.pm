package Hearth::Calendar::Runner;
use v5.36;
use Hearth::Calendar::MailExtract qw(event_score sender_address);
use Hearth::Calendar::AI::Consent ();

# The arrival runner: proposals made from mail as it comes in, before anyone clicks (docs/calendar.md, "Mail links").
# `hearth calendar propose-links` -- run every minute by hearth-calendar-propose.timer on every calendar node -- builds one of
# these and calls run(). A pool of calendar nodes shares the database, and the claim is FOR UPDATE SKIP LOCKED, so two
# runners never take the same row. The milter (Hearth::Mail::BlockLink) only records; this is where the AI is asked.
#
# One run:
#   1. rows `running` for more than 10 minutes are freed (a runner that died), or failed at their third attempt;
#   2. accounts that used their day (features.calendar.ai.auto_per_account_per_day, default 50 proposals in 24 hours) are left out;
#   3. up to `limit` links are claimed: no proposal yet, no event made, unexpired, under two days old, and some account on the
#      link has links and "propose automatically" on, under today's arrival notice, with the mail arriving after it was agreed to;
#   4. per link, for the first such account: the gate (Hearth::Calendar::MailExtract::event_score, proceed at >= 2) -- below it the
#      link is `skipped` and nothing leaves the machine; else Hearth::Calendar::AI::propose (kind auto: the consent tag
#      calendar:auto:<sha16>, the mail's From/Date/Subject and excerpt) and the answer is stored with the zone and the account
#      it was made for. A failure frees the row for the next minute, `failed` at the third; a refused budget frees it without
#      counting the attempt and ends the run (the AI service's own per-client budget is what refuses).
# Nothing about a message is logged: counts and the gate's reasons only.
#
#   my $r = Hearth::Calendar::Runner->new(store => $links, ai => $ai, zone => 'Europe/Berlin', own_from => 'noreply@example.org',
#                                         cap => 50, limit => 10, log => sub (@l) { ... })->run;
#   -> { claimed => N, proposed => N, skipped => N, failed => N, released => N, note => '...' }

sub new ($class, %o) {
    return bless { store => $o{store}, ai => $o{ai}, zone => $o{zone} // 'UTC', own_from => $o{own_from}, cap => $o{cap} // 50, limit => $o{limit} // 10,
                   now => $o{now} // sub { time }, log => $o{log} // sub (@) { }, sha => $o{consent_sha} // Hearth::Calendar::AI::Consent::notice_sha256('auto') }, $class;
}
sub log ($self, @l) { $self->{log}->(@l) }

sub run ($self) {
    my %r = (claimed => 0, proposed => 0, skipped => 0, failed => 0, released => 0);
    my ($store, $ai) = @$self{qw(store ai)};
    return { %r, note => 'no AI service is set up' } unless $ai && $ai->configured;
    my $stale = $store->reclaim_stale;
    $self->log("freed $stale stale link job" . ($stale == 1 ? '' : 's')) if $stale;
    my @exclude = $store->capped_accounts($self->{cap});
    my $rows = $store->claim(consent => $self->{sha}, exclude => \@exclude, limit => $self->{limit});
    $r{claimed} = @$rows;
    for my $row (@$rows) {
        my ($for) = $store->eligible_accounts($row->{token}, consent => $self->{sha}, exclude => \@exclude);
        unless (defined $for) { $store->release($row->{token}, 'no account to propose for'); $r{released}++; next }     # the settings changed since the claim
        my $sender = sender_address($row->{sender});
        my $dismissed = $store->dismissed_from_sender($for, $sender);
        my ($score, $why) = event_score($row->{subject}, $row->{excerpt}, from => $row->{sender}, own_from => $self->{own_from}, zone => $self->{zone},
                                        now => $self->{now}->(), dismissed_before => $dismissed);
        if ($score < 2) { $store->skip($row->{token}, "gate: score $score ($why)"); $r{skipped}++; $self->log("a link skipped by the gate (score $score: $why)"); next }
        my $a = $ai->propose(text => $row->{excerpt}, from => $row->{sender}, date => $row->{sent_at}, subject => $row->{subject}, dismissed_before => $dismissed,
                             zone => $self->{zone}, now => $self->{now}->(), account_key => $for, kind => 'auto');
        if ($a->{ok}) {
            my $p = $a->{proposal};
            $store->complete($row->{token}, { %$p, zone => $self->{zone}, for => $for + 0, model => $a->{model} });
            $r{proposed}++;
            $self->log('proposed a link (event ' . ($p->{event} ? 'yes' : 'no') . ", $p->{confidence})");
        }
        elsif (($a->{error} // '') =~ /budget/) {
            $store->release($row->{token}, $a->{error}); $r{released}++;
            $self->log("stopping: $a->{error}");
            $r{note} = $a->{error};
            last;
        }
        else { $store->fail($row->{token}, $a->{error}); $r{failed}++; $self->log("a link failed: $a->{error}") }
    }
    return \%r;
}

1;
