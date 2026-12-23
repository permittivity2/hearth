package Hearth::Mail::Usage;
use v5.36;
use Hearth::Util qw(spew_atomic);
use Hearth::Exporters ();

# What every mailbox holds, as Dovecot reports it (docs/mail.md, "Quotas"): the mail feature asks
# `doveadm -f tab quota get -A` (every user the userdb iterates: the active accounts) and writes one row
# per account into mail.usage (bytes, messages, counted_at) -- every ten minutes by hearth-mail-usage.timer
# on the node that holds the mail vip, and for one account whenever `hearth mail quota <email>` runs. The
# admin page on the login nodes, the doctor and the metrics read the rows; nothing of this is in the
# delivery path. The parsing of doveadm's output and the metrics text live here, Hearth::Mail does the
# asking and the writing.

# doveadm's tab output -> { <user> => { bytes, messages } }. With -A the first column is the user
# ("Username\tQuota name\tType\tValue\tLimit\t%"), with -u there is none (the caller names the user);
# STORAGE is in kilobytes, MESSAGE a count; a Limit of "-" is no limit (not read: the limit is the
# database's, not Dovecot's view of it)
sub parse ($text, $user = undef) {
    my %u;
    my @lines = split /\r?\n/, $text // '';
    my $head = shift @lines // '';
    my @cols = split /\t/, $head;
    my ($iu, $it, $iv) = (-1, -1, -1);
    for my $i (0 .. $#cols) {
        my $c = lc $cols[$i];
        $iu = $i if $c eq 'username';
        $it = $i if $c eq 'type';
        $iv = $i if $c eq 'value';
    }
    return {} if $it < 0 || $iv < 0;
    for my $l (@lines) {
        my @f = split /\t/, $l;
        my $who = $iu >= 0 ? $f[$iu] : $user;
        next unless defined $who && length $who;
        my ($type, $value) = (uc($f[$it] // ''), $f[$iv] // '');
        next unless $value =~ /^\d+$/;
        $who = lc $who;
        $u{$who} //= { bytes => 0, messages => 0 };
        if    ($type eq 'STORAGE') { $u{$who}{bytes} = $value * 1024 }
        elsif ($type eq 'MESSAGE') { $u{$who}{messages} = $value + 0 }
    }
    return \%u;
}

# mail.prom for node_exporter's textfile collector (docs/metrics-exposed.md): one series per mailbox with the
# account's address as the label -- the point of the numbers is to say whose mailbox is full -- plus the default.
# Written whole and renamed into place after every refresh on the vip holder; removed by forget.
sub file () { return Hearth::Exporters::textfile_dir() . '/mail.prom' }
sub esc ($v) { $v = '' unless defined $v; $v =~ s/\\/\\\\/g; $v =~ s/"/\\"/g; $v =~ s/\n/\\n/g; return $v }

# rows: [ { email, bytes, messages, limit_mb, age } ], default_mb: the node's features.mail.quota in MB (0 = unlimited)
sub prom_text ($rows, $default_mb, $now = time) {
    my @l = ('# HELP hearth_mail_quota_default_bytes The mailbox limit of every account without one of its own (features.mail.quota; 0 = unlimited).',
             '# TYPE hearth_mail_quota_default_bytes gauge', 'hearth_mail_quota_default_bytes ' . (($default_mb // 0) * 1048576),
             '# HELP hearth_mail_usage_counted_seconds When the mailboxes were last asked (unix time).',
             '# TYPE hearth_mail_usage_counted_seconds gauge', "hearth_mail_usage_counted_seconds $now");
    my %series = (hearth_mail_quota_bytes => 'The limit that holds for the mailbox (its own or the default; 0 = unlimited).',
                  hearth_mail_quota_used_bytes => 'What the mailbox holds, as Dovecot last reported it.',
                  hearth_mail_quota_messages => 'Messages in the mailbox, as Dovecot last reported it.');
    for my $name (sort keys %series) {
        push @l, "# HELP $name $series{$name}", "# TYPE $name gauge";
        for my $r (sort { $a->{email} cmp $b->{email} } @$rows) {
            my $v = $name eq 'hearth_mail_quota_bytes' ? ($r->{limit_mb} // 0) * 1048576 : $name eq 'hearth_mail_quota_used_bytes' ? ($r->{bytes} // 0) : ($r->{messages} // 0);
            push @l, $name . '{account="' . esc($r->{email}) . "\"} $v";
        }
    }
    return join("\n", @l) . "\n";
}

# into the textfile directory when it is there (the metrics feature brought it); 1 when written. Never dies.
sub write ($rows, $default_mb) {
    my $dir = Hearth::Exporters::textfile_dir();
    return 0 unless -d $dir;
    return eval { spew_atomic(file(), prom_text($rows, $default_mb), 0644); 1 } ? 1 : 0;
}
sub remove () { my $f = file(); return 0 unless -f $f; unlink $f; return 1 }

1;
