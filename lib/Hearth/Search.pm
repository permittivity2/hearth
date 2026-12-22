package Hearth::Search;
use v5.36;
use parent 'Hearth::Daemon';
use Hearth::DB::Client;
use Hearth::DB::Schema;
use Hearth::Identity::Store;
use Hearth::Util qw(table);

# Feature module `search`: one box for everything of yours -- notes, files,
# calendar, contacts -- at search.<base_domain>, behind the login. The daemon
# (Hearth::Search::App behind /usr/bin/hearth-search) asks each app live on the
# person's own behalf; nothing is indexed or copied (Hearth::Search::Sources).
# Mail is searched where it lives: webmail and IMAP clients, with the person's
# own sign-in.
#
# The service user hearth-search is in group www-data, to read the drive's
# folders (setgid, group www-data). Everything else is a question to another
# app over the loopback.
#
#   features:
#     search:
#       enabled: true
#       listen: http://127.0.0.1:8084   # where the daemon listens (loopback; nginx proxies to it)
#
# Ask mode (docs/search.md) keeps its consents and the day's count in the suite's database:
# schema/search/*.sql, applied before the daemon starts and again on every apply.
#
#   features:
#     search:
#       ai: { enabled: true, model: claude-opus-5-5, gate_model: claude-haiku-5-5, per_account_per_day: 100 }
#
#   hearth search status | url
#   hearth search probe <email> <words>   ask every source as that account: counts and errors, never the hits

sub init ($self, %o) { $self->SUPER::init(%o); $self->{connect} = $o{connect}; $self->{sources} = $o{sources}; $self->{migrate} = $o{migrate} }
sub default_port   ($self) { return 8084 }
sub site_auth      ($self) { return 1 }
sub service_groups ($self) { return ('www-data') }

sub verbs ($self) {
    return (
        $self->SUPER::verbs,
        { name => 'probe', args => '<email> <words>', summary => 'ask every source as that account: how many answers, which source failed (never the answers)', code => 'cmd_probe', root => 1, read => 1 },
    );
}

sub dbh ($self) {
    return $self->{dbh} //= $self->{connect} ? $self->{connect}->($self->config->load) : Hearth::DB::Client->connect($self->config->load);
}
sub identity ($self) { return $self->{identity} //= Hearth::Identity::Store->new(dbh => $self->dbh) }

# which apps are here to be asked
sub sources_here ($self) {
    my $cfg = $self->config->load;
    my @s;
    push @s, 'notes' if eval { my ($ok) = $self->dbh->selectrow_array("SELECT to_regclass('notes.notes') IS NOT NULL"); $ok };
    push @s, 'files' if $self->config->is_enabled('drive');
    push @s, 'calendar', 'contacts' if $self->config->is_enabled('calendar');
    return @s;
}

sub migrate ($self) {
    return $self->{migrate}->($self) if $self->{migrate};
    my $schema = Hearth::DB::Schema->new(dbh => $self->dbh);
    if ($self->dry_run) { my @p = $schema->pending('search'); return @p ? ('would migrate search to ' . sprintf('%03d', $p[-1]{version})) : () }
    $schema->ensure;
    my @d = $schema->apply('search');
    return @d ? ('migrated search to ' . sprintf('%03d', $d[-1]{version})) : ();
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
    my $ai = $self->fcfg->{ai};
    if (ref $ai eq 'HASH') {
        push @{ $r->{problems} }, 'features.search.ai.per_account_per_day must be a whole number' if defined $ai->{per_account_per_day} && $ai->{per_account_per_day} !~ /^\d+$/;
    }
    my @s = eval { $self->sources_here };
    push @{ $r->{notes} }, 'nothing to search here yet: enable notes, drive or calendar' unless @s;
    return $r;
}

# forget: the consents and counts are the database's
sub data ($self) { return ({ what => 'the Ask consents and daily counts (schema search)', db => 1 }) }

sub status_text ($self) {
    my $t = $self->SUPER::status_text;
    my @s = eval { $self->sources_here };
    return @s ? "$t; asks " . join(', ', @s) : $t;
}

# the sources as the daemon would build them, for probe (a fake in tests)
sub sources ($self) {
    return $self->{sources} if $self->{sources};
    require Hearth::Search::Sources;
    my $cfg = $self->config->load;
    my $drive = $self->config->feature('drive');
    my $cal = $self->config->feature('calendar');
    my @here = $self->sources_here;
    return Hearth::Search::Sources->new(
        dbh => ((grep { $_ eq 'notes' } @here) ? $self->dbh : undef),
        drive_root => ($self->config->is_enabled('drive') ? ($ENV{HEARTH_DRIVE_ROOT} // $drive->{root} // '/srv/hearth/drive') : undef),
        radicale => ($self->config->is_enabled('calendar') ? ($cal->{listen} // 'http://127.0.0.1:5232') =~ s{/+$}{}r : undef),
    );
}

sub cmd_probe ($self, @args) {
    $self->getopts(\@args);
    my ($email, @words) = @args;
    die "usage: hearth search probe <email> <words>\n" unless defined $email && @words;
    my $a = $self->identity->find($email) or die "no account $email\n";
    my $q = join ' ', @words;
    my $src = $self->sources;
    my $r = $src->all($a, $q);
    my @rows = map { [ $_, ($r->{$_}{error} ? 'FAILED' : $r->{$_}{total}), $r->{$_}{error} // '' ] } grep { exists $r->{$_} } qw(notes files calendar contacts);
    if ($self->opt('json')) { $self->json({ map { $_ => { total => $r->{$_}{total}, error => $r->{$_}{error} } } keys %$r }); return (grep { $_->[1] eq 'FAILED' } @rows) ? 1 : 0 }
    return $self->say("nothing to search here yet (enable notes, drive or calendar)") // 1 unless @rows;
    $self->say(table([ 'SOURCE', 'ANSWERS', 'ERROR' ], @rows));
    return (grep { $_->[1] eq 'FAILED' } @rows) ? 1 : 0;
}

1;
