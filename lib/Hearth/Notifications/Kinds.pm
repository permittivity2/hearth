package Hearth::Notifications::Kinds;
use v5.36;
use JSON::PP ();
use Encode ();

# The registry of notification kinds (docs/notifications.md "Kinds"): what Hearth::Notifications::notify accepts. A kind
# not named here is refused at write time, and so is a payload field its kind does not list, a value that is not a plain
# string, number, boolean or a list of those, and a payload over MAX_PAYLOAD bytes of JSON. Each kind says
#
#   fields     the payload's fields it allows ({ name => 'string' | 'number' | 'boolean' | 'list' } -- a list of plain
#              values); every field is optional unless named in `required`
#   required   the fields a notification of this kind must carry
#   ack        1: the device is expected to acknowledge it (notification-ack); 0: delivery is enough
#   summary    a code ref: the one line a check answers, from the payload (never more than SUMMARY_MAX characters)
#   values     optional: { field => [allowed values] }
#   patterns   optional: { field => qr/.../ } the value must match (the chat's ids: an opaque id fits, a sentence does not)
#
# The privacy rule (docs/notifications.md "What never goes through here"): a chat notification is a wake-up -- which
# conversation, how many -- never a message's content (the server cannot read it anyway); a push ping carries nothing at
# all. A security notification says what happened (a sign-in from a new place, a password changed), never a secret.
#
#   Hearth::Notifications::Kinds::names()             the kinds, sorted
#   Hearth::Notifications::Kinds::get($kind)          the record, or undef
#   Hearth::Notifications::Kinds::check($kind, $payload)   the payload as canonical JSON text, or dies with the reason in words
#   Hearth::Notifications::Kinds::summary($kind, $payload) the one line

use constant MAX_PAYLOAD => 4096;      # bytes of the payload's JSON
use constant SUMMARY_MAX => 140;

my %KINDS = (
    security => {
        about    => 'something about the account\'s safety happened: a sign-in from a new place, a password or a second factor changed, a device removed, the account locked',
        fields   => { event => 'string', title => 'string', body => 'string', at => 'string', client => 'string', device => 'string', link => 'string' },
        required => ['event'],
        ack      => 1,
        summary  => sub ($p) { $p->{title} // "security: $p->{event}" },
    },
    mail => {
        # content-free, like the chat's: which mailbox, how many, which uids -- never a sender or a subject (a notification is
        # readable by every device of the account, and a wake-up is all a phone needs: it fetches the message itself)
        about    => 'mail arrived: which mailbox, how many, which uids; a phone fetches the messages itself (mail-changes); never a sender or a subject',
        fields   => { mailbox => 'string', count => 'number', uids => 'list' },
        required => [],
        ack      => 0,
        summary  => sub ($p) { my $n = $p->{count} // 1; my $box = $p->{mailbox} // 'INBOX'; "$n new message" . ($n == 1 ? '' : 's') . " in $box" },
    },
    chat => {
        about    => 'a content-free wake-up for the chat: something new in a conversation (its opaque id); never a word of a message, never who wrote it',
        # every field is an opaque id, a number or a fixed word -- nothing a person wrote fits (patterns, below); the
        # chat relay writes { event => 'new', conversation_id => <base64url> } (Hearth::Chat::Store::notify_accounts)
        fields   => { event => 'string', conversation_id => 'string', conversation => 'string', count => 'number' },
        values   => { event => [qw(new)] },
        patterns => { conversation_id => qr/^[A-Za-z0-9_-]{11,86}$/, conversation => qr/^[A-Za-z0-9_-]{11,86}$/ },
        required => [],
        ack      => 0,
        summary  => sub ($p) { my $n = $p->{count} // 1; $n == 1 ? 'something new in a conversation' : "$n new in a conversation" },
    },
    'device-control' => {
        about    => 'a hint to the device itself: lock, sign out, forget the local copy. Only a hint: the server\'s revocation is what holds',
        fields   => { action => 'string', reason => 'string', event => 'string' },
        values   => { action => [qw(lock unlock sign-out suspend-device wipe-local)] },
        required => ['action'],
        ack      => 1,
        summary  => sub ($p) { "device: $p->{action}" . (defined $p->{reason} && length $p->{reason} ? " ($p->{reason})" : '') },
    },
    system => {
        about    => 'a word from the realm: maintenance, a new version, anything an operator tells every device',
        fields   => { title => 'string', body => 'string', link => 'string' },
        required => [],
        ack      => 0,
        summary  => sub ($p) { $p->{title} // $p->{body} // 'a word from the realm' },
    },
);

sub names () { return sort keys %KINDS }
sub get ($kind) { my $k = $KINDS{ $kind // '' } or return undef; return { %$k, name => $kind } }
sub needs_ack ($kind) { my $k = $KINDS{ $kind // '' } or return 0; return $k->{ack} ? 1 : 0 }

my $JSON = JSON::PP->new->canonical;     # characters: DBD::Pg encodes them; the size is counted in UTF-8 bytes

sub plain ($v) { return defined $v && !ref $v }
sub check ($kind, $payload) {
    my $k = $KINDS{ $kind // '' } or die 'no such kind of notification: ' . (defined $kind ? "'$kind'" : 'none') . ' (the kinds: ' . join(', ', names()) . ")\n";
    $payload //= {};
    die "the payload is a JSON object\n" unless ref $payload eq 'HASH';
    $payload = { %$payload };     # the caller's stays as it was
    for my $f (sort keys %$payload) {
        my $type = $k->{fields}{$f} or die "a $kind notification takes no field '$f' (it takes: " . join(', ', sort keys %{ $k->{fields} }) . ")\n";
        my $v = $payload->{$f};
        next unless defined $v;
        if ($type eq 'list') {
            die "$f is a list of plain values\n" unless ref $v eq 'ARRAY' && !grep { !plain($_) && !JSON::PP::is_bool($_) } @$v;
        }
        elsif ($type eq 'boolean') { die "$f is true or false\n" unless JSON::PP::is_bool($v) || (plain($v) && $v =~ /^[01]$/) }
        elsif ($type eq 'number') { die "$f is a number\n" unless plain($v) && $v =~ /^-?\d+(?:\.\d+)?$/; $payload->{$f} = $v + 0 }
        else { die "$f is a string\n" unless plain($v); $payload->{$f} = "$v" }
        if (my $allowed = ($k->{values} // {})->{$f}) { die "$f is one of " . join(', ', @$allowed) . "\n" unless grep { $_ eq $v } @$allowed }
        if (my $re = ($k->{patterns} // {})->{$f}) { die "$f is an opaque id (base64url), never text\n" unless "$v" =~ $re }
    }
    for my $f (@{ $k->{required} }) { die "a $kind notification needs $f\n" unless defined $payload->{$f} && length $payload->{$f} }
    my $text = $JSON->encode($payload);
    my $bytes = length(Encode::encode("UTF-8", $text));
    die "the payload is $bytes bytes of JSON; " . MAX_PAYLOAD . " at most\n" if $bytes > MAX_PAYLOAD;
    return $text;
}

sub summary ($kind, $payload) {
    my $k = $KINDS{ $kind // '' } or return $kind // '';
    my $s = eval { $k->{summary}->(ref $payload eq 'HASH' ? $payload : {}) } // $kind;
    $s =~ s/[\r\n\t]+/ /g;
    return length $s > SUMMARY_MAX ? substr($s, 0, SUMMARY_MAX - 1) . "\x{2026}" : $s;
}

# the registry as data, for the docs and `hearth account notifications kinds`: [ { name, about, fields, required, ack } ]
sub describe () {
    return [ map { my $k = $KINDS{$_}; { name => $_, about => $k->{about}, fields => { %{ $k->{fields} } }, required => [ @{ $k->{required} } ], ack => ($k->{ack} ? JSON::PP::true : JSON::PP::false),
                                         ($k->{values} ? (values => { map { $_ => [ @{ $k->{values}{$_} } ] } keys %{ $k->{values} } }) : ()) } } names() ];
}

1;
