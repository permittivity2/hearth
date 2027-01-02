package Hearth::Login::Connect;
use v5.36;
use JSON::PP ();
use Hearth::Util ();

# The phone app's way in (docs/login.md "The phone app: the connect link and the QR"). A Hearth realm's app signs in
# through the realm's own login (OAuth 2.1 with PKCE, Hearth::Login::OAuth), so all it needs to know first is the realm
# and the address -- and that is what the **connect link** carries:
#
#   https://account.<base_domain>/app/connect?u=<email>
#
# as text and as a QR on the account page ("Get the app"), in the welcome mail (the link in the text, the QR attached),
# and on the page the link itself lands on for a phone without the app (what the app is, where to get it, the QR for a
# desktop). With the app installed the https link opens it (Android App Links, through /.well-known/assetlinks.json on
# the account site), and the scheme link `hearth://connect?bd=<base_domain>&u=<email>` is the fallback the app also reads
# from a QR scanned inside it. Nothing of the person is in the link but the address they were sent, and the page never
# says whether an account exists. Pure functions over the realm's config; the login daemon, the identity CLI (the
# welcome mail) and the API (the account answer) share them -- nothing of Mojolicious here, so a node without the login
# feature (the identity CLI on a mail node) can write the mail too.
#
#   features:
#     login:
#       app:
#         enabled: true                   # the block on the account page, the paragraph in the welcome mail, the API's `app` block
#         package: com.example.app        # the app's Android application id: named in assetlinks.json and the intent link ('' = none)
#         android_url: https://...        # where to get the app (the Play listing); '' = no store link
#         github_url: https://github.com/permittivity2/hearth-android   # the source; '' = no link
#         sha256_fingerprints: []         # the signing certificate's SHA-256 fingerprints (AA:BB:...): with the package, assetlinks.json
#                                         # lists them and the https link opens the installed app; empty = the file answers []

use constant GITHUB_URL => 'https://github.com/permittivity2/hearth-android';
use constant QR_PIXELS  => 320;     # about: the module size is whole pixels
use constant QR_MARGIN  => 4;       # the quiet zone, in modules

my $ADDRESS = qr/^[^\s@\/?#<>"']+@[^\s@\/?#<>"']+\.[^\s@\/?#<>"']+$/;

# features.login.app, with the defaults, from the loaded config
sub settings ($cfg) {
    my $f = ref $cfg eq 'HASH' && ref $cfg->{features} eq 'HASH' && ref $cfg->{features}{login} eq 'HASH' ? $cfg->{features}{login} : {};
    my $a = ref $f->{app} eq 'HASH' ? $f->{app} : {};
    my $str = sub ($k, $default) { my $v = $a->{$k}; return $default unless defined $v && !ref $v; $v =~ s/^\s+|\s+$//g; return $v };
    return { enabled => (defined $a->{enabled} ? (Hearth::Util::bool($a->{enabled}) ? 1 : 0) : 1),
             package => $str->('package', ''), android_url => $str->('android_url', ''), github_url => $str->('github_url', GITHUB_URL),
             sha256_fingerprints => [ map { uc($_ =~ s/\s+//gr) } grep { defined && !ref } @{ ref $a->{sha256_fingerprints} eq 'ARRAY' ? $a->{sha256_fingerprints} : [] } ] };
}
# the problems with features.login.app, for the login feature's check (none when it is well-formed or absent)
sub setting_problems ($f) {
    my $a = ref $f eq 'HASH' ? $f->{app} : undef;
    return () unless defined $a;
    return ('features.login.app must be a mapping: enabled, package, android_url, github_url, sha256_fingerprints, entry_code') unless ref $a eq 'HASH';
    my @p;
    push @p, "features.login.app.enabled must be true or false (got '$a->{enabled}')" if defined $a->{enabled} && (ref $a->{enabled} || $a->{enabled} !~ /^\s*(?:1|0|true|false|yes|no|on|off)\s*$/i);
    push @p, 'features.login.app.package must be an Android application id (reverse-domain words, like com.example.app)' if defined $a->{package} && (ref $a->{package} || ($a->{package} =~ /\S/ && !package_ok($a->{package} =~ s/^\s+|\s+$//gr)));
    for my $k (qw(android_url github_url)) {
        next unless defined $a->{$k};
        push @p, "features.login.app.$k must be an https address" if ref $a->{$k} || ($a->{$k} =~ /\S/ && !https_url($a->{$k} =~ s/^\s+|\s+$//gr));
    }
    if (defined $a->{sha256_fingerprints}) {
        if (ref $a->{sha256_fingerprints} ne 'ARRAY') { push @p, 'features.login.app.sha256_fingerprints must be a list of SHA-256 fingerprints (AA:BB:...)' }
        else { push @p, "features.login.app.sha256_fingerprints: '" . (ref $_ ? '?' : $_) . "' is not a SHA-256 fingerprint (32 pairs of hex digits, colons between)" for grep { ref $_ || !fingerprint_ok($_) } @{ $a->{sha256_fingerprints} } }
    }
    push @p, "features.login.app: unknown key '$_'" for grep { !/^(?:enabled|package|android_url|github_url|sha256_fingerprints|entry_code)$/ } sort keys %$a;
    return @p;
}
# a note for the doctor when the setting cannot do what it is for
sub setting_notes ($f) {
    my $s = settings({ features => { login => (ref $f eq 'HASH' ? $f : {}) } });
    return () unless $s->{enabled};
    return ('the phone app is named (features.login.app.package) but no signing fingerprint is set (sha256_fingerprints): the https connect link opens a browser, not the installed app; the hearth:// link still does') if length $s->{package} && !@{ $s->{sha256_fingerprints} };
    return ();
}
sub package_ok ($p)     { return defined $p && !ref $p && $p =~ /^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$/ ? 1 : 0 }
sub fingerprint_ok ($x) { return defined $x && !ref $x && ($x =~ s/\s+//gr) =~ /^(?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$/ ? 1 : 0 }
sub https_url ($u)      { return defined $u && !ref $u && length $u <= 512 && $u =~ m{^https://[^\s"'<>]+$} ? 1 : 0 }
# the shape of an address the link may carry (no lookup: the page never says whether it is an account)
sub email_ok ($u) { return defined $u && !ref $u && length $u <= 254 && $u =~ $ADDRESS ? 1 : 0 }

# ---- the links -------------------------------------------------------------------------------------------------------------

# percent-encoding for a query value (RFC 3986 unreserved characters kept; the text as UTF-8 bytes)
sub esc ($s) { my $b = "$s"; utf8::encode($b) if utf8::is_utf8($b); $b =~ s/([^A-Za-z0-9\-._~])/sprintf('%%%02X', ord $1)/ge; return $b }
sub site ($bd) { return "https://account.$bd" }
# the connect link: what the QR encodes and the mail carries. Without an address: the realm alone
sub connect_url ($bd, $email = undef) { return site($bd) . '/app/connect' . (defined $email && length $email ? '?u=' . esc(lc $email) : '') }
sub qr_url      ($bd, $email)         { return site($bd) . '/app/qr?u=' . esc(lc $email) }
# the scheme link the app registers for (the fallback, and what the app's own scanner reads)
sub scheme_url ($bd, $email = undef) { return "hearth://connect?bd=" . esc($bd) . (defined $email && length $email ? '&u=' . esc(lc $email) : '') }
# Chrome on Android: an intent link names the scheme (and the package when known), and where to go when no app answers --
# the store when there is one, else nowhere (Chrome then leaves the page as it is)
sub intent_url ($bd, $email, $s) {
    my $q = 'bd=' . esc($bd) . (defined $email && length $email ? '&u=' . esc(lc $email) : '');
    return "intent://connect?$q#Intent;scheme=hearth" . (length $s->{package} ? ";package=$s->{package}" : '')
         . (length $s->{android_url} ? ';S.browser_fallback_url=' . esc($s->{android_url}) : '') . ';end';
}

# ---- the QR ----------------------------------------------------------------------------------------------------------------

sub qr_available () { return eval { require Imager::QRCode; 1 } ? 1 : 0 }
# the PNG of a text as a QR about QR_PIXELS wide (whole pixels per module, the quiet zone QR_MARGIN modules), black on white;
# undef when Imager::QRCode is not installed or the text cannot be encoded
sub qr_png ($text, %o) {
    return undef unless qr_available();
    my $want = $o{pixels} // QR_PIXELS;
    my %c = (margin => QR_MARGIN, level => 'M', casesensitive => 1, lightcolor => Imager::Color->new(255, 255, 255), darkcolor => Imager::Color->new(0, 0, 0));
    my $one = eval { Imager::QRCode->new(size => 1, %c)->plot($text) } or return undef;    # the module count first (it depends on the text)
    my $modules = $one->getwidth or return undef;
    my $size = int($want / $modules); $size = 1 if $size < 1;
    my $img = eval { Imager::QRCode->new(size => $size, %c)->plot($text) } or return undef;
    my $png = '';
    $img->write(data => \$png, type => 'png') or return undef;
    return $png;
}

# ---- what the pages, the mail and the API say ---------------------------------------------------------------------------

# the API's block of the account answer: { connect_url, android_url, github_url } (an empty link is null)
sub api_block ($bd, $email, $s) {
    return { connect_url => connect_url($bd, $email), android_url => (length $s->{android_url} ? $s->{android_url} : undef), github_url => (length $s->{github_url} ? $s->{github_url} : undef) };
}
# the welcome mail's paragraph: the link, what the app does, and -- when the PNG could be made -- the attachment it names.
# (text => "...", attachments => [ { name, type, data, cid, inline } ]) for Hearth::Mailer->send; () when the block is off
sub welcome_parts ($cfg, $email) {
    my $s = settings($cfg);
    return () unless $s->{enabled};
    my $bd = $cfg->{base_domain} // 'localhost';
    my $link = connect_url($bd, $email);
    my $png = qr_png($link);
    my $text = "On a phone, the Hearth app does your mail, files and notes. Open this link on the phone once the app is installed" . ($png ? ", or scan the QR code attached (hearth-connect.png)" : '')
             . ":\n\n  $link\n\nIt tells the app where you are and who; your password is typed on this realm's own sign-in page, never in the app."
             . (length $s->{android_url} ? "\nGet the app: $s->{android_url}" : '') . (length $s->{github_url} ? "\nIts source: $s->{github_url}" : '') . "\n";
    return (text => $text, ($png ? (attachments => [ { name => 'hearth-connect.png', type => 'image/png', data => $png, cid => "hearth-connect\@$bd", inline => 1 } ]) : ()));
}
# /.well-known/assetlinks.json (Android App Links): the package with its fingerprints, or [] until both are set
sub assetlinks ($s) {
    return [] unless length $s->{package} && @{ $s->{sha256_fingerprints} };
    return [ { relation => ['delegate_permission/common.handle_all_urls'], target => { namespace => 'android_app', package_name => $s->{package}, sha256_cert_fingerprints => [ @{ $s->{sha256_fingerprints} } ] } } ];
}
sub assetlinks_json ($s) { return JSON::PP->new->canonical->encode(assetlinks($s)) }

1;
