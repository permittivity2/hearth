package Hearth::Chat::Web;
use v5.36;
use Digest::SHA ();
use MIME::Base64 ();

# The chat web client's files as the daemon serves them (docs/chat.md "The web client's files"). The client itself --
# hearth-chat-core's WASM and its JavaScript -- is built elsewhere and put in one directory, `features.chat.web_dir`
# (default /usr/share/hearth/chat-web), with a manifest:
#
#   chat-web.sha256   one line per file, as sha256sum writes it: "<64 hex>  <relative path>"; every file served is in it
#   app.js            the entry point, an ES module (loaded by the page with its Subresource Integrity hash)
#   app.css           optional: the client's stylesheet (with its SRI hash too)
#   VERSION           optional: one line, the core release the files were built from (shown by /app/version)
#   ...               anything else the client loads by a relative URL under /app/ (the .wasm, a worker script)
#
# The realm serves the web client's code on every load, so an operator who changed it could read what that browser
# shows (the plan's risk 1). What this module does about it: only the files the manifest names are served, each one
# checked against its sha256 before it goes out (a file that does not match is refused, 500, and said in the log), the
# page loads the entry with an integrity hash from the same manifest, and /app/version lists every file with its hash
# so a person (or the app's "verify this page") can compare them with the core release's signed SHA256SUMS.
#
#   my $w = Hearth::Chat::Web->new(dir => '/usr/share/hearth/chat-web');
#   $w->present                 1 when the directory has a manifest and an app.js in it
#   $w->manifest                { path => sha256 hex } (read again when the manifest file changes)
#   $w->file($path)             (absolute file, undef) or (undef, status, words): only a manifest file whose bytes match
#   $w->sri($path)              'sha256-<base64>' for the page's integrity attribute
#   $w->version                 { present, version, manifest_sha256, files => [{ path, sha256, bytes }] }

use constant MANIFEST => 'chat-web.sha256';
use constant ENTRY => 'app.js';

sub new ($class, %o) { return bless { dir => $o{dir}, checked => {} }, $class }
sub dir ($self) { return $self->{dir} }

sub manifest ($self) {
    my $f = "$self->{dir}/" . MANIFEST;
    my @st = stat $f or return $self->{m} = undef;
    return $self->{m} if $self->{m} && $self->{m_stamp} eq "$st[9].$st[7]";
    open my $fh, '<', $f or return undef;
    my %m;
    while (my $l = <$fh>) {
        next if $l =~ /^\s*(?:#|$)/;
        my ($h, $p) = $l =~ /^([0-9a-f]{64})\s+\*?(\S+)\s*$/ or next;
        next if $p =~ m{(?:^|/)\.\.?(?:/|$)} || $p =~ m{^/} || $p !~ m{^[A-Za-z0-9._/-]+$};
        $m{$p} = $h;
    }
    close $fh;
    $self->{checked} = {};
    $self->{m_stamp} = "$st[9].$st[7]";
    $self->{m_hash} = do { open my $r, '<:raw', $f; local $/; Digest::SHA::sha256_hex(<$r> // '') };
    return $self->{m} = \%m;
}
sub present ($self) { my $m = $self->manifest or return 0; return ($m->{+ENTRY} && -f "$self->{dir}/" . ENTRY) ? 1 : 0 }

sub _sha ($file) { my $d = Digest::SHA->new(256); $d->addfile($file, 'b'); return $d->hexdigest }

# a file to serve: in the manifest, there, and its bytes the manifest's (checked once per change of the file)
sub file ($self, $path) {
    my $m = $self->manifest or return (undef, 404, 'no chat web client here');
    return (undef, 404, 'no such file') unless defined $path && exists $m->{$path};
    my $abs = "$self->{dir}/$path";
    my @st = stat $abs or return (undef, 404, 'no such file');
    my $stamp = "$st[9].$st[7]";
    my $c = $self->{checked}{$path};
    unless ($c && $c->{stamp} eq $stamp) {
        my $ok = _sha($abs) eq $m->{$path} ? 1 : 0;
        $self->{checked}{$path} = $c = { stamp => $stamp, ok => $ok };
    }
    return (undef, 500, "the chat web client's file $path does not match its manifest") unless $c->{ok};
    return ($abs);
}

sub sri ($self, $path) {
    my $m = $self->manifest or return undef;
    my $h = $m->{$path} or return undef;
    return 'sha256-' . MIME::Base64::encode_base64(pack('H*', $h), '');
}

# the safety headers of every answer of the chat site: the daemon sets them on its own answers (Hearth::Chat::App), and
# the web feature's nginx site says the same on the few answers nginx makes itself -- the sign-in redirect, a 502 while
# the daemon is away -- and adds none of its own (the site record's daemon_headers, docs/web.md), so each answer carries
# exactly one of each. The Content-Security-Policy: no inline script, nothing from another site; the WebSocket and the
# API on chat.<bd> itself; the invite box in the header posts to the login.
sub csp ($bd) {
    return join '; ', "default-src 'none'", "script-src 'self' 'wasm-unsafe-eval'", "worker-src 'self'", "connect-src 'self' wss://chat.$bd",
                      "img-src 'self' blob: data:", "media-src 'self' blob:", "style-src 'self'", "font-src 'self'", "manifest-src 'self'",
                      "frame-ancestors 'none'", "base-uri 'none'", "form-action 'self' https://login.$bd",
                      # Trusted Types: every HTML sink refused but through the one policy the web client makes (hearth-chat)
                      "require-trusted-types-for 'script'", "trusted-types hearth-chat";
}
sub safety_headers ($bd) {
    return { 'Content-Security-Policy' => csp($bd), 'X-Content-Type-Options' => 'nosniff', 'Referrer-Policy' => 'no-referrer', 'Cross-Origin-Opener-Policy' => 'same-origin' };
}

sub version ($self) {
    my $m = $self->manifest;
    return { present => 0, version => undef, manifest_sha256 => undef, files => [] } unless $m && $self->present;
    my $v;
    if (open my $fh, '<', "$self->{dir}/VERSION") { $v = <$fh>; close $fh; chomp $v if defined $v; $v = substr($v, 0, 100) if defined $v }
    return { present => 1, version => $v, manifest_sha256 => $self->{m_hash},
             files => [ map { { path => $_, sha256 => $m->{$_}, bytes => (-s "$self->{dir}/$_") // 0 } } sort keys %$m ] };
}

1;
