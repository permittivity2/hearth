#!/usr/bin/perl
# The chat web client's files (contrib/chat-web): the build lays them out with a manifest every file is in and matches
# (what Hearth::Chat::Web serves), the core's WASM is the one core/CORE records, and the page's code keeps the rules
# of a strict Content-Security-Policy and of "no message text anywhere but the page": no HTML sinks, no eval, no inline
# style, no console output, no localStorage beyond the two preferences. The behaviour itself is tested in Node and
# headless Firefox (contrib/chat-web/tests/, README.md there).
use v5.36;
use Test::More;
use File::Temp qw(tempdir);
use Digest::SHA ();

my $top = 'contrib/chat-web';
my $dst = tempdir(CLEANUP => 1) . '/chat-web';
is(system("$top/build.sh", $dst), 0, 'build.sh lays the client out');
ok(-f "$dst/$_", "$_ is there") for qw(app.js app.css worker.js hearth_chat_wasm.js hearth_chat_wasm_bg.wasm VERSION CORE chat-web.sha256);

open my $m, '<', "$dst/chat-web.sha256" or die;
my %man = map { /^([0-9a-f]{64})  (\S+)$/ ? ($2 => $1) : () } <$m>;
close $m;
opendir my $d, $dst or die;
my @files = sort grep { -f "$dst/$_" && $_ ne 'chat-web.sha256' } readdir $d;
is_deeply([ sort keys %man ], \@files, 'the manifest names every file, and only them');
for my $f (@files) {
    my $s = Digest::SHA->new(256); $s->addfile("$dst/$f", 'b');
    is($s->hexdigest, $man{$f}, "$f matches its manifest line");
}
open my $c, '<', "$top/core/CORE" or die;
my %core = map { /^sha256 ([0-9a-f]{64}) (\S+)$/ ? ($2 => $1) : () } <$c>;
close $c;
is($man{$_}, $core{$_}, "$_ is the core build core/CORE records") for qw(hearth_chat_wasm.js hearth_chat_wasm_bg.wasm);
like(do { local $/; open my $v, '<', "$dst/VERSION"; <$v> }, qr/^chat-web \d+, core \d+\.\d+\.\d+ \([0-9a-f]{12}\)$/, 'VERSION names the core');

for my $f (glob "$top/src/*.js") {
    my $src = do { local $/; open my $fh, '<', $f or die; <$fh> };
    unlike($src, qr/\.innerHTML|\.outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function\(/, "$f: no HTML sink, no eval");
    unlike($src, qr/\.style\.|setAttribute\(\s*['"]style['"]|['"]style['"]\s*:/, "$f: no inline style");
    unlike($src, qr/console\.(log|info|warn|error|debug)/, "$f: nothing to the console");
    my @ls = $src =~ /localStorage\.setItem\(([^,]+),/g;
    ok(!grep({ $_ !~ /^k$/ } @ls), "$f: localStorage only through the preferences helper");
}
done_testing;
