# Sentry::Outside: the generated scripts name only configured hosts and never write; every parser against a
# recorded fixture; the DNSBL rule; the relay dialogue's verdicts; the fold of one whole offsite answer
use v5.36;
use Test::More;
use FindBin ();
use lib "$FindBin::Bin/../lib";
use Sentry::Suites ();
use Sentry::Outside ();

my $fx = "$FindBin::Bin/fixtures/outside";
sub slurp ($f) { open my $fh, '<', "$fx/$f" or die "$f: $!"; local $/; return <$fh> }

my $cfg = Sentry::Suites::load("$FindBin::Bin/../suites.example.yml");
my $suite = Sentry::Suites::suite($cfg, 'example.com');
my $o = Sentry::Outside->new(cfg => $cfg, suite => $suite);

# ---- the scripts
my $off = $o->offsite_script;
like $off, qr/^nmap -Pn -T3 .* -p 22,25,53,80,110,143,443,465,587,993,995,8470,9100,9113 198\.51\.100\.4 /m, 'nmap on the scan list, -Pn -T3';
like $off, qr/^nmap -Pn -T3 .* --top-ports 100 198\.51\.100\.5 /m, 'the top-100 pass on every edge';
like $off, qr/dig \@198\.51\.100\.4 example\.com AXFR/, 'AXFR asked of the edge';
like $off, qr/dig \@198\.51\.100\.4 _dmarc\.example\.com TXT \+short/, 'DMARC';
like $off, qr/openssl s_client -connect 198\.51\.100\.4:443 -servername login\.example\.com /, 'TLS per site';
like $off, qr/openssl s_client -connect 198\.51\.100\.4:25 -starttls smtp -servername mail\.example\.com/, 'STARTTLS on 25';
like $off, qr/-tls1_1/, 'TLS 1.1 tried';
like $off, qr/curl -sS -I --max-time 15 --resolve login\.example\.com:443:198\.51\.100\.4 https:\/\/login\.example\.com\//, 'HEAD with --resolve, never a body';
like $off, qr/dig 4\.100\.51\.198\.zen\.spamhaus\.org A/, 'the DNSBL question reversed';
unlike $off, qr/-sU|--script|-sV|-O\b|POST|--data|-d /, 'no UDP scan, no scripts, no version probes, no POST';
like $off, qr/^m end end$/m, 'the end marker';
my $jmp = $o->jumper_script;
like $jmp, qr/EHLO sentry\.example\.com/, 'EHLO with the sentry name';
like $jmp, qr/RCPT TO:<probe\@example\.net>/, 'RCPT to an outside address';
unlike $jmp, qr/DATA/, 'never DATA';
like $jmp, qr/nc -zv -w 8 198\.51\.100\.4 465/, 'nc on 465';
# nothing but configured values in the scripts: every address is an edge of the suite
my %edges = map { $_ => 1 } @{ $suite->{edges} };
my @addrs = map { /\b(\d{1,3}(?:\.\d{1,3}){3})\b(?!\.)/g } grep { !/^timeout 30 dig \d/ } split /\n/, $off;   # the DNSBL lines carry an edge reversed
is_deeply [ sort grep { !$edges{$_} } @addrs ], [], 'every address in the offsite script is a configured edge';

# ---- parse_sections
my $sec = Sentry::Outside::parse_sections("junk\n\@\@SENTRY nmap 198.51.100.4\n<xml/>\n\n\@\@SENTRY end end\n");
is $sec->{'nmap 198.51.100.4'}, "<xml/>\n\n", 'a section body';
ok exists $sec->{'end end'}, 'the end marker seen';

# ---- nmap
my $n = Sentry::Outside::parse_nmap_xml(slurp('nmap-list.xml'));
is $n->{host_state}, 'up', 'host up';
is $n->{ports}{25}{state}, 'open', '25 open';
is $n->{ports}{25}{service}, 'smtp', 'service name';
is $n->{ports}{4444}{state}, 'open', '4444 open (a planted listener)';
ok !exists $n->{ports}{22}, '22 not listed individually ...';
is $n->{extraports_state}, 'filtered', '... it is among the filtered extraports';
is $n->{extraports}{filtered}, 6, 'six filtered';
ok !$n->{error}, 'no error';
my $ne = Sentry::Outside::parse_nmap_xml(slurp('nmap-error.xml'));
is $ne->{error}, 'Failed to resolve', 'an nmap error is carried';

# ---- s_client
my $t = Sentry::Outside::parse_sclient(slurp('sclient-ok.txt'));
ok $t->{connected}, 'connected';
is $t->{protocol}, 'TLSv1.3', 'protocol';
is $t->{cipher}, 'TLS_AES_256_GCM_SHA384', 'cipher';
is $t->{verify_code}, 0, 'verify ok';
is $t->{chain}[0]{subject}, 'CN = login.example.com', 'leaf subject';
is $t->{chain}[0]{issuer}, "C = US, O = Let's Encrypt, CN = R12", 'leaf issuer';
is scalar @{ $t->{chain} }, 2, 'two certificates in the chain';
my $t35 = Sentry::Outside::parse_sclient(slurp('sclient-openssl35.txt'));
ok $t35->{connected}, 'OpenSSL 3.5 output (no SSL-Session block): connected';
is $t35->{protocol}, 'TLSv1.3', '... protocol from "Protocol: TLSv1.3"';
is $t35->{cipher}, 'TLS_AES_256_GCM_SHA384', '... cipher from "New, TLSv1.3, Cipher is ..."';
is $t35->{verify_code}, 0, '... verify ok';
is $t35->{chain}[0]{issuer}, "C=US, O=Let's Encrypt, CN=YE1", '... the leaf issuer';
is Sentry::Outside::parse_tls11("CONNECTED(00000003)\nNew, TLSv1.1, Cipher is ECDHE-RSA-AES256-SHA\nProtocol: TLSv1.1\n")->{verdict}, 'accepted', 'TLS 1.1 accepted in the 3.5 form';
is Sentry::Outside::parse_tls11("CONNECTED(00000003)\nNew, (NONE), Cipher is (NONE)\nProtocol: TLSv1.1\n")->{verdict}, 'refused', 'no cipher in the 3.5 form = refused';
my $tr = Sentry::Outside::parse_sclient(slurp('sclient-refused.txt'));
ok !$tr->{connected}, 'refused = not connected';
is $tr->{error}, 'connect failed', 'the reason';
my $x = Sentry::Outside::parse_x509(slurp('x509.txt'));
is $x->{not_after}, 'Mar 22 00:00:00 2027 GMT', 'notAfter';
is $x->{issuer}, "C = US, O = Let's Encrypt, CN = R12", 'issuer';
like $x->{fingerprint_sha256}, qr/^AB:CD:EF/, 'fingerprint';
is Sentry::Outside::parse_tls11(slurp('tls11-refused.txt'))->{verdict}, 'refused', 'TLS 1.1 refused by the server';
like Sentry::Outside::parse_tls11(slurp('tls11-refused.txt'))->{by}, qr/unsupported protocol/, '... with the alert';
is Sentry::Outside::parse_tls11(slurp('tls11-accepted.txt'))->{verdict}, 'accepted', 'TLS 1.1 accepted (a hole)';
my $tp = Sentry::Outside::parse_tls11(slurp('tls11-client-policy.txt'));
is $tp->{verdict}, 'refused', 'client policy = refused ...';
like $tp->{by}, qr/client policy/, '... and says the client refused';

# ---- headers
my $h = Sentry::Outside::parse_headers(slurp('headers-ok.txt'));
is $h->{status}, '302', 'status';
is_deeply $h->{missing}, [], 'nothing missing';
is scalar @{ $h->{present} }, 4, 'the four safety headers present';
is $h->{hsts_max_age}, '15552000', 'HSTS max-age';
is $h->{server}, 'nginx', 'server';
like $h->{location}, qr{^https://login\.example\.com/}, 'location';
my $hm = Sentry::Outside::parse_headers(slurp('headers-missing.txt'));
is $hm->{status}, '200', 'status 200';
is_deeply $hm->{missing}, ['strict-transport-security', 'x-content-type-options', 'x-frame-options', 'referrer-policy'], 'all four missing';
my $he = Sentry::Outside::parse_headers(slurp('headers-error.txt'));
like $he->{error}, qr/timed out/, 'a curl error is carried';
ok !$he->{status}, '... with no status';
is Sentry::Outside::parse_headers(slurp('http-redirect.txt'))->{status}, '301', 'the plain-HTTP redirect';

# ---- dig
my $soa = Sentry::Outside::parse_dig(slurp('dig-soa.txt'));
is $soa->{status}, 'NOERROR', 'SOA answered';
like $soa->{flags}, qr/\baa\b/, 'authoritative';
is scalar @{ $soa->{answers} }, 1, 'one answer';
my $rec = Sentry::Outside::parse_dig(slurp('dig-recursion-refused.txt'));
is $rec->{status}, 'REFUSED', 'recursion refused';
is_deeply $rec->{answers}, [], 'no answers';
is Sentry::Outside::parse_dig('')->{status}, 'none', 'nothing = none';
is Sentry::Outside::parse_dig(";; connection timed out; no servers could be reached\n")->{status}, 'timeout', 'a timeout';
is Sentry::Outside::parse_dig_axfr(slurp('dig-axfr-refused.txt'))->{verdict}, 'refused', 'AXFR refused';
my $ax = Sentry::Outside::parse_dig_axfr(slurp('dig-axfr-transferred.txt'));
is $ax->{verdict}, 'transferred', 'AXFR transferred (urgent)';
is $ax->{records}, 5, '... five records';
my $dk = Sentry::Outside::parse_dig(slurp('dig-dnskey-empty.txt'));
is $dk->{status}, 'NOERROR', 'DNSKEY NOERROR';
is_deeply $dk->{answers}, [], '... without an answer = DNSSEC absent';
is_deeply [ Sentry::Outside::parse_short(slurp('dig-short-ns.txt')) ], ['ns1.example.com.', 'ns2.example.com.'], '+short lines sorted';
is_deeply [ grep { /v=spf1/ } Sentry::Outside::parse_short(slurp('dig-short-txt.txt')) ], ['"v=spf1 mx -all"'], 'SPF among the TXT';

# ---- DNSBL
is Sentry::Outside::dnsbl_verdict(slurp('dnsbl-clean.txt'))->{verdict}, 'clean', 'NXDOMAIN = clean';
is Sentry::Outside::dnsbl_verdict(slurp('dnsbl-listed.txt'))->{verdict}, 'listed', '127.0.0.2 = listed';
my $sh = Sentry::Outside::dnsbl_verdict(slurp('dnsbl-spamhaus-public.txt'));
is $sh->{verdict}, 'unknown', 'Spamhaus via a public resolver = unknown, never listed';
like $sh->{why}, qr/public resolver/, '... and says why';
is Sentry::Outside::dnsbl_verdict(slurp('dnsbl-servfail.txt'))->{verdict}, 'unknown', 'SERVFAIL = unknown';

# ---- the relay dialogue
my $r = Sentry::Outside::parse_relay(slurp('relay-denied.txt'));
is $r->{verdict}, 'denied', 'relay denied';
is $r->{rcpt}{code}, '554', 'the RCPT code';
like $r->{rcpt}{text}, qr/Relay access denied/, 'the RCPT text';
like $r->{banner}, qr/ESMTP Postfix/, 'the banner';
is scalar @{ $r->{replies} }, 5, 'five replies (EHLO\'s lines folded into one)';
is Sentry::Outside::parse_relay(slurp('relay-accepted.txt'))->{verdict}, 'accepted', 'an open relay is named';
is Sentry::Outside::parse_relay(slurp('relay-deferred.txt'))->{verdict}, 'deferred', 'a 4xx is deferred';
is Sentry::Outside::parse_relay(slurp('relay-noconnect.txt'))->{verdict}, 'no connection', 'no connection';
is Sentry::Outside::parse_relay('')->{verdict}, 'no banner', 'nothing = no banner';
is Sentry::Outside::parse_relay("220 x\r\n250 x\r\n")->{verdict}, 'incomplete', 'a dialogue that stopped early';

# ---- nc
is Sentry::Outside::parse_nc(slurp('nc-open.txt'))->{state}, 'open', 'nc open';
is Sentry::Outside::parse_nc(slurp('nc-refused.txt'))->{state}, 'closed', 'nc refused = closed';
is Sentry::Outside::parse_nc(slurp('nc-timeout.txt'))->{state}, 'filtered', 'nc timeout = filtered';

# ---- a whole offsite answer folded: one edge, a planted 4444, the summary names it
my $one = { %$suite, edges => ['198.51.100.4'], sites => ['login'], probe_apex => 0, zones => ['example.com'] };
my $oo = Sentry::Outside->new(cfg => $cfg, suite => $one, run => sub ($target, $script, $timeout) {
    my $sec = Sentry::Outside::parse_sections($script =~ s/^m (\S+) (\S+)$/\@\@SENTRY $1 $2/gmr);   # the markers the script would print
    my %answer = (
        'nmap 198.51.100.4' => slurp('nmap-list.xml'), 'nmaptop 198.51.100.4' => slurp('nmap-list.xml'),
        'dig-udp53 198.51.100.4' => slurp('dig-soa.txt'), 'dig-tcp53 198.51.100.4' => slurp('dig-soa.txt'), 'dig-recursion 198.51.100.4' => slurp('dig-recursion-refused.txt'),
        'dig-axfr 198.51.100.4:example.com' => slurp('dig-axfr-refused.txt'), 'dig-dnskey 198.51.100.4:example.com' => slurp('dig-dnskey-empty.txt'),
        'dig-ns 198.51.100.4:example.com' => slurp('dig-short-ns.txt'), 'dig-txt 198.51.100.4:example.com' => slurp('dig-short-txt.txt'),
        'tls 198.51.100.4:login.example.com:443' => slurp('sclient-ok.txt'), 'x509 198.51.100.4:login.example.com:443' => slurp('x509.txt'), 'tls11 198.51.100.4:login.example.com:443' => slurp('tls11-refused.txt'),
        'headers 198.51.100.4:login.example.com' => slurp('headers-ok.txt'), 'http 198.51.100.4:login.example.com' => slurp('http-redirect.txt'),
        'relay 198.51.100.4' => slurp('relay-denied.txt'), 'nc 198.51.100.4:465' => slurp('nc-timeout.txt'), 'nc 198.51.100.4:110' => slurp('nc-refused.txt'), 'nc 198.51.100.4:995' => slurp('nc-timeout.txt'),
        'dnsbl 198.51.100.4:zen.spamhaus.org' => slurp('dnsbl-spamhaus-public.txt'),
    );
    my $out = '';
    for my $k ($script =~ /^m (\S+ \S+)$/mg) { $out .= "\@\@SENTRY $k\n" . ($answer{$k} // '') }
    return { out => $out, err => '', exit => 0, seconds => 1 };
});
my $data = $oo->collect;
is_deeply $data->{errors}, [], 'no errors folding';
my $E = $data->{edges}{'198.51.100.4'};
is $E->{ports}{25}{state}, 'open', '25 open';
is $E->{ports}{25}{expected}, 'open', '... expected';
is $E->{ports}{22}{state}, 'filtered', '22 filtered (from the extraports)';
is $E->{ports}{465}{expected}, 'extra', '465 is an extra port';
is $E->{dns}{recursion}{status}, 'REFUSED', 'recursion refused';
is $E->{zones}{'example.com'}{axfr}{verdict}, 'refused', 'AXFR refused';
is $E->{zones}{'example.com'}{dnssec}, 'absent', 'DNSSEC absent';
is_deeply $E->{zones}{'example.com'}{spf}, ['"v=spf1 mx -all"'], 'SPF picked out of TXT';
is $E->{relay}{verdict}, 'denied', 'relay denied';
is $E->{nc}{110}{state}, 'closed', '110 closed from the jumper';
is $E->{dnsbl}{'zen.spamhaus.org'}{verdict}, 'unknown', 'spamhaus unknown';
is $E->{dnsbl}{'bl.spamcop.net'}{verdict}, 'unknown', 'a list with no answer recorded = unknown';
my $S = $data->{sites}{'login.example.com'}{'198.51.100.4'};
is $S->{tls}{protocol}, 'TLSv1.3', 'site TLS';
is $S->{headers}{status}, '302', 'site headers';
is $S->{http}{status}, '301', 'plain http redirects';
my $sum = $data->{summary};
is_deeply $sum->{unexpected_open}, ['198.51.100.4:4444'], 'the planted 4444 is the one unexpected open port';
is_deeply $sum->{top100_open}, ['198.51.100.4:4444'], '... seen in the top-100 pass too';
is_deeply $sum->{relay_accepted}, [], 'no open relay';
is_deeply $sum->{axfr_allowed}, [], 'no AXFR';
is_deeply $sum->{headers_missing}, [], 'no headers missing';
is_deeply $sum->{tls11_accepted}, [], 'no TLS 1.1';
ok !$sum->{clean}, 'the summary is not clean (4444)';
done_testing;
