package Hearth::Drive::Stream;
use v5.36;
use Mojo::IOLoop;

# An encrypted blob to the client, by the daemon (nginx's sendfile cannot decrypt): the drive page's download, its quick view
# and its shared links, and the webdav GET. The caller has set the headers that name the file (type, disposition, ETag, the
# policy); this adds Accept-Ranges, Content-Length and, for a Range request, 206 with Content-Range (one range: bytes=a-b,
# bytes=a-, bytes=-n), 416 for one that cannot be met. The first piece is read before the status line goes out, so a blob that
# will not open (a damaged chunk, the wrong key) is a 500 that names the blob -- never a wrong byte; one that fails further on
# is logged and the connection closed short of its Content-Length, so the client sees the download fail. The rest goes out a
# piece at a time as the last one drains (Mojolicious' write with a callback): never more than PIECE bytes in memory, never a
# blocked event loop for longer than one piece's decryption.
#
#   Hearth::Drive::Stream::serve($c, $reader, name => <the blob's uuid>, head => 0|1)
use constant PIECE => 262144;       # four of the format's 64 KiB chunks per write

# the byte range a Range header asks of a file of $size bytes: (start, end) inclusive, () for none, undef for one that cannot be met
sub range ($header, $size) {
    return () unless defined $header && length $header;
    return () unless $header =~ /^\s*bytes\s*=\s*(\d*)\s*-\s*(\d*)\s*$/;    # several ranges, or another unit: the whole file, as allowed
    my ($a, $b) = ($1, $2);
    return () if !length $a && !length $b;
    my ($start, $end);
    if (!length $a) { return undef unless $b > 0 && $size > 0; $start = $b >= $size ? 0 : $size - $b; $end = $size - 1 }
    else { $start = $a + 0; $end = length $b ? ($b >= $size ? $size - 1 : $b + 0) : $size - 1 }
    return undef if $start >= $size || $start > $end;
    return ($start, $end);
}

sub serve ($c, $reader, %o) {
    my $res = $c->res;
    my $h = $res->headers;
    my $size = $reader->size;
    my $name = $o{name} // 'a file';
    $h->accept_ranges('bytes');
    my ($start, $end, $code) = (0, $size - 1, 200);
    my @r = range($c->req->headers->range, $size);
    if (@r == 1 && !defined $r[0]) {
        $h->content_range("bytes */$size");
        $h->remove('Content-Disposition');
        return $c->render(text => "That range is not in the file.\n", status => 416);
    }
    if (@r) { ($start, $end, $code) = (@r, 206); $h->content_range("bytes $start-$end/$size") }
    my $left = $size ? $end - $start + 1 : 0;
    my $first = '';
    my $ok = eval { $reader->seek_to($start); $first = $reader->read($left < PIECE ? $left : PIECE); 1 };
    unless ($ok) {
        my $e = $@ =~ s/\s+$//r;
        $c->app->log->error(($o{log} // "drive") . ": $e");
        $h->remove($_) for qw(Content-Disposition Content-Range Accept-Ranges ETag Last-Modified);
        $h->content_type('text/plain; charset=utf-8');
        return $c->render(text => "$e\n", status => 500);
    }
    $h->content_length($left);
    $res->code($code);
    if ($o{head} || uc($c->req->method) eq 'HEAD' || !$left) { $reader->close; return $c->rendered($code) }
    $left -= length $first;
    my $step;
    $step = sub ($c, @) {
        if ($left <= 0) { undef $step; $reader->close; return }
        my $piece = eval { $reader->read($left < PIECE ? $left : PIECE) };
        if (!defined $piece || !length $piece) {
            my $e = defined $piece ? "the file $name ended early" : ($@ =~ s/\s+$//r);
            $c->app->log->error(($o{log} // "drive") . ": $e (the download was cut off)");
            undef $step; $reader->close;
            if (my $s = Mojo::IOLoop->stream($c->tx->connection // '')) { $s->close }
            return;
        }
        $left -= length $piece;
        return $c->write($piece, $step);
    };
    $c->on(finish => sub { undef $step; $reader->close });
    return $c->write($first, $left > 0 ? $step : sub (@) { undef $step; $reader->close });      # (write marks the answer rendered)
}

1;
