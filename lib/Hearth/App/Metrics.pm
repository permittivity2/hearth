package Hearth::App::Metrics;
use v5.36;
use Time::HiRes ();
use Hearth;

# /metrics on every Hearth daemon, in Prometheus' text exposition format, written here (no dependency:
# the format is a few lines). Counts come from the dispatch hooks, so every request of the app is seen,
# the daemon's own code untouched: requests by method and status class, a latency histogram, requests in
# flight, the build, the process's memory and start. No session, no login on the route -- it is reached
# through nginx only, which lets the metrics node in and nobody else (Hearth::Web). The scrape itself is
# not counted: a counter of what people do, not of what Prometheus does.
#
#   Hearth::App::Metrics::install($app, app => 'notes');     # in startup, before the app's own routes
#   Hearth::App::Metrics::counter($app, 'hearth_notes_shared_total', 'Notes shared by a link.');   # an app's own counter, declared once ...
#   Hearth::App::Metrics::count($app, 'hearth_notes_shared_total');                              # ... and bumped where the thing happens (by one, or by $n)
#   $app->{hearth_metrics}{extra} = sub { "my_gauge 1\n" };  # optional: an app's own lines, appended to the exposition

my @BUCKETS = (0.005, 0.025, 0.1, 0.5, 1, 5);      # seconds: a fast page, a slow one, something wrong
my $PAGE = 4096;                                   # /proc/self/statm counts pages

sub install ($app, %o) {
    my $m = $app->{hearth_metrics} = { app => $o{app} // 'hearth', requests => {}, buckets => { map { $_ => 0 } @BUCKETS }, sum => 0, count => 0, in_flight => 0, start => time, counters => {} };
    $app->hook(before_dispatch => sub ($c) {
        return if $c->req->url->path->to_string eq '/metrics';
        $c->stash('hearth.metrics_t0' => [Time::HiRes::gettimeofday]);
        $m->{in_flight}++;
    });
    $app->hook(after_dispatch => sub ($c) {
        my $t0 = $c->stash('hearth.metrics_t0') or return;    # a scrape, or a request that never reached before_dispatch
        $m->{in_flight}-- if $m->{in_flight} > 0;
        my $dt = Time::HiRes::tv_interval($t0);
        my $status = $c->res->code // 200;
        my $class = int($status / 100) . 'xx';
        my $method = uc($c->req->method // 'GET');
        $method = 'OTHER' unless $method =~ /^(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|PROPFIND|PROPPATCH|REPORT|MKCOL|MOVE|COPY|LOCK|UNLOCK)$/;   # no label from the wire
        $m->{requests}{"$method\t$class"}++;
        for my $b (@BUCKETS) { $m->{buckets}{$b}++ if $dt <= $b }
        $m->{sum} += $dt;
        $m->{count}++;
    });
    $app->routes->get('/metrics')->to(cb => sub ($c) {
        $c->res->headers->content_type('text/plain; version=0.0.4; charset=utf-8');
        $c->res->headers->cache_control('no-store');
        # an app's own gauges: a sub in $m->{extra} returning more exposition text (a failure costs only those lines)
        $c->render(data => render($m) . ($m->{extra} ? (eval { $m->{extra}->() } // '') : ''));
    });
    return $m;
}

# an app's own counters: declared once with the help text the exposition shows (a counter at zero is a counter, not an
# absence, so it is rendered from the moment it is declared), bumped where the thing happens; the app label like the rest
sub counter ($app, $name, $help) { $app->{hearth_metrics}{counters}{$name} = { help => $help, value => 0 }; return }
sub count ($app, $name, $n = 1) { my $c = $app->{hearth_metrics}{counters}{$name} or return undef; $c->{value} += $n; return $c->{value} }

# the exposition text for the counters as they stand
sub render ($m) {
    my $app = _label($m->{app});
    my @l = ("# HELP hearth_http_requests_total Requests answered, by method and status class.", "# TYPE hearth_http_requests_total counter");
    for my $k (sort keys %{ $m->{requests} }) {
        my ($method, $class) = split /\t/, $k;
        push @l, sprintf('hearth_http_requests_total{app="%s",method="%s",status_class="%s"} %d', $app, $method, $class, $m->{requests}{$k});
    }
    for my $name (sort keys %{ $m->{counters} // {} }) {
        my $c = $m->{counters}{$name};
        push @l, "# HELP $name " . _label($c->{help}), "# TYPE $name counter", sprintf('%s{app="%s"} %d', $name, $app, $c->{value});
    }
    push @l, "# HELP hearth_http_request_seconds Time to answer a request.", "# TYPE hearth_http_request_seconds histogram";
    push @l, sprintf('hearth_http_request_seconds_bucket{app="%s",le="%s"} %d', $app, _num($_), $m->{buckets}{$_}) for @BUCKETS;
    push @l, sprintf('hearth_http_request_seconds_bucket{app="%s",le="+Inf"} %d', $app, $m->{count}),
             sprintf('hearth_http_request_seconds_sum{app="%s"} %s', $app, _num($m->{sum})),
             sprintf('hearth_http_request_seconds_count{app="%s"} %d', $app, $m->{count});
    push @l, "# HELP hearth_http_in_flight Requests being answered right now.", "# TYPE hearth_http_in_flight gauge", sprintf('hearth_http_in_flight{app="%s"} %d', $app, $m->{in_flight});
    push @l, "# HELP hearth_build_info The hearthd this daemon runs.", "# TYPE hearth_build_info gauge", sprintf('hearth_build_info{app="%s",version="%s"} 1', $app, _label($Hearth::VERSION));
    push @l, "# HELP process_start_time_seconds When this process started (unix time).", "# TYPE process_start_time_seconds gauge", sprintf('process_start_time_seconds{app="%s"} %d', $app, $m->{start});
    if (defined(my $rss = rss_bytes())) {
        push @l, "# HELP process_resident_memory_bytes Resident memory of this process.", "# TYPE process_resident_memory_bytes gauge", sprintf('process_resident_memory_bytes{app="%s"} %d', $app, $rss);
    }
    return join("\n", @l) . "\n";
}

# the resident set from /proc/self/statm (second field, pages), or undef where there is no /proc
sub rss_bytes {
    open my $fh, '<', '/proc/self/statm' or return undef;
    my $line = <$fh> // '';
    close $fh;
    my (undef, $rss) = split ' ', $line;
    return defined $rss ? $rss * $PAGE : undef;
}

sub _label ($s) { $s //= ''; $s =~ s/([\\"])/\\$1/g; $s =~ s/\n/\\n/g; return $s }
sub _num ($n) { my $s = sprintf('%.6f', $n); $s =~ s/0+$//; $s =~ s/\.$//; return $s }

1;
