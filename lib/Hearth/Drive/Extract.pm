package Hearth::Drive::Extract;
use v5.36;
use Exporter 'import';

our @EXPORT_OK = qw(extract best_created_at keys_catalogue is_sensitive mime_of kind_of rows bar_line EXTRACTOR_VERSION);

# What a file says about itself -- the facts a person searches on that are not in its name: a
# photo's camera, date and keywords, a video's length, a PDF's author and page count, a zip's
# member list. Pure Perl on purpose: Image::ExifTool (one reader over EXIF, XMP, IPTC, QuickTime,
# ID3, PDF and Office properties) and Archive::Zip (a zip's central directory); no media toolchain
# on a host that also holds the mail store. Both are loaded on first use and tolerated absent: a
# node without them indexes names only, it never fails.
#
#   extract($path, mime => 'image/jpeg')  -> { 'image.camera_model' => 'EOS R5', ..., _faces => [ ... ], _tags => [ ... ] }
#   best_created_at($facts)               -> when the file was MADE ('YYYY-MM-DD HH:MM:SS[+hh:mm]') or undef
#   keys_catalogue()                      -> [ { key_name, label, value_kind (text|num|at), sensitive } ] (seeds drive.metadata_keys)
#   is_sensitive($key)                    -> 1 for the owner's-eyes-only facts (a photo's coordinates)
#   rows(\@facts, owner => 1)             -> [ { label, text, sensitive } ]: what the details pane shows (a place only to the owner)
#   bar_line(\@facts)                     -> "taken 2026-08-03 · Test Cam X1" for the quick view's bar, or ''
#   mime_of($name) / kind_of($name)       -> 'image/jpeg' / 'image' (image|video|audio|pdf|doc|archive|undef), by extension
#
# ADVERSARIAL INPUT, ALWAYS. These bytes came from strangers (a photo from a friend, a PDF from an
# email): a wall-clock alarm around every extraction, a size ceiling before it starts, a cap on
# every value, no shell anywhere, and every failure means "a file without metadata", never an error.
# A key's type is the key's (the catalogue says text, num or at), so a value is coerced by what its
# key is, never by what it looks like. The tag map differs from the old fleet's in one place on
# purpose: keywords are the file's own words for a photo, a video or a song (Keywords, XPKeywords,
# the XMP subject list, merged) and a document property for a document -- the old map let the
# document's Keywords silently replace the photo's.
#
# Faces come as structured records (the three standards -- MWG regions, Microsoft People Tags, IPTC
# PersonInImage -- are index-aligned arrays; the box is a fraction of the image, x,y at its centre)
# and so does the tag tree (HierarchicalSubject, "Places|USA|Utah|Moab": a search for "Utah" finds it,
# not only the leaf). Bump EXTRACTOR_VERSION when the map or a transform changes: the sweep then
# reads again only the files below it.
use constant {
    EXTRACTOR_VERSION => 1,
    MAX_BYTES   => 8 * 1024 * 1024 * 1024,   # rejects the absurd; the alarm is the real bound (ExifTool reads headers)
    TIMEOUT_S   => 10,
    MAX_TEXT    => 400,
    MAX_MEMBERS => 60,
    MAX_FACES   => 100,
    MAX_TAGS    => 200,
};

my ($HAVE_EXIFTOOL, $HAVE_ZIP);
sub have_exiftool () { return $HAVE_EXIFTOOL //= (eval { require Image::ExifTool; 1 } ? 1 : 0) }
sub have_zip ()      { return $HAVE_ZIP      //= (eval { require Archive::Zip; 1 } ? 1 : 0) }

# ---- the catalogue: key, what a person calls it, value kind, sensitive --------------------------
my @KEYS = (
    [ 'media.width',           'Width',             'num',  0 ],
    [ 'media.height',          'Height',            'num',  0 ],
    [ 'media.duration_s',      'Duration',          'num',  0 ],
    [ 'media.created_at',      'Created',           'at',   0 ],
    [ 'media.bitrate',         'Bitrate',           'num',  0 ],
    [ 'image.camera_make',     'Camera make',       'text', 0 ],
    [ 'image.camera_model',    'Camera',            'text', 0 ],
    [ 'image.lens',            'Lens',              'text', 0 ],
    [ 'image.taken_at',        'Taken',             'at',   0 ],
    [ 'image.orientation',     'Orientation',       'num',  0 ],
    [ 'image.iso',             'ISO',               'num',  0 ],
    [ 'image.f_number',        'Aperture',          'num',  0 ],
    [ 'image.exposure_s',      'Exposure',          'num',  0 ],
    [ 'image.focal_length_mm', 'Focal length',      'num',  0 ],
    [ 'image.keywords',        'Keywords',          'text', 0 ],
    [ 'image.description',     'Description',       'text', 0 ],
    [ 'gps.latitude',          'Latitude',          'num',  1 ],
    [ 'gps.longitude',         'Longitude',         'num',  1 ],
    [ 'gps.altitude_m',        'Altitude',          'num',  1 ],
    [ 'video.codec',           'Video codec',       'text', 0 ],
    [ 'video.frame_rate',      'Frame rate',        'num',  0 ],
    [ 'audio.artist',          'Artist',            'text', 0 ],
    [ 'audio.album',           'Album',             'text', 0 ],
    [ 'audio.title',           'Track title',       'text', 0 ],
    [ 'audio.year',            'Year',              'num',  0 ],
    [ 'doc.title',             'Title',             'text', 0 ],
    [ 'doc.author',            'Author',            'text', 0 ],
    [ 'doc.subject',           'Subject',           'text', 0 ],
    [ 'doc.keywords',          'Keywords',          'text', 0 ],
    [ 'doc.page_count',        'Pages',             'num',  0 ],
    [ 'doc.word_count',        'Words',             'num',  0 ],
    [ 'doc.producer',          'Produced by',       'text', 0 ],
    [ 'doc.creator',           'Created by',        'text', 0 ],
    [ 'doc.created_at',        'Document created',  'at',   0 ],
    [ 'doc.modified_at',       'Document modified', 'at',   0 ],
    [ 'archive.member_count',  'Files inside',      'num',  0 ],
    [ 'archive.members',       'Contents',          'text', 0 ],
);
my %KIND = map { $_->[0] => $_->[2] } @KEYS;
my %SENSITIVE = map { $_->[0] => 1 } grep { $_->[3] } @KEYS;
my %LABEL = map { $_->[0] => $_->[1] } @KEYS;
my %ORDER; @ORDER{ map { $_->[0] } @KEYS } = (0 .. $#KEYS);
sub keys_catalogue () { return [ map { { key_name => $_->[0], label => $_->[1], value_kind => $_->[2], sensitive => $_->[3] } } @KEYS ] }
sub is_sensitive ($key) { return $SENSITIVE{ $key // '' } ? 1 : 0 }
sub label_of ($key) { return $LABEL{$key} // $key }
sub order_of ($key) { return $ORDER{$key} // 999 }
sub kind_of_key ($key) { return $KIND{$key} }

# ---- by extension: the mime type and the kind (a file's content is never sniffed here) ------------
my %EXT;
$EXT{$_} = [ 'image', 'image/' . ($_ eq 'jpg' ? 'jpeg' : $_ eq 'tif' ? 'tiff' : $_) ] for qw(jpg jpeg png gif webp heic heif avif tif tiff bmp);
$EXT{$_} = [ 'image', 'image/x-' . $_ ] for qw(dng cr2 cr3 nef arw raf orf rw2);
$EXT{svg} = [ 'image', 'image/svg+xml' ];
$EXT{$_} = [ 'video', "video/$_" ] for qw(mp4 webm mpeg);
@EXT{qw(mpg m4v mov avi mkv mts m2ts 3gp wmv)} = map { [ 'video', $_ ] } qw(video/mpeg video/mp4 video/quicktime video/x-msvideo video/x-matroska video/mp2t video/mp2t video/3gpp video/x-ms-wmv);
@EXT{qw(mp3 m4a flac ogg opus wav aac wma aiff)} = map { [ 'audio', $_ ] } qw(audio/mpeg audio/mp4 audio/flac audio/ogg audio/opus audio/wav audio/aac audio/x-ms-wma audio/aiff);
$EXT{pdf} = [ 'pdf', 'application/pdf' ];
@EXT{qw(doc docx odt rtf txt md csv xls xlsx ods ppt pptx odp epub)} = map { [ 'doc', $_ ] } (
    'application/msword', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', 'application/vnd.oasis.opendocument.text', 'application/rtf',
    'text/plain', 'text/markdown', 'text/csv', 'application/vnd.ms-excel', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'application/vnd.oasis.opendocument.spreadsheet', 'application/vnd.ms-powerpoint', 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
    'application/vnd.oasis.opendocument.presentation', 'application/epub+zip');
$EXT{zip} = [ 'archive', 'application/zip' ];
my %PLAIN = map { $_ => 1 } qw(txt md csv);          # a document kind with nothing for ExifTool to read
sub _ext ($name) { return lc(($name // '') =~ /\.([A-Za-z0-9]{1,5})\z/ ? $1 : '') }
sub mime_of ($name) { my $e = $EXT{ _ext($name) } or return undef; return $e->[1] }
sub kind_of ($name) { my $e = $EXT{ _ext($name) } or return undef; return $e->[0] }
# does a file of this name have anything to read? (everything the table knows, but plain text)
sub readable ($name) { my $e = _ext($name); return ($EXT{$e} && !$PLAIN{$e}) ? 1 : 0 }

# ---- values: what a stranger's bytes may become -----------------------------------------------------
# ExifTool dates are 'YYYY:MM:DD HH:MM:SS' with an optional offset; QuickTime files carry a real
# '0000:00:00 00:00:00', which Postgres would take as nothing sane. A date without an offset is the camera's wall
# clock and is kept as such (stored as UTC, shown as UTC): "taken 09:37" is what the camera said.
sub _at ($v) {
    return undef unless defined $v && !ref $v;
    return undef unless $v =~ /\A\s*(\d{4})[:-](\d{2})[:-](\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?\s*(Z|[+-]\d{2}:?\d{2})?\s*\z/;
    my ($Y, $M, $D, $h, $m, $s, $off) = ($1, $2, $3, $4, $5, $6, $7 // '');
    return undef if $Y < 1000 || $M < 1 || $M > 12 || $D < 1 || $D > 31 || $h > 23 || $m > 59 || $s > 60;
    $off = '+00:00' if $off eq '' || $off eq 'Z';
    $off =~ s/^([+-]\d{2})(\d{2})$/$1:$2/;
    return "$Y-$M-$D $h:$m:$s$off";
}
# a number, or nothing: an exponent is matched on purpose ('1e400' must not become 1)
sub _num ($v) {
    return undef unless defined $v && !ref $v;
    return undef unless $v =~ /\A\s*([+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/;
    my $n = $1 + 0;
    return undef unless $n == $n && abs($n) < 1e15;
    return $n;
}
sub _text ($v) {
    return undef unless defined $v;
    if (ref $v eq 'ARRAY') { my @p = grep { defined && !ref && length } @$v; return undef unless @p; $v = join ', ', @p }
    return undef if ref $v;
    $v =~ s/\0//g; $v =~ s/[\x00-\x1f\x7f]+/ /g; $v =~ s/\s+/ /g; $v =~ s/\A\s+|\s+\z//g;
    return undef unless length $v;
    return length($v) > MAX_TEXT ? substr($v, 0, MAX_TEXT) . "\x{2026}" : $v;
}
# factory placeholders in a description are not descriptions (matched whole, description only)
my %PLACEHOLDER = map { $_ => 1 } ('default', 'olympus digital camera', 'exif_jpeg_picture', 'exif_jpeg_420', 'samsungcamera', 'digital camera', 'camera');
sub _coerce ($key, $v) {
    my $kind = $KIND{$key} // 'text';
    return _num($v) if $kind eq 'num';
    return _at($v)  if $kind eq 'at';
    my $t = _text($v);
    return undef if defined $t && $key eq 'image.description' && $PLACEHOLDER{ lc $t };
    return $t;
}
sub _list ($v) { return () unless defined $v; return ref $v eq 'ARRAY' ? @$v : ($v) }

# ExifTool tag -> key, for what is the same in every kind of file
my %TAG = (
    ImageWidth => 'media.width', ImageHeight => 'media.height', Duration => 'media.duration_s', AvgBitrate => 'media.bitrate',
    Make => 'image.camera_make', Model => 'image.camera_model', LensModel => 'image.lens', DateTimeOriginal => 'image.taken_at',
    Orientation => 'image.orientation', ISO => 'image.iso', FNumber => 'image.f_number', ExposureTime => 'image.exposure_s', FocalLength => 'image.focal_length_mm',
    ImageDescription => 'image.description', 'Caption-Abstract' => 'image.description',
    GPSLatitude => 'gps.latitude', GPSLongitude => 'gps.longitude', GPSAltitude => 'gps.altitude_m',
    CompressorName => 'video.codec', VideoFrameRate => 'video.frame_rate',
    Artist => 'audio.artist', Album => 'audio.album', Year => 'audio.year',
    Title => 'doc.title', Subject => 'doc.subject', PageCount => 'doc.page_count', Words => 'doc.word_count',
    Producer => 'doc.producer', Creator => 'doc.creator', CreateDate => 'doc.created_at', ModifyDate => 'doc.modified_at',
);
my @TAGS = sort keys %TAG;

# ---- the zip: the member list makes "the zip with the invoice in it" findable ---------------------
sub _zip_members ($path) {
    return {} unless have_zip();
    no warnings 'once';
    local $Archive::Zip::ErrorHandler = sub { };      # a bad archive is a status, not a line on stderr
    my $zip = Archive::Zip->new;
    return {} unless $zip->read($path) == Archive::Zip::AZ_OK();
    my @names = map { $_->fileName } $zip->members;
    my %o = ('archive.member_count' => scalar @names);
    my $j = _text(join ' ', @names > MAX_MEMBERS ? @names[0 .. MAX_MEMBERS - 1] : @names);
    $o{'archive.members'} = $j if defined $j;
    return \%o;
}

# ---- showing facts: what a person reads, from [ { key, label, kind, value, sensitive } ] (Hearth::Drive::Index::facts) ----
sub _num_text ($n, $dp = 4) { my $t = sprintf("%.${dp}f", $n); $t =~ s/\.?0+$// if $t =~ /\./; return $t }
sub _hms ($s) { $s = int($s + 0.5); my ($h, $m) = (int($s / 3600), int($s / 60) % 60); return $h ? sprintf('%d:%02d:%02d', $h, $m, $s % 60) : sprintf('%d:%02d', $m, $s % 60) }
sub rows ($facts, %o) {
    my %f = map { $_->{key} => $_->{value} } grep { $o{owner} || !$_->{sensitive} } @$facts;
    my @out;
    my %done;
    my $add = sub ($label, $text, $sens = 0) { push @out, { label => $label, text => $text, sensitive => $sens } };
    for my $r (sort { order_of($a->{key}) <=> order_of($b->{key}) } @$facts) {
        my ($k, $v) = @$r{qw(key value)};
        next if $done{$k}++ || !defined $v || ($r->{sensitive} && !$o{owner});
        if ($k eq 'media.width')  { $add->('Dimensions', _num_text($v) . ' x ' . _num_text($f{'media.height'} // 0)) if defined $f{'media.height'}; $done{'media.height'}++; next }
        if ($k eq 'media.height') { next if $done{'media.width'}; next }
        if ($k eq 'media.duration_s') { $add->('Duration', _hms($v)); next }
        if ($k eq 'media.bitrate')    { $add->('Bitrate', _num_text($v / 1000) . ' kbps'); next }
        if ($k eq 'image.orientation') { next }
        if ($k eq 'image.iso')        { $add->('ISO', _num_text($v)); next }
        if ($k eq 'image.f_number')   { $add->('Aperture', 'f/' . _num_text($v)); next }
        if ($k eq 'image.exposure_s') { $add->('Exposure', $v > 0 && $v < 1 ? '1/' . int(1 / $v + 0.5) . ' s' : _num_text($v) . ' s'); next }
        if ($k eq 'image.focal_length_mm') { $add->('Focal length', _num_text($v) . ' mm'); next }
        if ($k eq 'video.frame_rate') { $add->('Frame rate', _num_text($v) . ' fps'); next }
        if ($k eq 'gps.latitude')  { $add->('Place', _num_text($v, 6) . ', ' . _num_text($f{'gps.longitude'}, 6), 1) if defined $f{'gps.longitude'}; $done{'gps.longitude'}++; next }
        if ($k eq 'gps.longitude') { next }
        if ($k eq 'gps.altitude_m') { $add->('Altitude', _num_text($v) . ' m', 1); next }
        if ($k eq 'archive.members') { next }
        $add->($r->{label}, $r->{kind} eq 'num' ? _num_text($v) : $r->{kind} eq 'at' ? ($v =~ s/\+00:00$//r =~ s/ 00:00:00$//r) : $v);
    }
    return \@out;
}
sub bar_line ($facts) {
    my %f = map { $_->{key} => $_->{value} } grep { !$_->{sensitive} } @$facts;
    my @p;
    push @p, 'taken ' . substr($f{'image.taken_at'}, 0, 10) if defined $f{'image.taken_at'};
    my $cam = $f{'image.camera_model'} // $f{'image.camera_make'};
    push @p, $cam if defined $cam;
    return join " \x{b7} ", @p;
}

# ---- entry: never dies ---------------------------------------------------------------------------------
sub extract ($path, %o) {
    my $mime = lc($o{mime} // mime_of($path) // '');
    return {} unless defined $path && length $path;
    my $size = -s $path;
    return {} unless defined $size && $size > 0 && $size <= MAX_BYTES;
    my %out;
    my $ok = eval {
        local $SIG{ALRM} = sub { die "extract timeout\n" };
        alarm TIMEOUT_S;
        if ($mime eq 'application/zip' || $mime eq 'application/x-zip-compressed') { %out = %{ _zip_members($path) } }
        elsif (have_exiftool()) {
            # PrintConv off: 45.337 and 0.0125, not q{45 deg 20' 14.34" N} and '1/80'. Duplicates off: the second
            # GPSLatitude has lost its hemisphere sign. No tag list: composite tags (Duration, VideoFrameRate) are
            # derived from tags a list would hide; ExifTool reads headers only, the alarm is the bound.
            my $et = Image::ExifTool->new;
            $et->Options(PrintConv => 0, Duplicates => 0, Composite => 1, FastScan => 0, Charset => 'UTF8');
            my $info = $et->ImageInfo($path);
            my $media = $mime =~ m{^(?:image|video|audio)/} ? 1 : 0;
            for my $tag (@TAGS) {
                my $key = $TAG{$tag};
                next if exists $out{$key};
                my $v = _coerce($key, $info->{$tag});
                $out{$key} = $v if defined $v;
            }
            # the author: PDF says Author, Office and OpenDocument say Creator
            my $author = _text($info->{Author}) // ($mime =~ m{officedocument|opendocument|msword|epub} ? _text($info->{Creator}) : undef);
            if (defined $author) { $out{'doc.author'} = $author; delete $out{'doc.creator'} if $mime =~ m{officedocument|opendocument|msword|epub} }
            # keywords: the file's own words, merged and de-duplicated; a photo's or a document's by what the file is
            my (%seen, @kw);
            for my $raw (map { _list($info->{$_}) } qw(Keywords XPKeywords)) {
                for my $w (map { split /\s*;\s*|\s*,\s*/, (defined $_ && !ref $_ ? $_ : '') } ($raw)) { my $t = _text($w); push @kw, $t if defined $t && !$seen{lc $t}++ }
            }
            for my $w (_list($info->{Subject})) { my $t = $media ? _text($w) : undef; push @kw, $t if defined $t && !$seen{lc $t}++ }
            if (@kw) { my $j = _text(\@kw); $out{$media ? 'image.keywords' : 'doc.keywords'} = $j if defined $j }
            if ($media) {
                delete $out{'doc.subject'};
                # a photo's CreateDate is its taken-at; a video's or song's is when it was created
                my $cd = delete $out{'doc.created_at'};
                if (defined $cd) { if ($mime =~ m{^image/}) { $out{'image.taken_at'} //= $cd } else { $out{'media.created_at'} = $cd } }
                $out{'video.codec'} //= _text($info->{CompressorID}) if defined $info->{CompressorID};
                if ($mime =~ m{^audio/}) { my $t = _text($info->{Title}); $out{'audio.title'} = $t if defined $t }
                delete @out{qw(doc.title doc.author doc.producer doc.creator doc.modified_at doc.page_count doc.word_count)};
                delete @out{qw(audio.artist audio.album audio.year audio.title)} if $mime !~ m{^audio/} && $mime !~ m{^video/};
                delete @out{qw(image.camera_make image.camera_model image.lens image.iso image.f_number image.exposure_s image.focal_length_mm image.orientation)} if $mime =~ m{^audio/};
                # DJI writes its capture mode into the keywords field ('single', 'smart' ...): real settings, wrong field
                delete $out{'image.keywords'} if defined $out{'image.keywords'} && ($info->{Make} // '') =~ /\bDJI\b/i
                    && $out{'image.keywords'} =~ /\A(?:single|smart|burst|aeb|hdr|hyperlight|timed|interval|pano(?:rama)?|night)\z/i;
                my ($faces, $tags) = (_faces($info), _tags($info));
                $out{_faces} = $faces if @$faces;
                $out{_tags}  = $tags if @$tags;
            }
            # a place is both coordinates, in range, or nothing
            delete @out{qw(gps.latitude gps.longitude)} if defined $out{'gps.latitude'} && defined $out{'gps.longitude'} && (abs($out{'gps.latitude'}) > 90 || abs($out{'gps.longitude'}) > 180);
            delete @out{qw(gps.latitude gps.longitude gps.altitude_m)} unless defined $out{'gps.latitude'} && defined $out{'gps.longitude'};
        }
        alarm 0;
        1;
    };
    alarm 0;
    return {} unless $ok;
    delete $out{$_} for grep { !/^_/ && !defined $out{$_} } keys %out;
    return \%out;
}

# Tagged faces: index-aligned arrays (face N is name N with box N), the box a fraction of the image with x,y at the
# centre (MWG). A region may have no name (an unnamed face) and is kept; a half-written box is no box.
sub _faces ($info) {
    my @names = _list($info->{RegionName});
    @names = _list($info->{RegionPersonDisplayName}) unless @names;
    @names = _list($info->{PersonInImage}) unless @names;
    return [] unless @names;
    my @type = _list($info->{RegionType});
    my @box = map { [ _list($info->{$_}) ] } qw(RegionAreaX RegionAreaY RegionAreaW RegionAreaH);
    my @out;
    for my $i (0 .. $#names) {
        last if @out >= MAX_FACES;
        my %f = (name => _text($names[$i]), type => (_text($type[$i]) // 'Face'));
        my @b = map { _num($_->[$i]) } @box;
        @f{qw(x y w h)} = @b if 4 == grep { defined && $_ >= 0 && $_ <= 1 } @b;
        next unless defined $f{name} || defined $f{x};
        push @out, \%f;
    }
    return \@out;
}

# The tag tree a person built in their photo manager: paths with '|', de-duplicated (case-insensitively), as paths
sub _tags ($info) {
    my (@out, %seen);
    for my $raw (_list($info->{HierarchicalSubject})) {
        last if @out >= MAX_TAGS;
        my $p = _text($raw) // next;
        $p =~ s/\s*\|\s*/|/g; $p =~ s/\A\|+|\|+\z//g;
        next unless length $p && !$seen{lc $p}++;
        push @out, $p;
    }
    return \@out;
}

# the best "when was this made": the photo's own date beats the upload's by years
sub best_created_at ($m) { return $m->{'image.taken_at'} // $m->{'media.created_at'} // $m->{'doc.created_at'} }

1;
