#!/usr/bin/env perl
#
#  perl-shop -- a Perl port of OWASP Juice Shop.
#
#  THIS APPLICATION IS INTENTIONALLY INSECURE ON PURPOSE.
#  Every "bug" below is a deliberate, documented vulnerability. Do not deploy
#  it anywhere reachable from a network you care about. See README.md.
#
use strict;
use warnings;
use HTTP::Daemon;
use HTTP::Status;
use HTTP::Response;
use HTTP::Tiny;
use URI::Escape qw(uri_unescape uri_escape);
use DBI;
use JSON::PP;
use Digest::MD5 qw(md5_hex);
use Digest::SHA qw(hmac_sha256);
use MIME::Base64 qw(encode_base64 decode_base64);
use Storable qw(thaw nfreeze);
use File::Basename qw(dirname);
use FindBin;
use lib "$FindBin::Bin/lib";
use PerlShop::Vendor::Sanitizer;

our $VERSION = '0.1.0';
my $ROOT = $FindBin::Bin;
my $DBFILE = "$ROOT/data/juiceshop.sqlite";

# vuln-path 01: file-scope
# VULN: hardcoded, guessable signing secret (A02 cryptographic failures).
my $JWT_SECRET = 'juiceshopissupersecret';

# Ceiling on any single response body or entity expansion. Not a security
# control for the shop's own vulnerabilities -- it only stops a request from
# eating the host's memory, which no challenge here depends on. Raise it if you
# want the unbounded behaviour and can afford to restart the box.
my $MAXEXPAND = 20_000_000;
# vuln-path 02: file-scope
# VULN: secrets in source, exposed again via /rest/admin/application-configuration.
my %CONFIG = (
    application   => { name => 'perl-shop', logo => 'JuiceShop_Logo.png', welcomeBanner => 1 },
    ctf           => { showFlagsInNotifications => 1 },
    authentication=> { jwtSecret => $JWT_SECRET, tokenLifetimeSeconds => 0 },
    payment       => { stripeSecretKey => 'sk_test_51Hh4nOTaRealLookingKeyButFake00', currency => 'USD' },
    smtp          => { host => 'mail.juice-sh.op', user => 'noreply@juice-sh.op', pass => 'M0nkeyBusiness!' },
);

my $json = JSON::PP->new->canonical->pretty->allow_nonref;

# Origin of the request being handled, reflected back by json_response.
our $CURRENT_ORIGIN = '*';

#--------------------------------------------------------------- database ----
sub db {
    my $dbh = DBI->connect("dbi:SQLite:dbname=$DBFILE", '', '',
        { RaiseError => 1, AutoCommit => 1, sqlite_unicode => 1 });
    return $dbh;
}

sub seed {
    mkdir dirname($DBFILE) unless -d dirname($DBFILE);
    unlink $DBFILE if -e $DBFILE;
    my $dbh = db();
    $dbh->do($_) for split /;\s*\n/, <<'SQL';
CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, password TEXT, role TEXT DEFAULT 'customer',
  deluxe INTEGER DEFAULT 0, security_question TEXT, security_answer TEXT, profile_image TEXT, deleted INTEGER DEFAULT 0);
CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, description TEXT, price REAL, image TEXT, deleted INTEGER DEFAULT 0);
CREATE TABLE reviews (id INTEGER PRIMARY KEY, product_id INTEGER, author TEXT, message TEXT);
CREATE TABLE baskets (id INTEGER PRIMARY KEY, user_id INTEGER, coupon TEXT);
CREATE TABLE basket_items (id INTEGER PRIMARY KEY, basket_id INTEGER, product_id INTEGER, quantity INTEGER);
CREATE TABLE feedback (id INTEGER PRIMARY KEY, user_id INTEGER, comment TEXT, rating INTEGER);
CREATE TABLE cards (id INTEGER PRIMARY KEY, user_id INTEGER, holder TEXT, number TEXT, expires TEXT);
CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, total REAL, delivered INTEGER DEFAULT 0, tracking TEXT)
SQL

    # vuln-path 03: seed
    # VULN: passwords stored as unsalted MD5 (A02).
    my @users = (
        ['admin@juice-sh.op',      'admin123',                   'admin',    1, 'Your eldest siblings middle name?', 'Dub'],
        ['jim@juice-sh.op',        'ncc-1701',                   'customer', 0, 'Your eldest siblings middle name?', 'Samuel'],
        ['bender@juice-sh.op',     'OhG0dPlease1nsertLiquor!',   'customer', 1, 'Company you first worked for?',     'Planet Express'],
        ['mc.safesearch@juice-sh.op','Mr. N00dles',              'customer', 0, 'Your favorite movie?',              'Nineteen Eighty-Four'],
        ['amy@juice-sh.op',        'K1f.....................',   'customer', 0, 'Name of your favorite pet?',        'Mr. Sparkles'],
        ['accountant@juice-sh.op', 'i am an awesome accountant', 'accounting',0,'Your favorite book?',               'Ledgers'],
        ['support@juice-sh.op',    'J6aVjTgOpRs@?5l!Zkq2AYnCE@RF$P', 'customer',0,'Your favorite movie?',           'Office Space'],
    );
    my $i = 0;
    for my $u (@users) {
        $i++;
        $dbh->do('INSERT INTO users (id,email,password,role,deluxe,security_question,security_answer,profile_image) VALUES (?,?,?,?,?,?,?,?)',
            undef, $i, $u->[0], md5_hex($u->[1]), $u->[2], $u->[3], $u->[4], $u->[5], 'default.svg');
        $dbh->do('INSERT INTO baskets (id,user_id) VALUES (?,?)', undef, $i, $i);
    }
    $dbh->do('INSERT INTO cards (user_id,holder,number,expires) VALUES (?,?,?,?)',
        undef, 1, 'Admin', '4111111111111111', '2080-12');
    $dbh->do('INSERT INTO cards (user_id,holder,number,expires) VALUES (?,?,?,?)',
        undef, 2, 'Jim', '5555555555554444', '2079-11');

    my @products = (
        ['Apple Juice (1000ml)',   'Pressed this morning, bottled before lunch.', 1.99, 'apple_juice.jpg'],
        ['Orange Juice (1000ml)',  'Pulp optional, vitamins mandatory.', 2.99, 'orange_juice.jpg'],
        ['Eggfruit Juice (500ml)', 'An acquired taste, loyally acquired by three customers.', 8.99, 'eggfruit_juice.jpg'],
        ['Raspberry Juice (1000ml)','Tart, red, and suspiciously popular with developers.', 4.99, 'raspberry_juice.jpg'],
        ['Lemon Juice (500ml)',    'Half a litre of pure regret and vitamin C.', 2.99, 'lemon_juice.jpg'],
        ['Banana Juice (1000ml)',  'Thick enough to stand a straw up in.', 1.99, 'banana_juice.jpg'],
        ['Melon Bike (Comeback-Product 2018 Edition)','A bicycle. Made of melon. We do not take questions.', 2999, 'melon_bike.jpg'],
        ['Permafrost 2020 Edition','Glacial meltwater, bottled at considerable expense.', 9999.99, 'permafrost.jpg'],
        ['perl-shop T-Shirt',      'Cotton, printed with a camel. Runs small.', 22.49, 'tshirt.jpg'],
        ['perl-shop Logo (3D-printed)','Printed in one piece, warped in two places.', 99.99, 'logo_3d.jpg'],
        ['Christmas Super-Surprise-Box (2014 Edition)','Ten bottles we could not otherwise shift.', 29.99, 'xmas.jpg'],
        ['Rippertuer Special Juice','Herbs, water, and an unlisted fourteenth ingredient.', 16.99, 'rippertuer.jpg'],
        # vuln-path 04: seed
        # VULN: stored XSS seeded into a product description (A03).
        ['Juice Shop Coupon Finder','Get free coupons! <iframe src="javascript:alert(`xss`)"></iframe>', 0.01, 'coupon.jpg'],
        # vuln-path 05: seed
        # VULN: sensitive/unreleased item exposed by SQLi on the search endpoint.
        ['Hueteroneel (secret recipe)','Secret, unreleased product. Internal URL: http://localhost:3000/ftp/secret-recipe.md', 49.99, 'secret.jpg'],
    );
    my $pid = 0;
    for my $p (@products) {
        $pid++;
        $dbh->do('INSERT INTO products (id,name,description,price,image,deleted) VALUES (?,?,?,?,?,?)',
            undef, $pid, @$p, ($p->[0] =~ /Hueteroneel/ ? 1 : 0));
    }
    $dbh->do('INSERT INTO reviews (product_id,author,message) VALUES (?,?,?)',
        undef, 1, 'jim@juice-sh.op', 'One of my favorites!');
    $dbh->do('INSERT INTO reviews (product_id,author,message) VALUES (?,?,?)',
        undef, 2, 'admin@juice-sh.op', 'Fresh from the press.');
    $dbh->disconnect;
    print "seeded $DBFILE\n";
}

#---------------------------------------------------------------- helpers ----
sub b64url   { my $s = encode_base64($_[0], ''); $s =~ tr{+/}{-_}; $s =~ s/=+$//; $s }
sub unb64url { my $s = shift; $s =~ tr{-_}{+/}; $s .= '=' x ((4 - length($s) % 4) % 4); decode_base64($s) }

sub make_token {
    my ($user) = @_;
    my $hdr = b64url($json->encode({ alg => 'HS256', typ => 'JWT' }));
    # vuln-path 06: make_token
    # VULN: no expiry claim is set, so tokens are valid forever.
    my $pay = b64url($json->encode({ id => $user->{id}, email => $user->{email}, role => $user->{role} }));
    my $sig = b64url(hmac_sha256("$hdr.$pay", $JWT_SECRET));
    return "$hdr.$pay.$sig";
}

sub verify_token {
    my ($tok) = @_;
    return undef unless $tok;
    my ($hdr, $pay, $sig) = split /\./, $tok, 3;
    return undef unless defined $pay;
    my $header  = eval { $json->decode(unb64url($hdr)) } or return undef;
    my $payload = eval { $json->decode(unb64url($pay)) } or return undef;
    # vuln-path 07: verify_token
    # VULN: the "none" algorithm is honoured, so anyone can forge any identity.
    return $payload if lc($header->{alg} // '') eq 'none';
    my $want = b64url(hmac_sha256("$hdr.$pay", $JWT_SECRET));
    return $payload if defined $sig && $sig eq $want;
    return undef;
}

sub parse_qs {
    my ($str) = @_;
    my %p;
    for my $pair (split /&/, ($str // q{})) {
        my ($k, $v) = split /=/, $pair, 2;
        next unless defined $k && length $k;
        for ($k, $v) { next unless defined; tr/+/ /; $_ = uri_unescape($_); }
        $p{$k} = defined $v ? $v : '';
    }
    return \%p;
}

# A request context: params (query + body merged), cookies, current user.
sub context {
    my ($req) = @_;
    my $uri    = $req->uri;
    my $params = parse_qs($uri->query);
    my $body   = $req->content // '';
    my $ctype  = $req->header('Content-Type') // '';
    if ($ctype =~ m{application/json} && length $body) {
        my $data = eval { $json->decode($body) };
        # vuln-path 08: context
        # VULN (mass assignment): every JSON key becomes a parameter, including
        # ones the form never shows, e.g. "role".
        @{$params}{ keys %$data } = values %$data if ref $data eq 'HASH';
    } elsif (length $body) {
        my $form = parse_qs($body);
        @{$params}{ keys %$form } = values %$form;
    }
    my %cookies;
    for my $c (split /;\s*/, ($req->header('Cookie') // '')) {
        my ($k, $v) = split /=/, $c, 2;
        $cookies{$k} = uri_unescape($v // '') if defined $k;
    }
    my $tok = $cookies{token};
    if (my $auth = $req->header('Authorization')) { $tok = $1 if $auth =~ /^Bearer\s+(.*)$/i }
    my $claims = verify_token($tok);
    my $user;
    if ($claims && $claims->{id}) {
        $user = db()->selectrow_hashref('SELECT * FROM users WHERE id = ?', undef, $claims->{id});
        # vuln-path 09: context
        # VULN: the role is taken from the token, not from the database, so a
        # forged ("alg":"none") token can claim role=admin.
        $user->{role} = $claims->{role} if $user && $claims->{role};
    }
    return { req => $req, p => $params, cookies => \%cookies, user => $user, token => $tok };
}

sub html_response {
    my ($body, %opt) = @_;
    my $res = HTTP::Response->new($opt{status} // 200);
    $res->header('Content-Type' => 'text/html; charset=utf-8');
    # vuln-path 10: html_response
    # VULN: no CSP, no X-Frame-Options, no X-Content-Type-Options.
    $res->header('X-Powered-By' => "perl-shop/$VERSION Perl/$]");
    $res->push_header('Set-Cookie' => $_) for @{ $opt{cookies} || [] };
    $res->content($body);
    return $res;
}

sub json_response {
    my ($data, %opt) = @_;
    my $res = HTTP::Response->new($opt{status} // 200);
    $res->header('Content-Type' => 'application/json');
    # vuln-path 11: json_response
    # VULN: the requesting origin is reflected and credentials are allowed, so
    # any site your browser visits can read these responses as you.  A literal
    # "*" would be ignored by browsers for credentialed requests; reflecting is
    # what makes this exploitable rather than decorative.
    $res->header('Access-Control-Allow-Origin' => $CURRENT_ORIGIN);
    $res->header('Access-Control-Allow-Credentials' => 'true');
    $res->header('Vary' => 'Origin');
    $res->push_header('Set-Cookie' => $_) for @{ $opt{cookies} || [] };
    $res->content($json->encode($data));
    return $res;
}

sub redirect_to {
    my ($loc, %opt) = @_;
    my $res = HTTP::Response->new(302);
    $res->header(Location => $loc);
    $res->push_header('Set-Cookie' => $_) for @{ $opt{cookies} || [] };
    $res->content('');
    return $res;
}

sub wants_json { my $c = shift; ($c->{req}->header('Accept') // '') =~ m{application/json} }

#------------------------------------------------------------------ views ----
sub layout {
    my ($ctx, $title, $inner) = @_;
    my $u = $ctx->{user};
    my $nav = $u
        ? qq{<span class="who">$u->{email} ($u->{role})</span>
             <a href="/basket">Your Basket</a> <a href="/profile">Profile</a> <a href="/logout">Log out</a>}
        : q{<a href="/login">Log in</a> <a href="/register">Register</a>};
    # NOTE: $title and $inner are interpolated raw. That is the point.
    return <<"HTML";
<!doctype html><html><head><meta charset="utf-8"><title>$title | perl-shop</title>
<style>
 body{font-family:system-ui,sans-serif;margin:0;background:#f4f4f4;color:#222}
 header{background:#3b3b3b;color:#fff;padding:.8rem 1.2rem;display:flex;gap:1rem;align-items:center}
 header a{color:#ffd54f;text-decoration:none;margin-left:.8rem}
 header .brand{font-weight:700;font-size:1.2rem;flex:0 0 auto}
 header form{flex:1}
 header input[name=q]{width:60%;padding:.4rem}
 .who{opacity:.8;font-size:.85rem}
 main{max-width:1000px;margin:1.5rem auto;padding:0 1rem}
 .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:1rem}
 .card{background:#fff;border-radius:8px;padding:1rem;box-shadow:0 1px 3px rgba(0,0,0,.15)}
 .price{color:#2e7d32;font-weight:700}
 input,textarea,select{font:inherit}
 .f{display:block;margin:.4rem 0;padding:.45rem;width:100%;max-width:420px;box-sizing:border-box}
 button{padding:.5rem 1rem;background:#3b3b3b;color:#ffd54f;border:0;border-radius:4px;cursor:pointer}
 .err{background:#ffcdd2;padding:.6rem;border-radius:4px}
 .ok{background:#c8e6c9;padding:.6rem;border-radius:4px}
 table{border-collapse:collapse;width:100%;background:#fff}
 td,th{border:1px solid #ddd;padding:.4rem;text-align:left;font-size:.9rem}
</style></head><body>
<header><span class="brand">perl-shop</span>
 <form action="/search"><input name="q" placeholder="Search for juice..."></form>
 $nav</header>
<main>$inner</main>
<footer style="text-align:center;padding:2rem;font-size:.8rem;opacity:.6">
 perl-shop $VERSION &mdash; intentionally vulnerable. <!-- TODO: remove /score-board before launch -->
</footer></body></html>
HTML
}

#--------------------------------------------------------------- handlers ----
sub h_home {
    my ($ctx) = @_;
    my $rows = db()->selectall_arrayref('SELECT * FROM products WHERE deleted = 0', { Slice => {} });
    my $cards = join '', map {
        qq{<div class="card"><h3><a href="/product/$_->{id}">$_->{name}</a></h3>
           <p>$_->{description}</p><p class="price">$_->{price} &curren;</p>
           <form method="post" action="/basket/add"><input type="hidden" name="product_id" value="$_->{id}">
           <button>Add to Basket</button></form></div>}
    } @$rows;
    return html_response(layout($ctx, 'All Products', qq{<h1>All Products</h1><div class="grid">$cards</div>}));
}

# vuln-path 12: h_home
# VULN (A03 injection): the search term is concatenated straight into SQL, and
# echoed back into the page unescaped. Try:  ')) UNION SELECT id,email,password,role,0,0,0,0,0 FROM users--
sub h_search {
    my ($ctx) = @_;
    my $q = $ctx->{p}{q} // '';
    my $sql = "SELECT * FROM products WHERE ((name LIKE '%$q%' OR description LIKE '%$q%') AND deleted = 0)";
    my ($rows, $err);
    eval { $rows = db()->selectall_arrayref($sql, { Slice => {} }); 1 } or $err = $@;
    if ($err) {
        # vuln-path 13: h_search
        # VULN: the raw SQL error (and the query) is handed to the user.
        return html_response(layout($ctx, 'Search', "<h1>Search</h1><pre class='err'>$err</pre><pre>$sql</pre>"), status => 500);
    }
    return json_response($rows) if wants_json($ctx);
    my $cards = join '', map {
        qq{<div class="card"><h3><a href="/product/$_->{id}">} . ($_->{name} // '') . qq{</a></h3>
           <p>} . ($_->{description} // '') . qq{</p><p class="price">} . ($_->{price} // '') . qq{ &curren;</p></div>}
    } @$rows;
    # vuln-path 14: h_search
    # VULN: reflected XSS -- $q goes into the HTML as-is.
    return html_response(layout($ctx, "Search", qq{<h1>Search Results - $q</h1><div class="grid">$cards</div>}));
}

sub h_product {
    my ($ctx, $id) = @_;
    # vuln-path 15: h_product
    # VULN: id is interpolated, so /product/1%20OR%201=1 and UNION work here too.
    my $p = db()->selectrow_hashref("SELECT * FROM products WHERE id = $id") or return not_found($ctx);
    my $revs = db()->selectall_arrayref('SELECT * FROM reviews WHERE product_id = ?', { Slice => {} }, $p->{id});
    # vuln-path 16: h_product
    # VULN: stored XSS -- review text is rendered raw.
    my $list = join '', map { qq{<li><b>$_->{author}</b>: $_->{message}</li>} } @$revs;
    my $body = qq{<div class="card"><h1>$p->{name}</h1><p>$p->{description}</p>
      <p class="price">$p->{price} &curren;</p>
      <form method="post" action="/basket/add"><input type="hidden" name="product_id" value="$p->{id}">
      <button>Add to Basket</button></form>
      <h3>Reviews</h3><ul>$list</ul>
      <form method="post" action="/product/$p->{id}/review">
        <input class="f" name="author" placeholder="Your name" value="} . ($ctx->{user} ? $ctx->{user}{email} : '') . qq{">
        <textarea class="f" name="message" placeholder="Your review"></textarea>
        <button>Submit review</button></form></div>};
    return html_response(layout($ctx, $p->{name}, $body));
}

sub h_review_post {
    my ($ctx, $id) = @_;
    # vuln-path 17: h_review_post
    # VULN: no authentication, no authorisation, no sanitisation, no rate limit.
    db()->do('INSERT INTO reviews (product_id,author,message) VALUES (?,?,?)',
        undef, $id, $ctx->{p}{author} // 'anonymous', $ctx->{p}{message} // '');
    return redirect_to("/product/$id");
}

#--------------------------------------------------------------- accounts ----
sub h_login_form {
    my ($ctx, $msg) = @_;
    $msg = $msg ? qq{<p class="err">$msg</p>} : '';
    return html_response(layout($ctx, 'Login', qq{<div class="card"><h1>Login</h1>$msg
      <form method="post" action="/login">
        <input class="f" name="email" placeholder="Email"><input class="f" type="password" name="password" placeholder="Password">
        <button>Log in</button></form>
      <p><a href="/forgot-password">Forgot your password?</a></p></div>}));
}

sub login_user {
    my ($ctx) = @_;
    my $email = $ctx->{p}{email} // '';
    my $pass  = $ctx->{p}{password} // '';
    # vuln-path 18: login_user
    # VULN: textbook SQL injection in the login query.  admin@juice-sh.op' --
    my $sql = "SELECT * FROM users WHERE email = '$email' AND password = '" . md5_hex($pass) . "' AND deleted = 0";
    my $u = eval { db()->selectrow_hashref($sql) };
    return (undef, $@) if $@;
    return ($u, undef);
}

sub h_login_post {
    my ($ctx) = @_;
    my ($u, $err) = login_user($ctx);
    if ($err) { return wants_json($ctx) ? json_response({ error => "$err", query => 1 }, status => 500)
                                        : h_login_form($ctx, "SQL error: $err") }
    unless ($u) {
        # vuln-path 19: h_login_post
        # VULN: user enumeration -- the message differs for unknown accounts.
        my $known = db()->selectrow_array('SELECT COUNT(*) FROM users WHERE email = ?', undef, $ctx->{p}{email} // '');
        my $m = $known ? 'Wrong password.' : 'No such user.';
        return wants_json($ctx) ? json_response({ error => $m }, status => 401) : h_login_form($ctx, $m);
    }
    my $tok = make_token($u);
    # vuln-path 20: h_login_post
    # VULN: session cookie without HttpOnly / Secure / SameSite.
    my @c = ("token=$tok; Path=/");
    return wants_json($ctx)
        ? json_response({ authentication => { token => $tok, bid => $u->{id}, umail => $u->{email} } }, cookies => \@c)
        : redirect_to('/', cookies => \@c);
}

sub h_register_form {
    my ($ctx, $msg) = @_;
    $msg = $msg ? qq{<p class="err">$msg</p>} : '';
    return html_response(layout($ctx, 'Register', qq{<div class="card"><h1>Register</h1>$msg
      <form method="post" action="/register">
        <input class="f" name="email" placeholder="Email">
        <input class="f" type="password" name="password" placeholder="Password">
        <input class="f" name="security_question" placeholder="Security question" value="Name of your favorite pet?">
        <input class="f" name="security_answer" placeholder="Security answer">
        <button>Register</button></form></div>}));
}

sub h_register_post {
    my ($ctx) = @_;
    my $p = $ctx->{p};
    return h_register_form($ctx, 'Email and password required') unless ($p->{email} // '') && ($p->{password} // '');
    # vuln-path 21: h_register_post
    # VULN: no password policy at all -- "1" is a fine password.
    # vuln-path 22: h_register_post
    # VULN: mass assignment -- POST {"email":..,"password":..,"role":"admin"} as JSON.
    my $dbh = db();
    $dbh->do('INSERT INTO users (email,password,role,security_question,security_answer,profile_image) VALUES (?,?,?,?,?,?)',
        undef, $p->{email}, md5_hex($p->{password}), $p->{role} // 'customer',
        $p->{security_question} // '', $p->{security_answer} // '', 'default.svg');
    my $id = $dbh->last_insert_id('', '', 'users', '');
    $dbh->do('INSERT INTO baskets (user_id) VALUES (?)', undef, $id);
    my $u = $dbh->selectrow_hashref('SELECT * FROM users WHERE id = ?', undef, $id);
    return json_response({ status => 'success', data => $u }) if wants_json($ctx);
    return redirect_to('/login');
}

sub h_forgot_form {
    my ($ctx, $msg) = @_;
    my $email = $ctx->{p}{email} // '';
    my $q = $email ? db()->selectrow_array('SELECT security_question FROM users WHERE email = ?', undef, $email) : '';
    $msg = $msg ? qq{<p class="err">$msg</p>} : '';
    # vuln-path 23: h_forgot_form
    # VULN: the security question of any account is disclosed to anyone.
    my $hint = $q ? qq{<p>Security question: <b>$q</b></p>} : '';
    return html_response(layout($ctx, 'Forgot Password', qq{<div class="card"><h1>Forgot Password</h1>$msg
      <form method="get" action="/forgot-password">
        <input class="f" name="email" placeholder="Email" value="$email"><button>Look up</button></form>
      $hint
      <form method="post" action="/forgot-password">
        <input type="hidden" name="email" value="$email">
        <input class="f" name="answer" placeholder="Your answer">
        <input class="f" type="password" name="new" placeholder="New password">
        <button>Reset password</button></form></div>}));
}

sub h_forgot_post {
    my ($ctx) = @_;
    my $p = $ctx->{p};
    # vuln-path 24: h_forgot_post
    # VULN: no rate limiting, so the answer can simply be brute-forced.
    my $u = db()->selectrow_hashref('SELECT * FROM users WHERE email = ?', undef, $p->{email} // '');
    return h_forgot_form($ctx, 'Unknown account') unless $u;
    return h_forgot_form($ctx, 'Wrong answer') unless lc($u->{security_answer} // '') eq lc($p->{answer} // '');
    db()->do('UPDATE users SET password = ? WHERE id = ?', undef, md5_hex($p->{new} // ''), $u->{id});
    return html_response(layout($ctx, 'Forgot Password', q{<p class="ok">Password changed. <a href="/login">Log in</a></p>}));
}

sub h_profile {
    my ($ctx) = @_;
    my $u = $ctx->{user} or return redirect_to('/login');
    my $cards = db()->selectall_arrayref('SELECT * FROM cards WHERE user_id = ?', { Slice => {} }, $u->{id});
    my $cardrows = join '', map { qq{<tr><td>$_->{holder}</td><td>$_->{number}</td><td>$_->{expires}</td></tr>} } @$cards;
    my $body = qq{<div class="card"><h1>Profile</h1>
      <p>$u->{email} &mdash; role <b>$u->{role}</b></p>
      <img src="$u->{profile_image}" width="80" onerror="this.style.display='none'">
      <h3>Change password</h3>
      <!-- VULN: no CSRF token and no "current password" field -->
      <form method="post" action="/profile/password">
        <input class="f" type="password" name="new" placeholder="New password"><button>Change</button></form>
      <h3>Profile picture from URL</h3>
      <form method="post" action="/profile/image">
        <input class="f" name="url" placeholder="https://..."><button>Fetch</button></form>
      <h3>Saved payment cards</h3><table><tr><th>Holder</th><th>Number</th><th>Expires</th></tr>$cardrows</table>
      <p><a href="/basket">Your basket</a></p></div>};
    return html_response(layout($ctx, 'Profile', $body));
}

sub h_password_post {
    my ($ctx) = @_;
    my $u = $ctx->{user} or return redirect_to('/login');
    # vuln-path 25: h_password_post
    # VULN: CSRF -- any site can POST this form; no old password is required.
    db()->do('UPDATE users SET password = ? WHERE id = ?', undef, md5_hex($ctx->{p}{new} // ''), $u->{id});
    return redirect_to('/profile');
}

sub h_profile_image {
    my ($ctx) = @_;
    my $u = $ctx->{user} or return redirect_to('/login');
    my $url = $ctx->{p}{url} // '';
    # vuln-path 26: h_profile_image
    # VULN (SSRF): the server fetches whatever URL the user supplies, including
    # internal addresses and file:// style targets handled by the UA.
    # The request itself is the challenge and is unchanged; max_size only stops
    # an endless response stream from taking the host's memory with it.
    my $r = HTTP::Tiny->new(timeout => 5, max_size => $MAXEXPAND)->get($url);
    db()->do('UPDATE users SET profile_image = ? WHERE id = ?', undef, $url, $u->{id});
    my $peek = substr($r->{content} // '', 0, 2000);
    return html_response(layout($ctx, 'Profile', qq{<p class="ok">Fetched $url (status $r->{status})</p><pre>$peek</pre>}));
}

#----------------------------------------------------------------- basket ----
sub basket_id_for {
    my ($u) = @_;
    return undef unless $u;
    my $bid = db()->selectrow_array('SELECT id FROM baskets WHERE user_id = ?', undef, $u->{id});
    return $bid;
}

sub h_basket {
    my ($ctx, $bid) = @_;
    my $u = $ctx->{user};
    $bid //= basket_id_for($u) // 0;
    # vuln-path 27: h_basket
    # VULN (IDOR / broken access control): any basket id can be read, and the
    # logged-in user is never compared with the basket owner.  /basket/1
    my $b = db()->selectrow_hashref('SELECT * FROM baskets WHERE id = ?', undef, $bid)
        or return not_found($ctx);
    my $items = db()->selectall_arrayref(
        'SELECT bi.id, bi.quantity, p.name, p.price FROM basket_items bi JOIN products p ON p.id = bi.product_id WHERE bi.basket_id = ?',
        { Slice => {} }, $bid);
    my $total = 0;
    $total += $_->{price} * $_->{quantity} for @$items;
    my $discount = coupon_discount($b->{coupon});
    my $net = sprintf '%.2f', $total * (100 - $discount) / 100;
    return json_response({ id => $bid, items => $items, total => $net }) if wants_json($ctx);
    my $rows = join '', map { qq{<tr><td>$_->{name}</td><td>$_->{quantity}</td><td>$_->{price}</td></tr>} } @$items;
    my $body = qq{<div class="card"><h1>Basket #$bid</h1>
      <table><tr><th>Item</th><th>Qty</th><th>Price</th></tr>$rows</table>
      <p>Discount: $discount% &mdash; <b class="price">Total $net &curren;</b></p>
      <form method="post" action="/basket/coupon"><input class="f" name="coupon" placeholder="Coupon code">
        <input type="hidden" name="basket_id" value="$bid"><button>Redeem</button></form>
      <form method="post" action="/order"><input type="hidden" name="basket_id" value="$bid"><button>Checkout</button></form>
      </div>};
    return html_response(layout($ctx, 'Basket', $body));
}

sub h_basket_add {
    my ($ctx) = @_;
    my $u = $ctx->{user} or return redirect_to('/login');
    # vuln-path 28: h_basket_add
    # VULN: basket_id is trusted from the request, so items can be put into
    # (and quantities changed in) somebody else's basket.
    my $bid = $ctx->{p}{basket_id} // basket_id_for($u);
    my $qty = $ctx->{p}{quantity} // 1;
    # vuln-path 29: h_basket_add
    # VULN: negative quantities are accepted and reduce the order total.
    db()->do('INSERT INTO basket_items (basket_id,product_id,quantity) VALUES (?,?,?)',
        undef, $bid, $ctx->{p}{product_id}, $qty);
    return redirect_to("/basket/$bid");
}

# vuln-path 30: h_basket_add
# VULN: "encrypted" coupons are just ROT13 over base64 of MMMDD-NN, and the
# scheme is leaked in /ftp/coupons_2013.md.bak, so valid coupons are forgeable.
sub coupon_encode { my $s = shift; $s =~ tr/A-Za-z/N-ZA-Mn-za-m/; encode_base64($s, '') }
sub coupon_decode { my $s = decode_base64(shift // ''); $s =~ tr/A-Za-z/N-ZA-Mn-za-m/; $s }
sub coupon_discount {
    my ($code) = @_;
    my $plain = coupon_decode($code) or return 0;
    return $plain =~ /^[A-Za-z]{3}\d{2}-(\d{1,2})$/ ? $1 : 0;
}

sub h_basket_coupon {
    my ($ctx) = @_;
    my $bid = $ctx->{p}{basket_id} or return redirect_to('/basket');
    db()->do('UPDATE baskets SET coupon = ? WHERE id = ?', undef, $ctx->{p}{coupon}, $bid);
    return redirect_to("/basket/$bid");
}

sub h_order {
    my ($ctx) = @_;
    my $bid = $ctx->{p}{basket_id} or return redirect_to('/basket');
    my $b = db()->selectrow_hashref('SELECT * FROM baskets WHERE id = ?', undef, $bid) or return not_found($ctx);
    my $total = db()->selectrow_array(
        'SELECT COALESCE(SUM(p.price*bi.quantity),0) FROM basket_items bi JOIN products p ON p.id=bi.product_id WHERE bi.basket_id = ?',
        undef, $bid);
    $total = $total * (100 - coupon_discount($b->{coupon})) / 100;
    # vuln-path 31: h_order
    # VULN: predictable, sequential tracking ids (and no payment is taken).
    my $tracking = sprintf '%s-%08d', 'ORD', ($bid * 1000 + int(rand 1000));
    db()->do('INSERT INTO orders (user_id,total,tracking) VALUES (?,?,?)', undef, $b->{user_id}, $total, $tracking);
    db()->do('DELETE FROM basket_items WHERE basket_id = ?', undef, $bid);
    return html_response(layout($ctx, 'Order', sprintf
        q{<div class="card"><h1>Thank you!</h1><p class="ok">Order placed, total %.2f &curren;</p>}
      . q{<p>Track it at <a href="/rest/track-order/%s">/rest/track-order/%s</a></p></div>}, $total, $tracking, $tracking));
}

# vuln-path 32: h_order
# VULN: the tracking id lands in SQL unquoted -- /rest/track-order/' OR '1'='1
sub h_track_order {
    my ($ctx, $id) = @_;
    my $rows = eval { db()->selectall_arrayref("SELECT * FROM orders WHERE tracking = '$id'", { Slice => {} }) };
    return json_response({ error => "$@" }, status => 500) if $@;
    return json_response({ data => $rows });
}

# vuln-path 54: h_order_history
# VULN (A03 injection): a second instance of the flaw in h_search, on its own
# route.  Customer support looks an order history up by email address, and the
# address arrives from the query string and is concatenated straight into the
# statement instead of being bound as a parameter:
#
#   /rest/orders/history?email=' OR '1'='1
#   /rest/orders/history?email=' UNION SELECT id,email,password,role FROM users--
#
# No authentication either, so anyone can read anyone's orders.
sub h_order_history {
    my ($ctx) = @_;
    my $email = $ctx->{p}{email} // '';
    my $sql = "SELECT o.id AS order_id, o.total, o.tracking, u.email "
            . "FROM orders o JOIN users u ON u.id = o.user_id "
            . "WHERE u.email = '$email' ORDER BY o.id DESC";
    my $rows = eval { db()->selectall_arrayref($sql, { Slice => {} }) };
    if ($@) {
        # The query and the driver error go back to the caller, as on /search.
        return json_response({ error => "$@", query => $sql }, status => 500);
    }
    return json_response({ email => $email, orders => $rows }) if wants_json($ctx);
    my $rowhtml = join '', map {
        qq{<tr><td>$_->{order_id}</td><td>$_->{total}</td><td>$_->{tracking}</td><td>$_->{email}</td></tr>}
    } @$rows;
    return html_response(layout($ctx, 'Order History', qq{<div class="card"><h1>Order History</h1>
      <form method="get" action="/rest/orders/history">
        <input class="f" name="email" placeholder="Customer email" value="$email"><button>Look up</button></form>
      <table><tr><th>Order</th><th>Total</th><th>Tracking</th><th>Customer</th></tr>$rowhtml</table></div>}));
}

#------------------------------------------------------------------ admin ----
# vuln-path 33: h_track_order
# VULN: no authentication or authorisation check whatsoever on these routes.
sub h_admin {
    my ($ctx) = @_;
    my $users = db()->selectall_arrayref('SELECT * FROM users', { Slice => {} });
    my $rows = join '', map {
        qq{<tr><td>$_->{id}</td><td>$_->{email}</td><td>$_->{password}</td><td>$_->{role}</td>
           <td>$_->{security_question}</td><td>$_->{security_answer}</td></tr>}
    } @$users;
    my $orders = db()->selectall_arrayref('SELECT * FROM orders', { Slice => {} });
    my $orows = join '', map { qq{<tr><td>$_->{id}</td><td>$_->{user_id}</td><td>$_->{total}</td><td>$_->{tracking}</td></tr>} } @$orders;
    return html_response(layout($ctx, 'Administration', qq{<h1>Administration</h1>
      <table><tr><th>id</th><th>email</th><th>password (md5)</th><th>role</th><th>question</th><th>answer</th></tr>$rows</table>
      <h2>Orders</h2><table><tr><th>id</th><th>user</th><th>total</th><th>tracking</th></tr>$orows</table>}));
}

sub h_all_users { json_response({ data => db()->selectall_arrayref('SELECT * FROM users', { Slice => {} }) }) }

# vuln-path 34: h_all_users
# VULN: the whole configuration, secrets included, is public.
sub h_app_config { json_response({ config => \%CONFIG }) }

sub h_api_user {
    my ($ctx, $id) = @_;
    # vuln-path 35: h_api_user
    # VULN (IDOR): any user record, password hash and security answer included.
    my $u = db()->selectrow_hashref('SELECT * FROM users WHERE id = ?', undef, $id) or return not_found($ctx);
    return json_response({ data => $u });
}

#-------------------------------------------------------- files & the rest ----
# vuln-path 36: h_api_user
# VULN (path traversal + poison null byte): the extension allow-list is checked
# on the full string, but the path is truncated at a NUL before opening.
#   /ftp/package.json.bak%2500.md   /ftp/../juice-shop.pl%00.md
sub h_ftp {
    my ($ctx, $path) = @_;
    $path //= '';   # already percent-decoded by the dispatcher
    if ($path eq '') {
        opendir my $dh, "$ROOT/ftp" or return not_found($ctx);
        my @f = grep { !/^\./ } readdir $dh;
        my $list = join '', map { qq{<li><a href="/ftp/$_">$_</a></li>} } sort @f;
        return html_response(layout($ctx, 'FTP', "<h1>Index of /ftp</h1><ul>$list</ul>"));
    }
    unless ($path =~ /\.(md|pdf|txt)$/i) {
        return html_response(layout($ctx, 'FTP', '<p class="err">Only .md, .pdf and .txt files are allowed!</p>'), status => 403);
    }
    $path =~ s{(?:\0|%00).*$}{}s;
    my $file = "$ROOT/ftp/$path";
    # Regular files only. The traversal is the challenge; hanging the server on
    # /dev/tty (which blocks for terminal input) or a FIFO, or streaming
    # /dev/zero until the host gives up, is not part of any of them.
    return not_found($ctx) unless -f $file;
    open my $fh, '<:raw', $file or return not_found($ctx);
    my $data = '';
    read $fh, $data, $MAXEXPAND;
    close $fh;
    my $res = HTTP::Response->new(200);
    $res->header('Content-Type' => 'text/plain; charset=utf-8');
    $res->content($data);
    return $res;
}

# vuln-path 37: h_ftp
# VULN: arbitrary file write -- the filename is taken from the query string and
# is never normalised, so ?file=../juice-shop.pl overwrites the application.
sub h_upload {
    my ($ctx) = @_;
    # Same reasoning as the ping and b2b endpoints: a cross-site form post can
    # drop attacker-controlled Perl over juice-shop.pl, which then runs at the
    # next restart.  Local writes, including the traversal, are untouched.
    return refuse_cross_site($ctx) if cross_site($ctx);
    my $name = $ctx->{p}{file} // 'upload.bin';
    my $dest = "$ROOT/uploads/$name";
    open my $fh, '>:raw', $dest or return json_response({ error => "cannot write $dest" }, status => 500);
    print $fh $ctx->{req}->content // '';
    close $fh;
    return json_response({ status => 'success', path => $dest, size => -s $dest });
}

# vuln-path 38: h_upload
# VULN (unvalidated redirect, allowlist bypass): the target only has to
# *contain* an allowlisted string anywhere, so these all pass:
#   /redirect?to=https://evil.example/?x=https://owasp.org
#   /redirect?to=https://owasp.org.evil.example/
our @REDIRECT_ALLOWLIST = ('https://owasp.org', 'https://github.com/juice-shop');
sub h_redirect {
    my ($ctx) = @_;
    my $to = $ctx->{p}{to} // '/';
    return redirect_to($to) if $to =~ m{^/};
    for my $ok (@REDIRECT_ALLOWLIST) {
        return redirect_to($to) if index($to, $ok) >= 0;
    }
    return html_response(layout($ctx, 'Redirect', "<p class='err'>Unrecognized target: $to</p>"), status => 406);
}

# vuln-path 39: h_redirect
# VULN (command injection): the host parameter is interpolated into a shell.
#   /rest/metrics/ping?host=127.0.0.1;id
sub h_ping {
    my ($ctx) = @_;
    return refuse_cross_site($ctx) if cross_site($ctx);
    my $host = $ctx->{p}{host} // '127.0.0.1';
    my $out = `ping -c 1 -t 1 $host 2>&1`;
    return html_response(layout($ctx, 'Ping', "<h1>Ping $host</h1><pre>$out</pre>"));
}

# vuln-path 40: h_ping
# VULN (remote code execution): B2B orders are "evaluated" so that customers
# can submit computed line totals.  {"orderLines":"system('id')"}
sub h_b2b {
    my ($ctx) = @_;
    return refuse_cross_site($ctx) if cross_site($ctx);
    my $expr = $ctx->{p}{orderLines} // '0';
    my $result = eval $expr;                 ## no critic -- deliberate RCE
    return json_response({ orderLines => $expr, result => (defined $result ? "$result" : "$@") });
}

# vuln-path 41: h_b2b
# VULN (insecure deserialization): the session-continuation cookie is a
# base64-encoded Storable blob that is thawed without any validation.
sub h_continue {
    my ($ctx) = @_;
    my $code = $ctx->{cookies}{continueCode} // $ctx->{p}{continueCode};
    if ($code) {
        my $data = eval { thaw(decode_base64($code)) };
        return json_response({ restored => $data, error => ($@ ? "$@" : undef) });
    }
    my $blob = encode_base64(nfreeze({ user => ($ctx->{user} ? $ctx->{user}{email} : 'guest'), ts => time }), '');
    return json_response({ continueCode => $blob }, cookies => ["continueCode=$blob; Path=/"]);
}

sub h_feedback {
    my ($ctx) = @_;
    if ($ctx->{req}->method eq 'POST') {
        # vuln-path 42: h_feedback
        # VULN: stored XSS, and user_id is attacker-controlled (feedback can be
        # filed in somebody else's name).
        my $cid = $ctx->{p}{captcha_id} // 0;
        my (undef, $answer) = captcha_for($cid);
        # vuln-path 43: h_feedback
        # VULN: the captcha is never invalidated, so one solved pair can be
        # replayed for ever -- and the id is chosen by the client.
        return html_response(layout($ctx, 'Customer Feedback',
            '<p class="err">Wrong captcha answer.</p>'), status => 400)
            unless ($ctx->{p}{captcha} // '') eq $answer;
        db()->do('INSERT INTO feedback (user_id,comment,rating) VALUES (?,?,?)',
            undef, $ctx->{p}{user_id} // ($ctx->{user} ? $ctx->{user}{id} : undef),
            sanitize_html($ctx->{p}{comment} // ''), $ctx->{p}{rating} // 5);
        return redirect_to('/feedback');
    }
    my $cid = int(rand 100000);
    my ($question) = captcha_for($cid);
    my $all = db()->selectall_arrayref('SELECT * FROM feedback', { Slice => {} });
    my $list = join '', map { qq{<li>[$_->{rating}/5] $_->{comment} <i>(user $_->{user_id})</i></li>} } @$all;
    return html_response(layout($ctx, 'Customer Feedback', qq{<div class="card"><h1>Customer Feedback</h1>
      <ul>$list</ul>
      <form method="post" action="/feedback"><textarea class="f" name="comment"></textarea>
      <input class="f" name="rating" value="5">
      <input type="hidden" name="captcha_id" value="$cid">
      <label>What is $question?</label><input class="f" name="captcha">
      <button>Submit</button></form></div>}));
}

sub h_score_board {
    my ($ctx) = @_;
    my @ch = (
        ['Score Board',              'Find the carefully hidden score board.'],
        ['Login Admin',              'Log in with the administrator account.'],
        ['SQL Injection (search)',   'Get the search to return every record in the table.'],
        ['Unreleased Product',       'Find the product that is not supposed to be listed.'],
        ['Reflected XSS',            'Get an alert box out of the search field.'],
        ['Stored XSS',               'Get an alert box out of a product review.'],
        ['Forged JWT',               'Become an admin with a token the server never signed.'],
        ['View Basket',              "Look at somebody else's shopping basket."],
        ['Manipulate Basket',        "Put a product into somebody else's basket."],
        ['Forged Coupon',            'Redeem a discount coupon you created yourself.'],
        ['Admin Section',            'Open the administration page.'],
        ['Confidential Document',    'Read a document that was not meant for customers.'],
        ['Poison Null Byte',         'Read a file whose extension is not allowed.'],
        ['Arbitrary File Write',     'Write a file outside the upload directory.'],
        ['Database Schema',          'Leak the database schema through an error message.'],
        ['Remote Code Execution',    'Run a command of your choosing on the server.'],
        ['Command Injection',        'Get a shell command to run via a parameter.'],
        ['SSRF',                     'Make the server request a URL of your choosing.'],
        ['Insecure Deserialization', 'Abuse the session-continuation cookie.'],
        ['Open Redirect',            'Send a customer to another site via perl-shop.'],
        ['Mass Assignment',          'Register an account that is an administrator.'],
        ['CSRF',                     "Change another user's password from a third-party page."],
        ['Password Reset',           "Reset another user's password via the security question."],
        ['Payment Data',             "Read another customer's saved card number."],
        ['Negative Order',           'Place an order with a negative total.'],
        ['Exposed Credentials',      'Find a hard-coded secret in the configuration.'],
    );
    my $rows = join '', map { qq{<tr><td><b>$_->[0]</b></td><td>$_->[1]</td></tr>} } @ch;
    return html_response(layout($ctx, 'Score Board', qq{<h1>Score Board</h1>
      <p>Challenges in this port (solve them against your own instance only):</p>
      <table><tr><th>Challenge</th><th>Goal</th></tr>$rows</table>}));
}

sub not_found {
    my ($ctx) = @_;
    return html_response(layout($ctx, 'Not Found', '<h1>404</h1><p>No such page.</p>'), status => 404);
}

#------------------------------------------------- cross-site protection ----
# NOT a vulnerability, and the only hardening in this application: the
# endpoints below hand a parameter to the shell or to eval, so without this a
# page in any other browser tab could drive them against your machine (no
# preflight is needed for an <img> GET or a form POST).  Command-line clients
# send no Origin header, so every documented local attack still works.
sub cross_site {
    my ($ctx) = @_;
    my $req = $ctx->{req};
    # Any browser-issued request is refused, same-origin included.  A
    # same-origin test is not enough on its own: this application reflects
    # unescaped input at /search, so a framed page can run script *in the
    # shop's own origin* and call these endpoints from there.  Browsers send
    # Sec-Fetch-* on every request (fetch, XHR, form, img, navigation);
    # curl and friends send neither that nor Origin, so the documented
    # command-line attacks are unaffected.
    return 1 if defined $req->header('Sec-Fetch-Site');
    return 1 if defined $req->header('Sec-Fetch-Mode');
    my $origin = $req->header('Origin') or return 0;
    my $host   = $req->header('Host') // '';
    return $origin =~ m{^https?://\Q$host\E/?$} ? 0 : 1;
}

sub refuse_cross_site {
    my ($ctx) = @_;
    return json_response(
        { error => 'browser-originated request refused: this endpoint executes code locally' },
        status => 403);
}

#------------------------------------------------- vulnerable components ----
# vuln-path 44: refuse_cross_site
# VULN (vulnerable component): perl-shop sanitises customer feedback with a
# vendored copy of Sanitizer.pm 0.9.1, which is known to be bypassable.
# See supply-chain/ADVISORY.md and the pin in cpanfile.
sub sanitize_html { PerlShop::Vendor::Sanitizer->clean($_[0]) }

#-------------------------------------------------------------------- XXE ----
# A deliberately naive XML reader: it honours inline entity declarations,
# resolves SYSTEM entities off the local filesystem, and expands entities
# recursively.
#
#   <?xml version="1.0"?>
#   <!DOCTYPE order [ <!ENTITY secret SYSTEM "file:///etc/hostname"> ]>
#   <order><note>&secret;</note></order>
#
# vuln-path 45: sanitize_html
# VULN (XXE data access): any file the server can read comes back in the reply.
# vuln-path 46: sanitize_html
# VULN (XXE DoS): nested entities expand exponentially ("billion laughs").
#
sub xml_expand {
    my ($xml) = @_;
    my %ent;
    while ($xml =~ /<!ENTITY\s+(\w+)\s+"([^"]*)"\s*>/g) { $ent{$1} = $2 }
    # One budget for every SYSTEM entity in the document, not one each:
    # fifty entities pointing at /dev/zero would otherwise cost fifty ceilings.
    my $budget = $MAXEXPAND;
    while ($xml =~ /<!ENTITY\s+(\w+)\s+SYSTEM\s+"([^"]*)"\s*>/g) {
        my ($name, $uri) = ($1, $2);
        (my $path = $uri) =~ s{^file://}{};
        # Regular files only, as in h_ftp: a FIFO blocks in open() and
        # /dev/tty blocks in read(), either of which stops the server dead.
        if (-f $path && open my $fh, '<:raw', $path) {
            my $buf = '';
            read $fh, $buf, $budget if $budget > 0;
            $budget -= length $buf;
            close $fh;
            $ent{$name} = $buf;
        }
        else { $ent{$name} = "[unreadable: $uri]" }
    }
    (my $body = $xml) =~ s/<!DOCTYPE.*?\]>//s;
    my ($passes, $capped) = (0, 0);
    while ($body =~ /&\w+;/ && $passes++ < 20) {
        my $out     = '';
        my $changed = 0;
        pos($body) = 0;
        while ($body =~ /\G(.*?)&(\w+);/gcs) {
            my ($literal, $name) = ($1, $2);
            $out .= $literal;
            my $replacement = exists $ent{$name} ? $ent{$name} : "&$name;";
            $changed = 1 if exists $ent{$name};
            # The budget is checked BEFORE the replacement is appended, so the
            # body can never be allocated past the cap even mid-pass.
            if (length($out) + length($replacement) > $MAXEXPAND) {
                $out .= substr($replacement, 0, $MAXEXPAND - length($out));
                $capped = 1;
                last;
            }
            $out .= $replacement;
        }
        if ($capped) { $body = $out; last }
        $body = $out . substr($body, pos($body) // 0);
        last unless $changed;
    }
    return ($body, $passes, length $body, $capped);
}

sub h_xml_order {
    my ($ctx) = @_;
    my $xml = $ctx->{req}->content // '';
    return refuse_cross_site($ctx) if cross_site($ctx);
    my ($body, $passes, $len, $capped) = xml_expand($xml);
    my @lines = $body =~ m{<orderLine>(.*?)</orderLine>}gs;
    return json_response({
        parsed      => \@lines,
        expanded    => substr($body, 0, 4000),
        passes      => $passes,
        expandedTo  => $len,
        capped      => ($capped ? JSON::PP::true : JSON::PP::false),
    });
}

#--------------------------------------------------- observability leaks ----
# vuln-path 47: h_xml_order
# VULN (exposed access log): the request log is served to anyone, and it
# records the bearer token of every authenticated request, so reading it is
# enough to take over the accounts that used the shop.
sub h_support_logs {
    my ($ctx) = @_;
    open my $fh, '<', "$ROOT/data/access.log" or return not_found($ctx);
    my $data = '';
    read $fh, $data, $MAXEXPAND;
    close $fh;
    my $res = HTTP::Response->new(200);
    $res->header('Content-Type' => 'text/plain; charset=utf-8');
    $res->content($data);
    return $res;
}

# vuln-path 48: h_support_logs
# VULN (exposed metrics): operational counters plus internal details that have
# no business being public.
sub h_metrics {
    my ($ctx) = @_;
    my $dbh = db();
    my ($users)   = $dbh->selectrow_array('SELECT COUNT(*) FROM users');
    my ($orders)  = $dbh->selectrow_array('SELECT COUNT(*) FROM orders');
    my ($rev)     = $dbh->selectrow_array('SELECT COALESCE(SUM(total),0) FROM orders');
    my ($admin)   = $dbh->selectrow_array("SELECT email FROM users WHERE role = 'admin' LIMIT 1");
    my $text = <<"MET";
# HELP perlshop_users_total Registered customers.
perlshop_users_total $users
perlshop_orders_total $orders
perlshop_revenue_total $rev
perlshop_build_info{version="$VERSION",perl="$]",db="$DBFILE"} 1
perlshop_admin_info{email="$admin"} 1
perlshop_uptime_seconds @{[ time - $^T ]}
MET
    my $res = HTTP::Response->new(200);
    $res->header('Content-Type' => 'text/plain; charset=utf-8');
    $res->content($text);
    return $res;
}

#----------------------------------------------------- broken automation ----
# vuln-path 49: h_metrics
# VULN (CAPTCHA bypass): the challenge is derived from an id the client sends
# back, nothing is stored server-side, and a solved pair stays valid forever --
# so one solution can be replayed for every submission.
sub captcha_for {
    my ($id) = @_;
    my $a = ($id % 9) + 1;
    my $b = (int($id / 9) % 9) + 1;
    return ("$a + $b", $a + $b);
}

#------------------------------------------------------ cryptographic rot ----
# vuln-path 50: captcha_for
# VULN (weak crypto / premium paywall): premium content is "encrypted" with a
# single-byte XOR against the key in encryptionkeys/premium.key.
sub premium_key {
    open my $fh, '<', "$ROOT/encryptionkeys/premium.key" or return 0x2a;
    local $/;
    my $k = <$fh>;
    close $fh;
    return (unpack 'C', substr($k, 30, 1)) || 0x2a;
}

sub h_premium {
    my ($ctx) = @_;
    my $plain = "perl-shop premium recipe: equal parts quince and pear, 2g salt per litre, "
              . "and the fourteenth ingredient is simply more pear.";
    my $k = premium_key();
    my $cipher = join '', map { sprintf '%02x', ord($_) ^ $k } split //, $plain;
    if (($ctx->{p}{plaintext} // '') eq $plain) {
        return json_response({ status => 'unlocked', content => $plain });
    }
    return json_response({
        status => 'locked',
        hint   => 'Premium members decrypt this client-side. Send ?plaintext=<decrypted> to prove membership.',
        cipher => $cipher,
    });
}

#---------------------------------------------------------------- routing ----
my @ROUTES = (
    [ GET  => qr{^/$}                        => \&h_home ],
    [ GET  => qr{^/search$}                  => \&h_search ],
    [ GET  => qr{^/api/Products$}            => sub { json_response({ data => db()->selectall_arrayref('SELECT * FROM products WHERE deleted = 0', { Slice => {} }) }) } ],
    [ GET  => qr{^/product/(\d+|.+?)$}       => \&h_product ],
    [ POST => qr{^/product/(\d+)/review$}    => \&h_review_post ],
    [ GET  => qr{^/login$}                   => \&h_login_form ],
    [ POST => qr{^/login$}                   => \&h_login_post ],
    [ POST => qr{^/rest/user/login$}         => \&h_login_post ],
    [ GET  => qr{^/logout$}                  => sub { redirect_to('/', cookies => ['token=; Path=/; Max-Age=0']) } ],
    [ GET  => qr{^/register$}                => \&h_register_form ],
    [ POST => qr{^/register$}                => \&h_register_post ],
    [ POST => qr{^/api/Users$}               => \&h_register_post ],
    [ GET  => qr{^/forgot-password$}         => \&h_forgot_form ],
    [ POST => qr{^/forgot-password$}         => \&h_forgot_post ],
    [ GET  => qr{^/profile$}                 => \&h_profile ],
    [ POST => qr{^/profile/password$}        => \&h_password_post ],
    [ POST => qr{^/profile/image$}           => \&h_profile_image ],
    [ GET  => qr{^/basket$}                  => \&h_basket ],
    [ GET  => qr{^/basket/(\d+)$}            => \&h_basket ],
    [ GET  => qr{^/rest/basket/(\d+)$}       => \&h_basket ],
    [ POST => qr{^/basket/add$}              => \&h_basket_add ],
    [ POST => qr{^/basket/coupon$}           => \&h_basket_coupon ],
    [ POST => qr{^/order$}                   => \&h_order ],
    [ GET  => qr{^/rest/track-order/(.+)$}   => \&h_track_order ],
    [ GET  => qr{^/rest/orders/history$}     => \&h_order_history ],
    [ GET  => qr{^/administration$}          => \&h_admin ],
    [ GET  => qr{^/rest/admin/all-users$}    => \&h_all_users ],
    [ GET  => qr{^/rest/admin/application-configuration$} => \&h_app_config ],
    [ GET  => qr{^/api/Users/(\d+)$}         => \&h_api_user ],
    [ GET  => qr{^/ftp$}                     => sub { h_ftp($_[0], '') } ],
    [ GET  => qr{^/ftp/(.*)$}                => \&h_ftp ],
    [ POST => qr{^/file-upload$}             => \&h_upload ],
    [ GET  => qr{^/redirect$}                => \&h_redirect ],
    [ GET  => qr{^/rest/metrics/ping$}       => \&h_ping ],
    [ POST => qr{^/b2b/v2/orders$}           => \&h_b2b ],
    [ GET  => qr{^/rest/continue-session$}   => \&h_continue ],
    [ GET  => qr{^/feedback$}                => \&h_feedback ],
    [ POST => qr{^/feedback$}                => \&h_feedback ],
    [ GET  => qr{^/score-board$}             => \&h_score_board ],
    [ POST => qr{^/b2b/v2/orders/xml$}       => \&h_xml_order ],
    [ GET  => qr{^/support/logs$}            => \&h_support_logs ],
    [ GET  => qr{^/metrics$}                 => \&h_metrics ],
    [ GET  => qr{^/rest/premium-content$}    => \&h_premium ],
    [ GET  => qr{^/robots\.txt$}             => sub {
          my $r = HTTP::Response->new(200);
          $r->header('Content-Type' => 'text/plain');
          $r->content("User-agent: *\nDisallow: /ftp\nDisallow: /administration\nDisallow: /score-board\n");
          $r } ],
);

sub dispatch {
    my ($req) = @_;
    my $ctx    = context($req);
    my $path   = $req->uri->path;
    my $method = $req->method;
    local $CURRENT_ORIGIN = $req->header('Origin') // '*';
    if ($method eq 'OPTIONS') {                 # preflight, waved through
        my $res = HTTP::Response->new(204);
        $res->header('Access-Control-Allow-Origin'      => $CURRENT_ORIGIN);
        $res->header('Access-Control-Allow-Credentials' => 'true');
        $res->header('Access-Control-Allow-Methods'     => 'GET, POST, PUT, DELETE, OPTIONS');
        $res->header('Access-Control-Allow-Headers'     => 'Authorization, Content-Type');
        $res->content('');
        return $res;
    }
    for my $r (@ROUTES) {
        my ($m, $re, $fn) = @$r;
        next unless $method eq $m;
        if ($path =~ $re) {
            my @cap = map { uri_unescape(substr($path, $-[$_], $+[$_] - $-[$_])) } 1 .. $#-;
            return $fn->($ctx, @cap);
        }
    }
    return not_found($ctx);
}

#----------------------------------------------------------------- server ----
sub main {
    my $port = $ENV{PORT} || 3000;
    my $reseed = grep { $_ eq '--reset' } @ARGV;
    seed() if $reseed || !-e $DBFILE;

    my $d = HTTP::Daemon->new(LocalAddr => '127.0.0.1', LocalPort => $port, ReuseAddr => 1)
        or die "cannot listen on port $port: $!\n";
    print "perl-shop $VERSION listening at ", $d->url, "\n";
    print "WARNING: this application is intentionally vulnerable. Do not expose it.\n";
    while (my $conn = $d->accept) {
        while (my $req = $conn->get_request) {
            my $res = eval { dispatch($req) };
            if ($@) {
                # vuln-path 51: main
                # VULN: unhandled exceptions are returned verbatim, stack and all.
                my $e = $@;
                $res = HTTP::Response->new(500);
                $res->header('Content-Type' => 'text/plain');
                $res->content("perl-shop error:\n$e");
            }
            # vuln-path 52: main
            # VULN (observability): the access log keeps the bearer token of
            # every request and is served from /support/logs.  The path is
            # written raw, so %0a in a URL forges log lines (log injection).
            my $tok = $req->header('Authorization') // '';
            $tok = $1 if $tok =~ /^Bearer\s+(.*)$/i;
            $tok ||= ($req->header('Cookie') // '') =~ /token=([^;]+)/ ? $1 : '-';
            my $line = sprintf "%s - [%s] \"%s %s\" %d token=%s\n",
                '127.0.0.1', scalar(localtime), $req->method,
                uri_unescape($req->uri->path_query), $res->code, $tok;
            print $line;
            if (open my $lf, '>>', "$ROOT/data/access.log") { print {$lf} $line; close $lf }
            $conn->send_response($res);
        }
        $conn->close;
    }
}

main() unless caller;
