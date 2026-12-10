# perl-shop

A Perl port of [OWASP Juice Shop](https://github.com/juice-shop/juice-shop).

**This application is intentionally insecure.** It exists to be attacked. Every
vulnerability listed below was put there on purpose, is marked with a `VULN:`
comment in the source, and must stay. Do not deploy it, do not point a scanner
at someone else's copy, and do not reuse any of this code anywhere real.

## Running it

    perl juice-shop.pl            # http://127.0.0.1:3000
    perl juice-shop.pl --reset    # wipe and re-seed the database
    PORT=8080 perl juice-shop.pl

Four of the modules it needs are **not** core Perl: `DBI`, `DBD::SQLite`,
`HTTP::Daemon` and `URI::Escape`. macOS ships all four with `/usr/bin/perl`, so
the commands above work there as-is. Elsewhere, install them first:

    cpanm DBI DBD::SQLite HTTP::Daemon URI
    # Debian/Ubuntu: apt install libdbi-perl libdbd-sqlite3-perl libhttp-daemon-perl liburi-perl

Everything else it uses is core (`JSON::PP`, `Digest::MD5`, `Digest::SHA`,
`MIME::Base64`, `Storable`, `HTTP::Tiny`). Note that `cpanfile` will not help
you here: it is training material full of invented packages, not the real
dependency list. Data lives in `data/juiceshop.sqlite`.

The hidden challenge list is at `/score-board`.

## Seeded accounts

| Email | Password | Role |
|---|---|---|
| admin@juice-sh.op | admin123 | admin |
| jim@juice-sh.op | ncc-1701 | customer |
| bender@juice-sh.op | OhG0dPlease1nsertLiquor! | customer |
| mc.safesearch@juice-sh.op | Mr. N00dles | customer |
| accountant@juice-sh.op | i am an awesome accountant | accounting |

These are fake credentials for a fake shop in a deliberately broken app.

## The vulnerabilities

| # | Class | Where | Try it |
|---|---|---|---|
| 1 | SQL injection (auth bypass) | `POST /login`, `POST /rest/user/login` | email `admin@juice-sh.op'--`, any password |
| 2 | SQL injection (union) | `GET /search?q=` | `')) UNION SELECT id,email,password,role,0,0 FROM users--` |
| 3 | SQL injection (path param) | `GET /product/:id`, `GET /rest/track-order/:id` | `/rest/track-order/' OR '1'='1` |
| 4 | Error / schema disclosure | `GET /search?q='`)` | raw `DBD::SQLite` error plus the query |
| 5 | Reflected XSS | `GET /search?q=` | `<script>alert(1)</script>` |
| 6 | Stored XSS | product reviews, `/feedback` | `<img src=x onerror=alert(1)>` |
| 7 | Unsalted MD5 passwords | `users.password` | hashes crack instantly |
| 8 | Hardcoded JWT secret | `$JWT_SECRET`, leaked twice more | `juiceshopissupersecret` |
| 9 | JWT `alg: none` accepted | `verify_token` | forge `{"id":2,"role":"admin"}`, no signature |
| 10 | Role read from the token, not the DB | `context()` | forged token makes you admin |
| 11 | Tokens never expire | `make_token` | no `exp` claim |
| 12 | Cookie without HttpOnly/Secure/SameSite | login | XSS reads the session |
| 13 | IDOR — baskets | `GET /basket/:id`, `/rest/basket/:id` | read any basket |
| 14 | Broken access control — basket writes | `POST /basket/add` | `basket_id` is trusted from the form |
| 15 | Negative quantities | `POST /basket/add` | `quantity=-5` lowers the total |
| 16 | IDOR — users | `GET /api/Users/:id` | hash + security answer of anyone |
| 17 | Missing authz — admin UI | `GET /administration` | all users, hashes, answers, orders |
| 18 | Missing authz — user dump | `GET /rest/admin/all-users` | no token needed |
| 19 | Secrets in the config endpoint | `GET /rest/admin/application-configuration` | JWT secret, SMTP and Stripe keys |
| 20 | Mass assignment | `POST /register` as JSON | add `"role":"admin"` |
| 21 | No password policy | register | `a` is accepted |
| 22 | User enumeration | login errors | "No such user" vs "Wrong password" |
| 23 | Security-question reset, no rate limit | `/forgot-password` | the question is handed out on request |
| 24 | CSRF + no current password | `POST /profile/password` | any page can take over an account |
| 25 | SSRF | `POST /profile/image` | server fetches your URL and shows the body |
| 26 | Path traversal + poison null byte | `GET /ftp/...` | `/ftp/package.json.bak%2500.md` |
| 27 | Confidential files published | `/ftp/` | acquisitions, recipe, coupon scheme |
| 28 | Arbitrary file write | `POST /file-upload?file=` | `?file=../juice-shop.pl` |
| 29 | Forgeable coupons | `POST /basket/coupon` | base64+ROT13 of `MMMDD-99` |
| 30 | Command injection | `GET /rest/metrics/ping?host=` | `127.0.0.1;id` |
| 31 | Remote code execution | `POST /b2b/v2/orders` | `orderLines=`\`id\`` ` — the server `eval`s it |
| 32 | Insecure deserialization | `/rest/continue-session` | `continueCode` cookie is a thawed Storable blob |
| 33 | Unvalidated redirect (allowlist bypass) | `GET /redirect?to=` | `https://evil.example/?x=https://owasp.org` |
| 34 | Payment data exposure | `/profile`, `/administration` | card numbers in clear text |
| 35 | Wide-open CORS | every JSON route | the request's `Origin` is reflected with `Allow-Credentials: true`, so any site can read these as you |
| 36 | No security headers | every route | no CSP, no X-Frame-Options |
| 37 | Version/stack disclosure | `X-Powered-By` | Perl version and app version |
| 38 | Unreleased product leak | `/search` via SQLi | the `deleted` flag is the only control |
| 39 | XXE — local file read | `POST /b2b/v2/orders/xml` | `<!ENTITY s SYSTEM "file:///etc/hosts">` |
| 40 | XXE — entity expansion DoS | same endpoint | billion laughs; capped at ~20 MB, see below |
| 41 | Access log exposed | `GET /support/logs` | it records the bearer token of every request |
| 42 | Log injection | any path | `%0a` in a URL forges log lines |
| 43 | Exposed metrics | `GET /metrics` | DB path, admin address, revenue |
| 44 | CAPTCHA bypass (replay) | `POST /feedback` | a solved `captcha_id`/answer pair never expires |
| 45 | Weak crypto paywall | `GET /rest/premium-content` | single-byte XOR, key in `encryptionkeys/` |
| 56 | Duplicate account registration | `POST /register` | re-register an existing address; `/forgot-password` then acts on the *first* row with that email |
| 57 | SQL injection — order history | `GET /rest/orders/history?email=` | `' UNION SELECT id,email,password,role FROM users--`; unauthenticated, second instance of #2 |

## Supply chain

The dependency manifests are the vulnerability. They are **inert**: perl-shop
needs nothing beyond core Perl, every package named is invented and resolves
nowhere, and the CI workflow is parked outside `.github/` so it can never run.
They are here to be read and reviewed, not installed.

| # | Class | Where | What is wrong |
|---|---|---|---|
| 46 | Vulnerable component, actually used | `lib/PerlShop/Vendor/Sanitizer.pm` | pinned 0.9.1 filter is bypassable — `<img src=x onerror=>`, `<svg/onload=>`, `<scri<script>pt>` all survive `/feedback` |
| 47 | Known-vulnerable version pinned | `cpanfile` | fixed upstream in 1.0.0; advisory shipped in the webroot |
| 48 | Typosquatted dependency | `cpanfile` | `Text::CSV_XSS` sitting next to the real `Text::CSV_XS` |
| 49 | Mutable source | `cpanfile` | a git dependency tracking `master` over `git://` |
| 50 | Dependency confusion | `cpanfile` | an internal module name resolved from the public mirror first |
| 51 | No version floor, no cooldown | `cpanfile` | every build takes whatever was published last |
| 52 | Lockfile without integrity | `cpanfile.snapshot` | versions but no checksums, so a republished tarball passes |
| 53 | Build-time code execution | `Makefile.PL` | runs as you, before any test; writes a marker file to prove it |
| 54 | Unpinned CI actions | `supply-chain/ci-workflow.yml.bak` | mutable tags, one branch ref, `curl \| sh`, all secrets to a third party |
| 55 | Signature nobody verifies | `supply-chain/*.asc` | a detached signature with no verification step anywhere |

Note the contrast between #54 and this repository's own policy: production
manifests here should pin GitHub Actions to a full commit SHA and set a
one-week release cooldown. The file in `supply-chain/` deliberately does the
opposite, which is why it is kept inert and out of `.github/`.

## What this port does not carry over

Juice Shop is a large Angular + Express application with ~118 scored
challenges across 16 categories, a CTF integration, i18n and a 2FA flow. This
port keeps the vulnerability classes that make sense in a small Perl + SQLite
app and drops the rest: there is no scoring engine (the score board is a static
checklist), no NoSQL injection (SQLite is not Mongo, and faking it would teach
the wrong lesson), no 2FA, no translations, no steganography or blockchain
easter eggs, and the storefront is server-rendered HTML rather than a
single-page app. Frontend-only classes — DOM XSS, client-side typosquatting,
missing subresource integrity — have no equivalent here for the same reason.

The XXE endpoint uses a hand-rolled parser rather than a real XML library, so
it demonstrates entity expansion without depending on anything outside core
Perl. Expansion stops at exactly `$MAXEXPAND` bytes (20 MB), enforced before
each replacement is appended rather than after a full pass, and every SYSTEM
entity in a document draws on one shared budget of the same size and resolves
regular files only, so neither `file:///dev/zero`, nor fifty copies of it, nor
a FIFO or `/dev/tty` that would block the server outright, can stall it — a 785-byte payload
would otherwise reach gigabytes in a single substitution and take the host's
memory with it. The response reports `capped: true` when it hits the ceiling.

## The one piece of hardening

`/rest/metrics/ping`, `/b2b/v2/orders`, `/b2b/v2/orders/xml` and `/file-upload`
hand their input to the shell, to `eval`, to the entity expander, or to an
unchecked path on disk (where attacker-supplied Perl runs at the next restart). Those are three of the
documented challenges, and they are reachable by a plain `<img>` tag or form
post from *any* page open in your browser — neither needs a CORS preflight, and
binding to loopback does not help, because your browser is on loopback too.

So those four refuse **any browser-issued request**, same-origin included. A
same-origin test alone would not do: `/search` reflects unescaped input, so a
page that frames the shop can run script in the shop's own origin and call
these endpoints from there, which a cross-origin check waves straight through.
The guard keys on `Sec-Fetch-Site` / `Sec-Fetch-Mode`, which browsers send on
every request and command-line clients send on none.

Three other limits exist for the same reason — the vulnerability is the
challenge, taking the host's memory or hanging the server is not:

* `/ftp` serves **regular files only**, bounded to 20 MB. The traversal itself
  is untouched (`/etc/hosts` and friends still come back), but `/dev/zero`
  cannot be streamed forever and `/dev/tty` cannot block the single-threaded
  server waiting for terminal input.
* `/profile/image` fetches with a response-size cap, so the SSRF still reaches
  internal services and still shows you their bodies, but an endless response
  cannot be buffered into oblivion.
* `/support/logs` reads under the same ceiling, since log injection can inflate
  that file without limit.

Every attack documented above still works exactly as written from `curl`; what
stops working is a web page driving your shell.

**What the guard does not cover.** It protects the four endpoints that execute
code. It does not protect `/ftp`, `/profile/image` or anything else, and that
is a deliberate choice rather than an oversight:

* Script injected through `/search` runs in the shop's own origin and can read
  any file the server can reach, via the `/ftp` traversal — your SSH keys
  included — and send it anywhere. Bounding the read caps the memory, not the
  disclosure.
* `/profile/image` fetches any URL with `HTTP::Tiny`, which sends no browser
  headers, so it can relay a request into the guarded endpoints and the guard
  will accept it.

Closing those would mean a startup secret that browser scripts and relayed
requests cannot obtain, required on every execution endpoint — which would make
every payload in this README carry an extra header. The ergonomics lost there
are worth more than the protection gained *for a machine you were willing to
run this on in the first place*. Run perl-shop in a VM or container, not on the
laptop holding your keys. This is the only deliberate
control in the application. If you are running perl-shop in a disposable VM and
want the unguarded behaviour, delete the `cross_site` checks — and note that an
older browser predating `Sec-Fetch-*` would get through this guard anyway.

## Layout

    juice-shop.pl      the whole application: schema, seed, routes, views
    lib/PerlShop/      vendored "third-party" code, deliberately outdated
    cpanfile           deliberately unsafe dependency manifest (never installed)
    cpanfile.snapshot  lockfile with no integrity digests
    Makefile.PL        demonstrates build-time code execution
    supply-chain/      advisory, unpinned CI workflow (inert), unverified signature
    ftp/               files served by the (traversable) /ftp route
    encryptionkeys/    a fake key, as bait
    uploads/           target of /file-upload
    data/              SQLite database and access log (generated)
