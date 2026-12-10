# PSA-2019-0001: Sanitizer.pm filter bypass

**Affected:** PerlShop::Vendor::Sanitizer < 1.0.0
**Fixed in:** 1.0.0
**Severity:** high

`clean()` removes `<script>` elements in a single non-recursive pass and only
strips three event-handler attributes. Nested tags reassemble themselves after
the inner tag is removed, and any handler outside the hard-coded list survives.
Applications relying on `clean()` to sanitise user HTML are vulnerable to
stored cross-site scripting.

**Status in perl-shop:** not remediated. `cpanfile` still pins 0.9.1, and
`/feedback` still passes user input through `clean()`. This advisory file is
shipped inside the webroot, which is itself a disclosure problem.
