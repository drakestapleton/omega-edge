# Pi front door release

The Pi uses a later combined Omega source than the standalone rungs in
`om/`. These are narrow overlays for the installed files. Keep the existing
source outside the public tree. The build of those standalone rungs stays
unchanged.

## Match the inputs

Use an empty working directory. Copy the service source there as
`om/omega_edge_v3_pi.om` and the existing store publisher there as
`sync-forge-store.sh`. Use the pinned ARM64 Linux compiler from omega-mv
`bb4a29284de61c1aef92b223a488656683cc7ba6` (the pin in `scripts/build.sh`).
Stop on a mismatched digest or failed command. Keep rollback copies of the
installed programs, source, publisher and both public files.

| File | SHA-256 before |
| --- | --- |
| omc | `28fca13d44054e26f78c33d1753fd5c005d08e9144d95985c90bd75b60885072` |
| om/omega_edge_v3_pi.om | `2d3d0e622462ad702e41e4dc295769a93e8b5f4f2fac5c234ef516644e10b743` |
| omega-edge-v3-pi | `3eb568a8612ff357a2a6e2f854ec60f8833f383987e0c3019db0748e6c74a9ff` |
| omega-sitemap-gen | `fec32885d24b2671b6c96c2acd0ccb522f5fa526413f0546a9f61ec4e9ad4695` |
| sync-forge-store.sh | `806e34003ea45e728a422f48cda24d9f5b4b43ffbb1ae2d3d942e1dca5647a84` |

## Build in isolation

Set `OPS` to the absolute path of this directory and `OMC` to the checked
compiler. Build the original edge once and compare it with the installed
binary before applying the patch.

```sh
set -eu
"$OMC" < om/omega_edge_v3_pi.om > original
patch -p1 -F 0 < "$OPS/frontdoor.patch"
patch -p1 -F 0 < "$OPS/on-push.patch"
bash -n sync-forge-store.sh
"$OMC" < om/omega_edge_v3_pi.om > edge
cat "$OPS/catalog-paths.om" "$OPS/catalog.om" "$OPS/publish.om" > sitemap.om
"$OMC" < sitemap.om > sitemap
cat "$OPS/catalog-fixture.om" "$OPS/catalog.om" "$OPS/catalog-test.om" > projection.om
"$OMC" < projection.om > projection
cat "$OPS/read-fixture.om" > reads.om
sed -n '/^const EV_MAX_WORKERS/,/^fn rl_pfd_put/{ /^fn rl_pfd_put/!p; }' om/omega_edge_v3_pi.om >> reads.om
cat "$OPS/read-gate.om" >> reads.om
"$OMC" < reads.om > reads
sha256sum original edge sitemap reads projection om/omega_edge_v3_pi.om sync-forge-store.sh
```

| File | SHA-256 after |
| --- | --- |
| om/omega_edge_v3_pi.om | `c74692a2ae67e75ada8c38cfd500e4c67a56ee3d67af65ad36dfc7cbb5497dca` |
| edge | `42c91188861b49af9f48d99fd2874de8efa6ac7d3c58fac7e739acc37a510f91` |
| sitemap | `cd42ca804b7b19abb0b05006506cbabdac52c569155e1d5ff7bfcdd23c5cc6aa` |
| reads | `29e334da776025a45d63710dcb9869edfc92191b5c686e66be9c5c0e2dccddfd` |
| projection | `07ddfacf5a801e06bbab7c5918531a6272585db41d354b33cd180662b3c4116a` |
| sync-forge-store.sh | `4e09e2e656d3f9f990ed7427297f5c1b17d508a9551ec6113d23c0922491c8a5` |

Run `reads` after checking and making the built programs executable. It uses
the same admission function as the service with synthetic clients and a
synthetic clock. Two clients each get 30 sequential public reads from full
buckets. The heavier class shares a 60-request burst and four requests per
second of sustained capacity. The IP budget refills within ten seconds.
Existing concurrency limits still apply. POST and search keep their separate
budgets. The first control lowers the individual burst. The second leaves
one burst for both readers.

The following check includes a name already listed by the static builder, an
unpublished name and a near match for the visibility field. Only the public
entry should appear, once in the XML and once as a name and short commit.

```sh
chmod 700 reads projection sitemap
./reads
sed 's/RL_READ_BURST ulong 30000/RL_READ_BURST ulong 20000/' reads.om > smaller.om
sed 's/RL_READ_GLOBAL ulong 60000/RL_READ_GLOBAL ulong 30000/' reads.om > shared.om
"$OMC" < smaller.om > smaller
"$OMC" < shared.om > shared
chmod 700 smaller shared
rc=0
./smaller || rc=$?
test "$rc" = 21
rc=0
./shared || rc=$?
test "$rc" = 22
rev=abcde12345abcde12345abcde12345abcde12345
printf 'demo\tfixture\tmain\t%s\tpublic\nhidden\tfixture\tmain\t%s\tprivate\nother\tfixture\tmain\t%s\tpublic-old\n' "$rev" "$rev" "$rev" > demo.tsv
cat > expected.xml <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://interplane.io/</loc></url>
  <url><loc>https://interplane.io/drakestapleton/demo</loc></url>
</urlset>
XML
printf 'demo\tabcde1234\n' > expected.tsv
cat expected.xml expected.tsv > expected
./projection < demo.tsv > actual
cmp expected actual
rc=0
cat demo.tsv demo.tsv | ./projection > refused || rc=$?
test "$rc" = 19
test ! -s refused
```

Run the sitemap program **inside a disposable root** containing copies of
`var/www/interplane.io/sitemap.xml` and
`var/lib/interplane-forge/store/catalog.tsv`. It writes two files beside the
static sitemap. Compare the public rows against the input in order. Only
an exact public flag qualifies. Each row in the browser index carries
only a name and a nine-character commit prefix. The
static builder owns the non-project routes. The catalog owns the project
routes. The browser has a direct Explore link when the index is unavailable.

Refuse missing input (10), a broken closing tag (13), a truncated row (14),
an invalid public slug or commit (15), a zero-row input (16) and
a repeated name (19). Check byte identity of both previous outputs after
each refusal. Each output is staged before publication and replaced by
rename. The two renames are separate operations.

The reachability of a project in this index requires exactly one public
catalog row and a match on its name and project id. The native builder
emits a fixed XML declaration, one URL per line with two spaces and a
literal path. Unknown input formats stop both writes. Static project URLs
are discarded before rebuilding from the public catalog.

Continue in the same isolated directory, using GNU sed on Linux. Exercise
visibility changes, an absent name, identity drift, repeated names,
invalid XML formatting, timer overlap and failure on the second rename.

```sh
work=$(mktemp -d "$PWD/cases-XXXXXX")
cp sitemap demo.tsv expected.* "$work/"
cd "$work"
web=var/www/interplane.io
store=var/lib/interplane-forge/store
mkdir -p "$web" "$store"
catfile="$store/catalog.tsv"
xml="$web/sitemap.xml"
out="$web/sitemap-full.xml"
tab="$web/projects.tsv"
cp demo.tsv "$catfile"
sed '/^<\/urlset>/i\  <url><loc>https://interplane.io/drakestapleton/hidden</loc></url>\n  <url><loc>https://interplane.io/drakestapleton/missing</loc></url>' expected.xml > canonical
cp canonical "$xml"
./sitemap
cmp "$out" expected.xml
cmp "$tab" expected.tsv
head -1 demo.tsv > first
sed 's/abcde1234/fedcb4321/g' first > next
./sitemap --before < next
./sitemap --verify < first
for issue in absent id private duplicate; do
  case "$issue" in
    absent) sed '/^demo/d;s/^other.*public-old$/extra\tfixture\tmain\tabcde12345abcde12345abcde12345abcde12345\tpublic/' demo.tsv > "$catfile";;
    id) sed '1s/fixture/another/' demo.tsv > "$catfile";;
    private) sed '1s/public$/private/;3s/public-old$/public/' demo.tsv > "$catfile";;
    duplicate) cat demo.tsv first > "$catfile";;
  esac
  rc=0
  ./sitemap --before < next || rc=$?
  case "$issue" in duplicate) test "$rc" = 19;; *) test "$rc" = 20;; esac
  cmp "$out" expected.xml
  cmp "$tab" expected.tsv
done
cp demo.tsv "$catfile"
for change in indent multiline; do
  case "$change" in
    indent) sed '/hidden/s/^  //' canonical > "$xml";;
    multiline) sed '/hidden/s/<url><loc>/<url>\n    <loc>/' canonical > "$xml";;
  esac
  rc=0
  ./sitemap || rc=$?
  test "$rc" = 13
  cmp "$out" expected.xml
  cmp "$tab" expected.tsv
done
cp canonical "$xml"
rc=0
./sitemap --verify < next || rc=$?
test "$rc" = 20
cat next > "$catfile"
rc=0
./sitemap --verify < next || rc=$?
test "$rc" = 22
./sitemap
./sitemap --verify < next
printf 'demo\tfedcb4321\n' | cmp - "$tab"
mv "$out" saved.xml
mkdir "$out"
cp demo.tsv "$catfile"
rc=0
./sitemap || rc=$?
test "$rc" = 18
cmp "$tab" expected.tsv
rmdir "$out"
mv saved.xml "$out"
./sitemap
./sitemap --verify < first
cmp "$out" expected.xml
cmp "$tab" expected.tsv
sed 's/public$/private/' demo.tsv > "$catfile"
./sitemap
test ! -s "$tab"
sed '/drakestapleton/d' expected.xml | cmp - "$out"
: > "$catfile"
rc=0
./sitemap || rc=$?
test "$rc" = 16
test ! -s "$tab"
echo 'PASS public projection, push checks, strict sitemap, stale generation and rename recovery'
cd ..
```

## Test the publisher before review

Use the two files from the isolated build. The test creates two disposable
stores. A local transport double runs both real rsync phases and the row
update, using local Git, GNU coreutils and flock. The test never calls the
live service. Run [the review checks](REVIEW-LESSONS.md) after any change.

```sh
bash "$OPS/test-publisher.sh" "$PWD/sync-forge-store.sh" "$PWD/sitemap"
for route in ev_t_p_ptsv ev_t_p_soak ev_t_p_playrun; do
  mode=1
  if test "$route" = ev_t_p_playrun; then mode=3; fi
  grep -A2 "if ev_req_eq u0 plen $route$" om/omega_edge_v3_pi.om | grep -q "ev_t_405 ev_t_b405 $mode$"
done
```

The worker accepts GET and HEAD for both read routes and POST for the
compiler. Compare the actual Allow headers on the isolated listener.
Before deleting a final registration, first mark it private through the
registration process. Run the generator and check an empty TSV and the
absence of project URLs in the new sitemap. Only then remove the row.
A zero-byte input alone signals a possible interrupted write and leaves
the last checked outputs in place.

## Publish and verify

Use the existing system service with its working directory at the filesystem
root. Validate the new XML and the TSV before deploying the browser index.
Install the verified service before enabling the push hook. The hook
requires an existing public row on both sides. A registration or visibility
change uses the existing registration process separately. The hook selects
only an eligible default ref and checks the synced ref on both hosts.
Each rsync receiver and the row update take the project and catalog locks
in that order. The receiver runs the public identity check under those
locks and holds both until it exits. It excludes the lock and registration
row. The second transfer compares content because simultaneous pushes
can produce different refs of the same size and timestamp.

The hook checks the row with `--before`, starts the service after syncing, then
uses `--verify` to require the exact new row and byte equality of both
files with a fresh projection. Both checks read a single row on standard
input. Neither writes files. A job already running against older data may
finish first. The hook retries once and reports failure if either file is
still behind. The timer remains a fallback. The worker opens the current
TSV and XML files on each read.

Each rename is atomic on its own. If the second rename fails, the TSV can
be newer than the XML. Treat exit 18 and a failed comparison (22) as
unconfirmed publication. Restore the destination permissions or space and
start the existing service again. Verify both files before reporting
success. Keep the last recoverable copies until this check passes.

Test the two website workers on the isolated listener first. The AienOS
POST route forwards to the existing Pi compiler. A request for the live
Spark reading on the forge reads the same atomic file as the personal site.
A missing feed returns an error. No client submits code on page load.

After review, replace the verified binaries and corresponding source files
atomically. Restart only the two affected website workers. Check their
status, a successful compile, a one-bit refusal, a public project, the
sensor, the new index and the sitemap. Verify a public push reaches both
the project page and the catalog. If a check fails, restore the saved
publisher, programs, source and public files and recheck both workers.
