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
| om/omega_edge_v3_pi.om | `67c10f1a9ecacc4eb0be93198d61f9a69dd4f80f83fa1b43ed40823abcb50a87` |
| edge | `e40f3d5a21bdb66867dcd828f08df0e34312ab7751aa17279d72bb4392536a8b` |
| sitemap | `f20569f496acfcef361175f8ec7c1807a630821a7a7c168683a9070bbb6a292b` |
| reads | `a424665ceb122e26784e03990223319b5777d6d7d6b2fbc043fa8814ee5588f6` |
| projection | `cc322b689010718a3fa5ff6504eb19ae947ac992717ddfbbcd11ff880cd8d786` |
| sync-forge-store.sh | `0a30f3a19fb240efcef2e12eab5298b5a19d0f12583b14012bb5df7d4f20d160` |

Run `reads` after checking and making the built programs executable. It uses
synthetic clients and a synthetic clock. The previous source fails with code
21. The new source admits 30 sequential public reads per client at one
instant. The existing concurrency limits still apply. The heavier read class
recovers a full burst within ten seconds. The ordinary class retains its
faster refill. POST and search have separate budgets.

The following check includes a name already listed by the static builder, an
unpublished name and a near match for the visibility field. Only the public
entry should appear, once in the XML and once as a name and short commit.

```sh
chmod 700 reads projection
./reads
printf 'demo\tfixture\tmain\t%040d\tpublic\nhidden\tfixture\tmain\t%040d\tprivate\nother\tfixture\tmain\t%040d\tpublic-old\n' 1 2 3 > demo.tsv
./projection < demo.tsv
rc=0
cat demo.tsv demo.tsv | ./projection > refused || rc=$?
test "$rc" = 19 && test ! -s refused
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
an invalid public slug or commit (15), an empty public projection (16) and
a repeated name (19). Check byte identity of both previous outputs after
each refusal. Each output is staged before publication and replaced by
rename. The two renames are separate operations.

## Publish and verify

Use the existing system service with its working directory at the filesystem
root. Validate the new XML and the TSV before deploying the browser index.
The push hook starts that same service after the updated public catalog
reaches the hub. The existing timer remains a fallback.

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
