#!/usr/bin/env bash
# Test only. Supply the isolated patched publisher and compiled generator.
# All repositories, catalog rows and locks live inside a disposable directory.
# Use real Git and rsync. The transport intercepts the receiver before it starts.
set -euo pipefail
export LC_ALL=C
test -f "$1" && test -x "$2"
qa=$(mktemp -d /tmp/omega-publisher.XXXXXXXX)
trap 'rm -rf -- "$qa"' EXIT
export qa HOME="$qa/owner-home" XDG_RUNTIME_DIR="$qa" BAZINGA_HUB=fixture.invalid
cp "$1" "$qa/hook"
cp "$2" "$qa/sitemap"
cd "$qa"
export PATH="$qa/bin:/usr/bin:/bin"
a="$qa/var/lib/interplane-forge/store"
f="$HOME/interplane-store-owner"
m="$qa/var/www/interplane.io"
g="$HOME/git/demo.git"
mkdir -p bin "$m" "$a/projects/demo" "$f/projects/demo" "$HOME/git"
cat >"$m/sitemap.xml" <<'ENDXML'
<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://interplane.io/</loc></url>
</urlset>
ENDXML
git init -q --bare -b main "$g"
git init -q --bare -b main "$f/projects/demo/repo.git"
git init -q --bare -b main other.git
for gitdir in "$g" other.git;do
  tree=$(git --git-dir="$gitdir" mktree </dev/null)
  ref=$(git --git-dir="$gitdir" -c user.name=Fixture -c user.email=fixture@example.org commit-tree "$tree" -m "$gitdir")
  git --git-dir="$gitdir" update-ref refs/heads/main "$ref"
done
sha=$(git --git-dir="$g" rev-parse main)
rev=$(git --git-dir=other.git rev-parse main)
test "$rev" != "$sha"
printf 'demo\t%064d\tmain\t%s\tpublic\nother\tsecond\tmain\t%s\tpublic\n' 1 "$rev" "$rev" > original
sed "1s/$rev/$sha/" original > wanted
cat >bin/ssh <<'TRANSPORT'
#!/usr/bin/env bash
set -euo pipefail
cd "$qa"
while [ "$#" -gt 0 ] && [ "$1" != fixture.invalid ];do shift;done
test "$#" -ge 2
shift
cmd="$*"
a="$qa/var/lib/interplane-forge/store"
project="$a/projects/demo"
case "$cmd" in
  "cd / && /usr/local/bin/omega-sitemap-gen --before")
    echo before >>calls
    ./sitemap --before
    exit;;
  *"--verify")
    echo verify >>calls
    if [[ "$fixture" != offline && ( "$fixture" != race || $(grep -c ^verify calls) -gt 1 ) ]]; then
      ./sitemap </dev/null
    fi
    ./sitemap --verify
    exit;;
  *"--server"*)
    echo copy >>calls
    phase=$(grep -c '^copy' calls)
    if [ "$fixture:$phase" = success:2 ];then
      # Equal seconds and sizes must not mask a different 40-character tip.
      touch -r "$HOME/interplane-store-owner/projects/demo/repo.git/refs/heads/main" "$project/repo.git/refs/heads/main"
    fi
    case "$phase:$fixture" in
      1:early-*|2:late-*)
        # A new registration with its own commit, objects and unrelated file.
        mv "$project/repo.git" prior.git
        cp -a other.git "$project/repo.git"
        echo replacement > "$project/extra"
        case "$fixture" in
          *-private) sed -i '1s/public/private/' "$a/catalog.tsv";;
          *-id) sed -i '1s/00000000/10000000/' "$a/catalog.tsv";;
          *-row) sed -i 's/public/private/' "$project/catalog.row";;
          *-duplicate) head -1 original >>"$a/catalog.tsv";;
        esac
        cp "$a/catalog.tsv" at-change
        cp "$project/catalog.row" at-row
        ;;
    esac;;
  "set -eu"*)
    echo row >>calls
    if [[ "$fixture" == final-private ]];then
      sed -i '1s/public/private/' "$a/catalog.tsv"
      cp "$a/catalog.tsv" at-change
      cp "$project/catalog.row" at-row
    fi
    if [[ "$fixture" == missing-ref ]];then
      git --git-dir="$project/repo.git" update-ref -d refs/heads/main
    fi;;
  *) exit 92;;
esac
cmd=${cmd//\/var\/lib\/interplane-forge\/store/$a}
cmd=${cmd//\/usr\/local\/bin\/omega-sitemap-gen/$qa\/sitemap}
cmd=${cmd//$'cd /\n'/$'cd "$qa"\n'}
[[ "$cmd" != *'sudo '* && "$cmd" != *"'/var/lib/"* && "$cmd" != *' /var/lib/'* ]]
bash -c "$cmd"
TRANSPORT
# Probe the locks from outside the receiver's inherited file descriptions.
cat >bin/rsync <<'TRANSFER'
#!/usr/bin/env bash
set -euo pipefail
if [ "$1" = --server ];then
  a="$qa/var/lib/interplane-forge/store"
  for lock in "$a/projects/demo/lock" "$a/catalog.lock";do
    r=0
    flock -n "$lock" true || r=$?
    test "$r" = 1
  done
  echo locked >> "$qa/calls"
fi
exec /usr/bin/rsync "$@"
TRANSFER
chmod 700 bin/ssh bin/rsync
for fixture in success race absent duplicate private wrongid offline duplicate-owner \
    early-id early-private early-row early-duplicate late-private late-id late-row \
    late-duplicate final-private missing-ref excluded-default;do
  export fixture
  : >calls
  rm -f at-change at-row
  git --git-dir="$g" symbolic-ref HEAD refs/heads/main
  rm -rf "$a/projects/demo" prior.git
  mkdir -p "$a/projects/demo"
  cp -a other.git "$a/projects/demo/repo.git"
  head -1 original > "$a/projects/demo/catalog.row"
  head -1 original > "$f/projects/demo/catalog.row"
  cp original "$a/catalog.tsv"
  cp original "$f/catalog.tsv"
  ./sitemap
  case "$fixture" in
    excluded-default)
      git --git-dir="$g" update-ref refs/heads/private-fixture "$sha"
      git --git-dir="$g" symbolic-ref HEAD refs/heads/private-fixture;;
    absent) sed -i '1d' "$a/catalog.tsv";;
    duplicate) head -1 original >> "$a/catalog.tsv";;
    duplicate-owner) head -1 original >> "$f/catalog.tsv";;
    private) sed -i '1s/public/private/' "$a/catalog.tsv";;
    wrongid) sed -i '1s/00000000/10000000/' "$a/catalog.tsv";;
  esac
  cp "$a/catalog.tsv" hub.before
  rc=0
  bash ./hook demo 2>error || rc=$?
  printf '%s rc=%d calls=' "$fixture" "$rc";tr '\n' ' ' <calls;echo
  case "$fixture" in
    success|race)
      if [ "$rc" != 0 ];then cat error;exit 1;fi
      test "$(grep -c ^locked calls)" = 2
      cmp "$a/catalog.tsv" wanted
      cmp "$f/catalog.tsv" wanted
      head -1 wanted | ./sitemap --verify
      if [ "$fixture" = race ];then test "$(grep -c ^verify calls)" = 2;else test "$(grep -c ^verify calls)" = 1;fi;;
    early-*|late-*)
      test "$rc" != 0
      cmp at-change "$a/catalog.tsv"
      cmp at-row "$a/projects/demo/catalog.row"
      diff -qr other.git "$a/projects/demo/repo.git"
      grep -qx replacement "$a/projects/demo/extra"
      test "$(git --git-dir="$a/projects/demo/repo.git" rev-parse main)" = "$rev"
      if git --git-dir="$a/projects/demo/repo.git" cat-file -e "$sha" 2>/dev/null;then exit 1;fi
      if grep -qE 'row|verify' calls;then exit 1;fi;;
    final-private)
      test "$rc" != 0
      cmp at-change "$a/catalog.tsv"
      cmp at-row "$a/projects/demo/catalog.row"
      if grep -q verify calls;then exit 1;fi;;
    missing-ref) test "$rc" != 0;cmp hub.before "$a/catalog.tsv";if grep -q verify calls;then exit 1;fi;;
    offline) test "$rc" = 1;test "$(grep -c verify calls)" = 2;;
    *) test "$rc" != 0;cmp "$a/catalog.tsv" hub.before;if grep -qE 'copy|row|verify' calls;then exit 1;fi;;
  esac
done
echo 'PASS both receivers locked, changed registrations and destination repositories preserved'
