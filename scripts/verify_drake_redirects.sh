#!/usr/bin/env bash
# Checks the moved-page redirects of drakestapleton.com on a running edge.
# Usage: scripts/verify_drake_redirects.sh [IP [PORT]]
# With no arguments it asks the live site. With an address it asks that edge
# and accepts its test certificate.
set -euo pipefail

HOST=www.drakestapleton.com
NEW=https://www.aienos.com/engineer
PORT="${2:-443}"
# The edge answers X25519 only. Some TLS libraries do not offer it by default.
OPT=(-sS -m 10 -o /dev/null --curves X25519)
if [ $# -ge 1 ]; then
  OPT+=(-k --resolve "$HOST:$PORT:$1")
fi
BASE="https://$HOST:$PORT"
FAIL=0
N=0

moved() {
  local old="$1" want="301 $2" got
  for path in "$old" "$old/" "$old/?from=test"; do
    got="$(curl "${OPT[@]}" -w '%{http_code} %{redirect_url}' "$BASE$path" || true)"
    N=$((N + 1))
    if [ "$got" != "$want" ]; then
      echo "FAIL $path: got '$got', want '$want'"
      FAIL=1
    fi
  done
}

# A near miss or a page that did not move must not be sent to the new site.
stays() {
  local got
  got="$(curl "${OPT[@]}" -w '%{http_code} %{redirect_url}' "$BASE$1" || true)"
  N=$((N + 1))
  case "$got" in
    "$2 "*"$NEW"*|"") echo "FAIL $1: got '$got'"; FAIL=1 ;;
    "$2 "*) ;;
    *) echo "FAIL $1: got '$got', want $2"; FAIL=1 ;;
  esac
}

moved /philosophy "$NEW/philosophy/"
moved /glossary "$NEW/glossary/"
moved /donate "$NEW/donate/"
moved /cudaplusplus "$NEW/works/cudaplusplus/"
moved /works/cudaplusplus "$NEW/works/cudaplusplus/"
moved /chatgpt-vs-aien "$NEW/works/chatgpt-vs-aien/"
moved /works/chatgpt-vs-aien "$NEW/works/chatgpt-vs-aien/"
moved /infographics/chatgpt-vs-aien "$NEW/works/chatgpt-vs-aien/infographic/"
moved /endless-symphony "$NEW/works/endless-symphony/"
moved /works/endless-symphony "$NEW/works/endless-symphony/"
moved /the-continuation-test "$NEW/works/the-continuation-test/"
moved /works/the-continuation-test "$NEW/works/the-continuation-test/"

stays / 200
stays /works/ 200
stays /philosophyx 404
stays /works/philosophy/ 404

[ "$FAIL" = 0 ] || exit 1
echo "PASS: $N redirect checks"
