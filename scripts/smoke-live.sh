#!/usr/bin/env bash
# Live smoke test: two fresh accounts attack each other on a deployed TrustVault (G1-G5 + CSRF).
# Usage: npm run smoke -- https://your-app.onrender.com   (defaults to the live deploy)
# Leaves two live-owner-*/live-grantee-* accounts behind; the test document is deleted at the end.
U=${1:-https://trustvault-dnnk.onrender.com}
D=$(mktemp -d)
RUN=$(date +%s)
OWNER="live-owner-$RUN@example.com"; GRANTEE="live-grantee-$RUN@example.com"; PW="live-check-pass-$RUN"
pass=0; fail=0
check() { if [ "$2" = "$3" ]; then echo "PASS  $1 ($2)"; pass=$((pass+1)); else echo "FAIL  $1 (got $2, want $3)"; fail=$((fail+1)); fi; }
c() { curl -s --max-time 60 -b "$D/$1" -c "$D/$1" -H "Origin: $U" "${@:2}"; }
code() { c "$1" -o /dev/null -w '%{http_code}' "${@:2}"; }
csrf() { c "$1" "$U/documents" | grep -o 'name="_csrf" value="[^"]*"' | head -1 | sed 's/.*value="//;s/"//'; }

for who in owner grantee; do
  email=$([ $who = owner ] && echo $OWNER || echo $GRANTEE)
  c $who "$U/signup" -o /dev/null
  t=$(c $who "$U/signup" | grep -o 'name="_csrf" value="[^"]*"' | head -1 | sed 's/.*value="//;s/"//')
  check "signup $who" "$(code $who -X POST "$U/signup" --data-urlencode "_csrf=$t" --data-urlencode "email=$email" --data-urlencode "password=$PW")" 302
done
grep -q '__Host-tv_session' "$D/owner" && check "cookie is __Host- prefixed" yes yes || check "cookie is __Host- prefixed" no yes
c owner -sI "$U/documents" >/dev/null
OT=$(csrf owner); GT=$(csrf grantee)

printf 'LIVE-SECRET-%s\n' "$RUN" > "$D/secret.txt"
loc=$(c owner -o /dev/null -w '%{redirect_url}' -F "_csrf=$OT" -F "file=@$D/secret.txt;type=text/plain" "$U/documents")
DOC=$(echo "$loc" | grep -oE '[0-9a-f-]{36}')
[ -n "$DOC" ] && check "owner upload" ok ok || { check "owner upload" "$loc" doc-url; exit 1; }

# G1: grantee has nothing yet
for p in "" /view /raw /download /audit /delete; do check "G1 stranger GET /documents/:id$p" "$(code grantee "$U/documents/$DOC$p")" 404; done
check "G1 stranger never sees the secret" "$(c grantee "$U/documents/$DOC/view" | grep -c LIVE-SECRET)" 0
check "G1 logged-out GET redirects to login" "$(curl -s -o /dev/null -w '%{http_code}' "$U/documents/$DOC")" 302

# G3: share view only
check "owner shares view" "$(code owner -X POST "$U/documents/$DOC/shares" --data-urlencode "_csrf=$OT" --data-urlencode "email=$GRANTEE" -d permission=view)" 303
check "G3 view-only can view" "$(c grantee "$U/documents/$DOC/view" | grep -c "LIVE-SECRET-$RUN")" 1
check "G3 view-only cannot download" "$(code grantee "$U/documents/$DOC/download")" 404

# G4: grantee tries owner-only actions with their own valid token
check "G4 grantee delete refused" "$(code grantee -X POST "$U/documents/$DOC/delete" --data-urlencode "_csrf=$GT")" 404
check "G4 grantee re-share refused" "$(code grantee -X POST "$U/documents/$DOC/shares" --data-urlencode "_csrf=$GT" --data-urlencode "email=$GRANTEE" -d permission=download)" 404
check "G4 file still there for owner" "$(code owner "$U/documents/$DOC")" 200

# CSRF
check "CSRF: no token refused" "$(code owner -X POST "$U/documents/$DOC/delete")" 403
check "CSRF: foreign Origin refused" "$(curl -s -o /dev/null -w '%{http_code}' -b "$D/owner" -H 'Origin: https://evil.example' -X POST --data-urlencode "_csrf=$OT" "$U/documents/$DOC/delete")" 403

# upgrade to download, then G2 revoke while grantee session stays alive
check "owner upgrades to download" "$(code owner -X POST "$U/documents/$DOC/shares" --data-urlencode "_csrf=$OT" --data-urlencode "email=$GRANTEE" -d permission=download)" 303
check "download level can download" "$(code grantee "$U/documents/$DOC/download")" 200
GID=$(c owner "$U/documents/$DOC" | grep -oE "/shares/[0-9a-f-]{36}/revoke" | head -1 | cut -d/ -f3)
check "owner revokes" "$(code owner -X POST "$U/documents/$DOC/shares/$GID/revoke" --data-urlencode "_csrf=$OT")" 303
check "G2 next download after revoke" "$(code grantee "$U/documents/$DOC/download")" 404
check "G2 next view after revoke" "$(code grantee "$U/documents/$DOC/view")" 404

# G5 audit
A=$(c owner "$U/documents/$DOC/audit")
for a in upload share download revoke; do check "G5 audit has $a" "$(echo "$A" | grep -ci ">$a<" | head -1 | awk '{print ($1>0)?"yes":"no"}')" yes; done
check "G5 denied attempts logged" "$(echo "$A" | grep -ci denied | awk '{print ($1>0)?"yes":"no"}')" yes
check "G5 chain verified banner" "$(c owner "$U/audit" | grep -ci 'chain verified' | awk '{print ($1>0)?"yes":"no"}')" yes

# clean up: owner deletes the test document
check "owner deletes" "$(code owner -X POST "$U/documents/$DOC/delete" --data-urlencode "_csrf=$OT")" 303
echo "--- $pass passed, $fail failed. accounts: $OWNER / $GRANTEE"
rm -rf "$D"
[ "$fail" -eq 0 ]
