#!/bin/bash
# One command: build lara.ipa on GitHub's macOS runners using *your* account,
# then download the finished ipa next to this script.
#
#   GH_TOKEN=github_pat_xxx ./scripts/ship_ipa.sh
#
# Token scopes: repo (contents: write, actions: read/write, workflows: write).
# Works with a fork or with the repo you already own — no local Xcode needed.
set -euo pipefail

UPSTREAM="${UPSTREAM:-Ping-2o/lara-f2}"
BRANCH="${BRANCH:-$(git rev-parse --abbrev-ref HEAD)}"
WORKFLOW="${WORKFLOW:-ipa.yml}"
RUNNER="${RUNNER:-xcode-27}"
CONFIG="${CONFIG:-Debug}"
API="https://api.github.com"

: "${GH_TOKEN:?set GH_TOKEN to a GitHub personal access token}"

die() { echo "ERROR: $*" >&2; exit 1; }
api() { curl -sS -H "Authorization: Bearer $GH_TOKEN" -H "Accept: application/vnd.github+json" "$@"; }

[ "$BRANCH" = "HEAD" ] && die "detached HEAD — check out a branch first"

echo "[1/6] who am I"
LOGIN=$(api "$API/user" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("login",""))')
[ -n "$LOGIN" ] || die "token rejected by GitHub"
echo "      $LOGIN"

# --- pick the repo the workflow should run in -------------------------------
OWNER_REPO="$UPSTREAM"
if [ "$(echo "$UPSTREAM" | cut -d/ -f1 | tr 'A-Z' 'a-z')" != "$(echo "$LOGIN" | tr 'A-Z' 'a-z')" ]; then
  FORK="$LOGIN/$(echo "$UPSTREAM" | cut -d/ -f2)"
  echo "[2/6] fork $UPSTREAM -> $FORK"
  api -X POST "$API/repos/$UPSTREAM/forks" >/dev/null || true
  for i in $(seq 1 30); do
    api "$API/repos/$FORK" >/dev/null 2>&1 && break
    sleep 5
  done
  OWNER_REPO="$FORK"
else
  echo "[2/6] using repo you own: $OWNER_REPO"
fi
echo "      $OWNER_REPO"

# Forks come with Actions disabled; enable it (and the workflow) or dispatch 422s.
api -X PUT "$API/repos/$OWNER_REPO/actions/permissions" \
  -d '{"enabled":true,"allowed_actions":"all"}' >/dev/null 2>&1 || true
api -X PUT "$API/repos/$OWNER_REPO/actions/workflows/$WORKFLOW/enable" >/dev/null 2>&1 || true

# --- push the branch --------------------------------------------------------
echo "[3/6] push $BRANCH"
git push "https://x-access-token:$GH_TOKEN@github.com/$OWNER_REPO.git" "$BRANCH:$BRANCH" --force-with-lease

# Give GitHub a moment to index the new branch.
sleep 5

# --- trigger ----------------------------------------------------------------
echo "[4/6] dispatch $WORKFLOW on $BRANCH (runner: $RUNNER)"
api -X POST \
  -H "Accept: application/vnd.github+json" \
  "$API/repos/$OWNER_REPO/actions/workflows/$WORKFLOW/dispatches" \
  -d "{\"ref\":\"$BRANCH\",\"inputs\":{\"configuration\":\"$CONFIG\",\"make_release\":true,\"runner\":\"$RUNNER\"}}" >/dev/null \
  || die "dispatch failed (workflow present on branch? token has actions:write?)"

# A push trigger may also fire on the same branch; only ever follow the run we
# dispatched, otherwise we can latch onto a run the concurrency group cancels.
RUN_ID=""
for i in $(seq 1 24); do
  RUN_ID=$(api "$API/repos/$OWNER_REPO/actions/workflows/$WORKFLOW/runs?branch=$(printf %s "$BRANCH" | sed 's|/|%2F|g')&event=workflow_dispatch&per_page=5" \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); r=d.get("workflow_runs") or []; print(r[0]["id"] if r else "")')
  [ -n "$RUN_ID" ] && break
  sleep 5
done
[ -n "$RUN_ID" ] || die "no dispatched workflow run appeared"
echo "[5/6] run $RUN_ID — https://github.com/$OWNER_REPO/actions/runs/$RUN_ID"

# --- wait for the mac runner ------------------------------------------------
for i in $(seq 1 180); do
  STATUS=$(api "$API/repos/$OWNER_REPO/actions/runs/$RUN_ID" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("status","")+":"+str(d.get("conclusion")))')
  case "$STATUS" in
    completed:success) echo "      build succeeded"; break ;;
    completed:*)       die "build finished as ${STATUS#completed:} — see the run log at the URL above" ;;
    *)                 printf "      %s (%ss)\n" "$STATUS" "$((i*10))"; sleep 10 ;;
  esac
  [ "$i" = 180 ] && die "timed out after 30 minutes"
done

# --- download ---------------------------------------------------------------
echo "[6/6] download ipa"
ART_URL=$(api "$API/repos/$OWNER_REPO/actions/runs/$RUN_ID/artifacts" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); a=[x for x in d.get("artifacts",[]) if x["name"].startswith("lara-ipa")]; print(a[0]["archive_download_url"] if a else "")')
[ -n "$ART_URL" ] || die "no lara-ipa artifact on that run"

TMP=$(mktemp -d)
curl -sSL -H "Authorization: Bearer $GH_TOKEN" -o "$TMP/ipa.zip" "$ART_URL"
unzip -qo "$TMP/ipa.zip" -d "$TMP"
IPA=$(find "$TMP" -name '*.ipa' -print -quit)
[ -n "$IPA" ] || die "artifact contained no .ipa"

OUT="${OUT:-lara-$(git rev-parse --short HEAD).ipa}"
cp "$IPA" "$OUT"
echo
echo "done:  $OUT  ($(du -h "$OUT" | cut -f1))"
if command -v shasum >/dev/null 2>&1; then echo "sha256: $(shasum -a 256 "$OUT" | cut -d' ' -f1)"; fi
echo "signed: no (unsigned/pseudo-signed) — install via TrollStore, SideStore/AltStore, or your own signing service"
