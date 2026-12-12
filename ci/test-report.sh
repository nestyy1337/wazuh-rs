#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
scratch=$(mktemp -d "${TMPDIR:-/tmp}/wazuh-rs-report-test.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
current=$(jq -r '.include[] | select(.native_workflows) | .version' "$root/ci/matrix.json")
for version in $(jq -r '.include[].version' "$root/ci/matrix.json"); do
  mkdir -p "$scratch/matrix-$version"
  jq --arg version "$version" '
    . as $config | (.include[] | select(.version == $version)) as $row |
    {environment:($config | {suite_revision,platform,agent_base,fixture_dependencies} | . + {row:$row,commit:"fixture",source_dirty:false}),completed:true,
     cases:[$config.cases[] | {name:.,status:"passed",detail:null}],cleanup:{completed:true}} |
     if $row.native_workflows then . + {native_management:{environment:.environment,completed:true,
       cases:[($config.catchup_cases + ($row.upgrade_cases // []))[] | {name:.,passed:true,detail:null}],
       upgrade_verification:{verified:true,binary:("v" + $row.version),package:($row.version + "-1"),wpk_sha512:$row.upgrade.wpk_sha512}}} else . end' "$root/ci/matrix.json" > "$scratch/matrix-$version/result.json"
done
jq --slurp '{suite_revision:1,results:.}' "$scratch"/matrix-*/result.json > "$scratch/baseline.json"
bash "$root/ci/report-matrix.sh" "$scratch" "$scratch/baseline.json" >/dev/null
jq -e 'all(.[]; .status == "passed")' "$scratch/summary.json" >/dev/null

old="$scratch/matrix-4.10.5/result.json"
cp "$old" "$scratch/old.json"
jq '(.cases[] | select(.name == "inventory.users" or .name == "inventory.services")).status = "unavailable"' \
  "$scratch/old.json" > "$old"
MATRIX_EXPECTED_COMMIT=fixture bash "$root/ci/report-matrix.sh" "$scratch" "$scratch/baseline.json" >/dev/null
grep -Fq "Commit \`fixture\`" "$scratch/capabilities.md"
grep -Fq '| 4.10.5 | passed | passed | passed | passed | unavailable | passed | passed | passed | n/a |' "$scratch/capabilities.md"
grep -Fq "| $current | passed | passed | passed | passed | passed | passed | passed | passed | passed |" "$scratch/capabilities.md"

jq '.cases[0].status = "failed"' "$scratch/old.json" > "$old"
if bash "$root/ci/report-matrix.sh" "$scratch" "$scratch/baseline.json" >/dev/null; then
  printf 'Failed older row incorrectly passed the gate\n' >&2; exit 1
fi
jq -e '.[] | select(.version == "4.10.5") | .status == "failed" and .cases[0].regression' "$scratch/summary.json" >/dev/null
grep -Fq '| 4.10.5 | failed | failed |' "$scratch/capabilities.md"

rm "$old"
if bash "$root/ci/report-matrix.sh" "$scratch" >/dev/null; then
  printf 'Missing older row incorrectly passed the gate\n' >&2; exit 1
fi
grep -Fq '| 4.10.5 | not_run | not_run |' "$scratch/capabilities.md"
cp "$scratch/old.json" "$old"

# Candidate results use the run-specific profile, never a matching stable row.
candidate="$scratch/candidate"
mkdir -p "$candidate/matrix-4.10.6-rc1"
jq '.include = [.include[0] | .version = "4.10.6-rc1" | .policy = "observe"]' \
  "$root/ci/matrix.json" > "$candidate/profile.json"
jq --slurpfile config "$candidate/profile.json" '.environment.row = $config[0].include[0]' \
  "$old" > "$candidate/matrix-4.10.6-rc1/result.json"
MATRIX_CONFIG="$candidate/profile.json" bash "$root/ci/report-matrix.sh" "$candidate" >/dev/null
jq -e 'length == 1 and .[0].version == "4.10.6-rc1" and .[0].status == "passed"' "$candidate/summary.json" >/dev/null

if MATRIX_EXPECTED_COMMIT=new_commit bash "$root/ci/report-matrix.sh" "$scratch" >/dev/null; then
  printf 'Stale report incorrectly passed the gate\n' >&2; exit 1
fi
jq -e 'all(.[]; .status == "not_run" and .cases == [])' "$scratch/summary.json" >/dev/null

cp "$scratch/matrix-$current/result.json" "$scratch/valid.json"
jq 'del(.native_management.upgrade_verification)' "$scratch/valid.json" > "$scratch/matrix-$current/result.json"
if bash "$root/ci/report-matrix.sh" "$scratch" >/dev/null; then
  printf 'Missing upgrade verification incorrectly passed the gate\n' >&2; exit 1
fi
jq '.native_management.upgrade_verification.binary = "v4.13.1"' "$scratch/valid.json" > "$scratch/matrix-$current/result.json"
if bash "$root/ci/report-matrix.sh" "$scratch" >/dev/null; then
  printf 'Unchanged agent binary incorrectly passed the gate\n' >&2; exit 1
fi
for expression in 'del(.environment.source_dirty)' '.environment.source_dirty = true' '.environment.source_dirty = "false"'; do
  jq "$expression" "$scratch/valid.json" > "$scratch/matrix-$current/result.json"
  if MATRIX_EXPECTED_COMMIT=fixture bash "$root/ci/report-matrix.sh" "$scratch" >/dev/null; then
    printf 'Missing or dirty source provenance incorrectly passed the commit gate\n' >&2; exit 1
  fi
done
jq '.environment.row.native_workflows = false' "$scratch/valid.json" > "$scratch/matrix-$current/result.json"
if bash "$root/ci/report-matrix.sh" "$scratch" >/dev/null; then
  printf 'Mismatched capability flags incorrectly passed the gate\n' >&2; exit 1
fi
jq '.environment.row.manager = "different-image"' "$scratch/valid.json" > "$scratch/matrix-$current/result.json"
if bash "$root/ci/report-matrix.sh" "$scratch" >/dev/null; then
  printf 'Wrong environment incorrectly passed the gate\n' >&2; exit 1
fi
jq -e --arg current "$current" '.[] | select(.version == $current) | .status == "infrastructure_error" and .cases == []' "$scratch/summary.json" >/dev/null

jq '.cases[0].status = "unavailable"' "$scratch/valid.json" > "$scratch/matrix-$current/result.json"
if bash "$root/ci/report-matrix.sh" "$scratch" >/dev/null; then
  printf 'Undeclared unavailable case incorrectly passed the gate\n' >&2; exit 1
fi
cp "$scratch/valid.json" "$scratch/matrix-$current/result.json"

jq '.cleanup.completed = false' "$scratch/valid.json" > "$scratch/matrix-$current/result.json"
if bash "$root/ci/report-matrix.sh" "$scratch" >/dev/null; then
  printf 'Failed cleanup incorrectly passed the gate\n' >&2; exit 1
fi
jq -e --arg current "$current" '.[] | select(.version == $current) | .status == "infrastructure_error"' "$scratch/summary.json" >/dev/null
cp "$scratch/valid.json" "$scratch/matrix-$current/result.json"

jq 'del(.native_management)' "$scratch/valid.json" > "$scratch/matrix-$current/result.json"
if bash "$root/ci/report-matrix.sh" "$scratch" >/dev/null; then
  printf 'Missing management suite incorrectly passed the gate\n' >&2; exit 1
fi
jq '.native_management.cases[0].passed = false' "$scratch/valid.json" > "$scratch/matrix-$current/result.json"
if bash "$root/ci/report-matrix.sh" "$scratch" >/dev/null; then
  printf 'Failed management suite incorrectly passed the gate\n' >&2; exit 1
fi
jq -e --arg current "$current" '.[] | select(.version == $current) | .status == "failed"' "$scratch/summary.json" >/dev/null
cp "$scratch/valid.json" "$scratch/matrix-$current/result.json"

jq '.cases = []' "$scratch/matrix-$current/result.json" > "$scratch/changed.json"
mv "$scratch/changed.json" "$scratch/matrix-$current/result.json"
if bash "$root/ci/report-matrix.sh" "$scratch" >/dev/null; then
  printf 'Missing cases incorrectly passed the gate\n' >&2; exit 1
fi
jq -e --arg current "$current" '.[] | select(.version == $current) | .status == "infrastructure_error"' "$scratch/summary.json" >/dev/null

rm "$scratch/matrix-$current/result.json"
if bash "$root/ci/report-matrix.sh" "$scratch" >/dev/null; then
  printf 'Missing target artifact incorrectly passed the gate\n' >&2; exit 1
fi
jq -e --arg current "$current" '.[] | select(.version == $current) | .status == "not_run"' "$scratch/summary.json" >/dev/null
printf 'Matrix reporting and regression checks passed\n'
