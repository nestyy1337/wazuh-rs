#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
scratch=$(mktemp -d "${TMPDIR:-/tmp}/wazuh-rs-report-test.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
current=$(jq -r '.include[] | select(.policy == "required") | .version' "$root/ci/matrix.json")
for version in $(jq -r '.include[].version' "$root/ci/matrix.json"); do
  mkdir -p "$scratch/matrix-$version"
  jq --arg version "$version" '
    . as $config | (.include[] | select(.version == $version)) as $row |
    {environment:($config | {suite_revision,platform,agent_base,fixture_dependencies} | . + {row:$row,commit:"fixture",source_dirty:false}),completed:true,
     cases:[$config.cases[] | {name:.,status:"passed",detail:null}],cleanup:{completed:true}} |
     if $row.policy == "required" then . + {native_management:{environment:.environment,completed:true,
       cases:[($config.catchup_cases + ($row.upgrade_cases // []))[] | {name:.,passed:true,detail:null}],
       upgrade_verification:{verified:true,binary:("v" + $row.version),package:($row.version + "-1"),wpk_sha512:$row.upgrade.wpk_sha512}}} else . end' "$root/ci/matrix.json" > "$scratch/matrix-$version/result.json"
done
jq --slurp '{suite_revision:1,results:.}' "$scratch"/matrix-*/result.json > "$scratch/baseline.json"
bash "$root/ci/report-matrix.sh" "$scratch" "$scratch/baseline.json" >/dev/null
jq -e 'all(.[]; .status == "passed")' "$scratch/summary.json" >/dev/null

jq '.cases[0].status = "failed"' "$scratch/matrix-4.10.5/result.json" > "$scratch/changed.json"
mv "$scratch/changed.json" "$scratch/matrix-4.10.5/result.json"
bash "$root/ci/report-matrix.sh" "$scratch" "$scratch/baseline.json" >/dev/null
jq -e '.[] | select(.version == "4.10.5") | .status == "failed" and .cases[0].regression' "$scratch/summary.json" >/dev/null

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
