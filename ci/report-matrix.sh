#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
directory=${1:?usage: report-matrix.sh RESULTS_DIRECTORY}
baseline_file=${2:-"$root/ci/baseline.json"}
mkdir -p "$directory"
shopt -s nullglob
reports=("$directory"/matrix-*/result.json)
if ((${#reports[@]})); then
  jq --slurp '.' "${reports[@]}" > "$directory/reports.json"
else
  printf '[]\n' > "$directory/reports.json"
fi
jq --null-input --slurpfile config "$root/ci/matrix.json" \
  --slurpfile baseline "$baseline_file" --slurpfile reports "$directory/reports.json" --arg expected_commit "${MATRIX_EXPECTED_COMMIT:-}" '
  def comparable($a; $b):
    $a.suite_revision == $b.suite_revision and $a.platform == $b.platform and
    $a.agent_base == $b.agent_base and
    $a.fixture_dependencies == $b.fixture_dependencies and
    ($a.row | {manager,indexer,agent_sha256,docker_source}) == ($b.row | {manager,indexer,agent_sha256,docker_source});
  [$config[0].include[] as $row |
    ([$reports[0][] | select(.environment.row.version == $row.version)] | first) as $result |
    ([$baseline[0].results[] | select(.environment.row.version == $row.version)] | first) as $before |
    {version:$row.version,policy:$row.policy,
     status:(if $result == null or ($expected_commit != "" and $result.environment.commit != $expected_commit) then "not_run"
       elif $result.completed != true or ($result.cases | map(.name) | sort) != ($config[0].cases | sort) then "infrastructure_error"
       elif any($result.cases[]; .status == "failed") then "failed" else "passed" end),
     phase:$result.phase,commit:$result.environment.commit,
     cases:[$result.cases[]? | . as $case |
       . + {regression:($before != null and comparable($result.environment; $before.environment) and
          (.status == "failed" or .status == "unavailable") and any($before.cases[]; .name == $case.name and .status == "passed"))}]}]
  ' > "$directory/summary.json"
{
  printf '# Wazuh compatibility observations\n\n'
  printf 'Each column is one pinned manager/indexer/agent tuple. Historical observations do not promise fixes or backports.\n\n'
  jq -r '"| Result | " + (map(.version + " (" + .policy + ")") | join(" | ")) + " |",
    "|---|" + (map("---") | join("|")) + "|",
    "| Overall | " + (map(.status) | join(" | ")) + " |",
    . as $rows | (map(.cases[].name) | unique)[] as $name |
    "| " + $name + " | " + ([$rows[] |
      ([.cases[] | select(.name == $name)] | first) as $case |
      if $case == null then "not_run" elif $case.regression then "REGRESSION" else $case.status end] | join(" | ")) + " |"
    ' "$directory/summary.json"
  printf '\nunavailable means a declared older endpoint returned HTTP 404. It is not a passing feature test. Seeded indexer cases test query contracts; ingestion.fim_alert tests actual ingestion.\n\n'
  jq -r '.[] | .version as $version | .cases[] | select(.detail != null) | "- " + $version + " / " + .name + ": " + .detail' "$directory/summary.json"
} > "$directory/matrix.md"
cat "$directory/matrix.md"
jq --exit-status 'all(.[] | select(.policy == "required"); .status == "passed")' "$directory/summary.json" >/dev/null
