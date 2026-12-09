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
    ($a.row | {manager,indexer,agent_sha256,docker_source,upgrade}) == ($b.row | {manager,indexer,agent_sha256,docker_source,upgrade});
  [$config[0].include[] as $row |
    ([$reports[0][] | select(.environment.row.version == $row.version)] | first) as $candidate |
    (if $candidate != null and ($expected_commit == "" or
        ($candidate.environment.commit == $expected_commit and $candidate.environment.source_dirty == false))
      then $candidate else null end) as $result |
    ([$baseline[0].results[] | select(.environment.row.version == $row.version)] | first) as $before |
    {version:$row.version,policy:$row.policy,
     status:(if $result == null then "not_run"
       elif $result.completed != true or $result.cleanup.completed != true or
         (comparable($result.environment; $config[0] + {row:$row}) | not) or
         ($result.cases | map(.name) | sort) != ($config[0].cases | sort) or
         any($result.cases[]; .status != "passed" and .status != "failed" and
           (.status != "unavailable" or $row.extended_inventory or
             (.name != "inventory.users" and .name != "inventory.services"))) then "infrastructure_error"
       elif $row.policy == "required" and
         ($result.native_management.completed != true or
           $result.native_management.environment != ($result.environment | del(.crate_version,.reported_agent_version,.reported_indexer,.reported_manager_version)) or
           (($result.native_management.cases // []) | map(.name) | sort) != (($config[0].catchup_cases + ($row.upgrade_cases // [])) | sort) or
           ($row.upgrade != null and ($result.native_management.upgrade_verification.verified != true or
             $result.native_management.upgrade_verification.binary != ("v" + $row.version) or
             $result.native_management.upgrade_verification.package != ($row.version + "-1") or
             $result.native_management.upgrade_verification.wpk_sha512 != $row.upgrade.wpk_sha512))) then "infrastructure_error"
       elif any($result.cases[]; .status == "failed") or
         ($row.policy == "required" and any($result.native_management.cases[]; .passed != true)) then "failed" else "passed" end),
     native_management:$result.native_management,
     phase:$result.phase,commit:$result.environment.commit,cleanup:$result.cleanup,
     cases:[$result | select(. != null and comparable(.environment; $config[0] + {row:$row})) | .cases[]? | . as $case |
       . + {regression:($before != null and comparable($result.environment; $before.environment) and
          (.status == "failed" or .status == "unavailable") and any($before.cases[]; .name == $case.name and .status == "passed"))}]}]
  ' > "$directory/summary.json"
{
  printf '# Wazuh compatibility observations\n\n'
  printf 'Each column is one pinned manager/indexer/agent tuple. Historical observations do not promise fixes or backports.\n\n'
  jq -r --slurpfile config "$root/ci/matrix.json" '"| Result | " + (map(.version + " (" + .policy + ")") | join(" | ")) + " |",
    "|---|" + (map("---") | join("|")) + "|",
    "| Overall | " + (map(.status) | join(" | ")) + " |",
    . as $rows | $config[0].cases[] as $name |
    "| " + $name + " | " + ([$rows[] |
      ([.cases[] | select(.name == $name)] | first) as $case |
      if $case == null then "not_run" elif $case.regression then "REGRESSION" else $case.status end] | join(" | ")) + " |"
    ' "$directory/summary.json"
  printf '\nunavailable means a declared older endpoint returned HTTP 404. It is not a passing feature test. Seeded indexer cases test query contracts; ingestion.fim_alert tests actual ingestion.\n\n'
  jq -r '.[] | .version as $version | .cases[] | select(.detail != null) | "- " + $version + " / " + .name + ": " + .detail' "$directory/summary.json"
  printf '\n## Current target management workflows\n\n'
  jq -r '.[] | select(.policy == "required") | .native_management.cases[]? | "- " + .name + ": " + (if .passed == true then "passed" else "failed" end) + (if .detail != null then " / " + .detail else "" end)' "$directory/summary.json"
} > "$directory/matrix.md"
cat "$directory/matrix.md"
jq --exit-status 'all(.[] | select(.policy == "required"); .status == "passed")' "$directory/summary.json" >/dev/null
