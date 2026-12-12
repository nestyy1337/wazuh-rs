#!/usr/bin/env bash
set -euo pipefail

version=${1:?usage: run-matrix.sh VERSION RESULTS_DIRECTORY}
results=$(realpath -m "${2:?results directory is required}")
export MATRIX_ROOT
MATRIX_ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$MATRIX_ROOT"
config=${MATRIX_CONFIG:-ci/matrix.json}
row=$(jq -ce --arg version "$version" '.include[] | select(.version == $version)' "$config")
native=$(jq -r '.native_workflows' <<< "$row")
# A candidate must never fall back to the stable package repository.
if [[ "$version" == *-* ]]; then
  jq -e '.policy == "observe" and .native_workflows == false and .upgrade == null and
    (.agent_url | startswith("https://packages-dev.wazuh.com/pre-release/apt/")) and
    (.agent_package_version | length > 0)' <<< "$row" >/dev/null
fi
mkdir -p "$results"
export MATRIX_TMP
MATRIX_TMP=$(mktemp -d "${TMPDIR:-/tmp}/wazuh-rs-matrix.XXXXXXXX")
project="wazuhrs-$(basename "$MATRIX_TMP" | tr '[:upper:].' '[:lower:]-')"
phase=setup
export MANAGER_IMAGE INDEXER_IMAGE INDEXER_CONFIG_ROOT AGENT_IMAGE UPGRADE_AGENT_IMAGE
MANAGER_IMAGE=$(jq -r .manager <<< "$row")
INDEXER_IMAGE=$(jq -r .indexer <<< "$row")
INDEXER_CONFIG_ROOT=$(jq -r .indexer_config_root <<< "$row")
AGENT_IMAGE="wazuh-rs-fixture:$project"
# Compose interpolates every service, so the upgrade agent needs an image name
# even in rows that never start it.
UPGRADE_AGENT_IMAGE="$AGENT_IMAGE"
upgrade=$(jq -r '.upgrade != null' <<< "$row")
compose=(docker compose --project-name "$project" --file "$MATRIX_ROOT/ci/compose.yaml")
if [[ "$upgrade" == true ]]; then
  compose+=(--profile upgrade)
fi
export WAZUH_MATRIX_REPORT="$results/result.json"
export WAZUH_MATRIX_ENV
# A report only counts as evidence for a commit when it ran on that exact tree.
source_dirty=true
if [[ -z $(git status --porcelain) ]]; then
  source_dirty=false
fi
WAZUH_MATRIX_ENV=$(jq -c --argjson row "$row" --arg commit "$(git rev-parse HEAD)" \
  --argjson source_dirty "$source_dirty" \
  --arg run_url "${GITHUB_SERVER_URL:-}/${GITHUB_REPOSITORY:-}/actions/runs/${GITHUB_RUN_ID:-}" \
  '{suite_revision, platform, agent_base, fixture_dependencies, commit:$commit, source_dirty:$source_dirty, run_url:$run_url, row:$row}' "$config")

# Downloads come from snapshot.ubuntu.com and packages.wazuh.com, which return
# bursts of 5xx errors; curl retries those for about a minute and a half.
cleanup() {
  status=$?
  trap - EXIT
  if [[ ! -f "$WAZUH_MATRIX_REPORT" ]]; then
    jq -n --argjson environment "$WAZUH_MATRIX_ENV" --arg phase "$phase" \
      '{environment:$environment,completed:false,status:"infrastructure_error",phase:$phase,cases:[]}' > "$WAZUH_MATRIX_REPORT"
  fi
  if [[ -f "$results/catchup-result.json" ]]; then
    jq --slurpfile native "$results/catchup-result.json" '. + {native_management:$native[0]}' "$WAZUH_MATRIX_REPORT" > "$results/merged.json"
    mv "$results/merged.json" "$WAZUH_MATRIX_REPORT"
  fi
  "${compose[@]}" logs --no-color > "$results/containers.log" 2>&1 || true
  "${compose[@]}" exec -T manager cat /var/ossec/logs/ossec.log > "$results/manager.log" 2>&1 || true
  "${compose[@]}" exec -T manager cat /var/ossec/logs/api.log > "$results/api.log" 2>&1 || true
  "${compose[@]}" exec -T agent cat /var/ossec/logs/ossec.log > "$results/agent.log" 2>&1 || true
  if [[ "$upgrade" == true ]]; then
    "${compose[@]}" exec -T upgrade-agent cat /var/ossec/logs/ossec.log > "$results/upgrade-agent.log" 2>&1 || true
    "${compose[@]}" exec -T upgrade-agent cat /var/ossec/logs/upgrade.log > "$results/upgrade-agent-installer.log" 2>&1 || true
  fi
  cleanup_status=0
  "${compose[@]}" down --volumes --remove-orphans --timeout 15 || cleanup_status=1
  for image in "$AGENT_IMAGE" "$UPGRADE_AGENT_IMAGE"; do
    if docker image inspect "$image" >/dev/null 2>&1; then
      docker image rm "$image" >/dev/null 2>&1 || cleanup_status=1
    fi
  done
  for resource in container volume network; do
    resource_options=()
    if [[ "$resource" == container ]]; then resource_options+=(--all); fi
    if ! remaining=$(docker "$resource" ls "${resource_options[@]}" --quiet --filter "label=com.docker.compose.project=$project"); then
      cleanup_status=1
    elif [[ -n "$remaining" ]]; then
      printf 'Fixture %s resources remain after cleanup: %s\n' "$resource" "$remaining" >&2
      cleanup_status=1
    fi
  done
  rm -rf -- "$MATRIX_TMP" || cleanup_status=1
  jq --argjson cleanup_status "$cleanup_status" '. + {cleanup:{completed:($cleanup_status == 0)}}' "$WAZUH_MATRIX_REPORT" > "$results/cleanup-result.json"
  mv "$results/cleanup-result.json" "$WAZUH_MATRIX_REPORT"
  if ((cleanup_status != 0)); then
    printf 'Fixture cleanup failed\n' >&2
    status=1
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
docker info >/dev/null
export MATRIX_MEMLOCK=-1
export MATRIX_MANAGER_NOFILE=655360
memory_lock=true
if docker info --format '{{json .SecurityOptions}}' | jq -e 'index("name=rootless") != null' >/dev/null; then
  MATRIX_MEMLOCK=0
  MATRIX_MANAGER_NOFILE=65536
  hard_nofile=$(ulimit -Hn)
  if [[ $hard_nofile =~ ^[0-9]+$ ]] && ((hard_nofile > MATRIX_MANAGER_NOFILE)); then
    MATRIX_MANAGER_NOFILE=$((hard_nofile < 655360 ? hard_nofile : 655360))
  fi
  memory_lock=false
fi
WAZUH_MATRIX_ENV=$(jq -c --argjson memory_lock "$memory_lock" '. + {fixture_memory_lock:$memory_lock}' <<< "$WAZUH_MATRIX_ENV")

mkdir -p "$MATRIX_TMP/certs" "$MATRIX_TMP/agent" "$MATRIX_TMP/fixtures/fim" "$MATRIX_TMP/fixtures/response"
chmod 755 "$MATRIX_TMP"
printf '%s\n' initial > "$MATRIX_TMP/fixtures/fim/known-file"
touch "$MATRIX_TMP/fixtures/collected.log"
chmod 666 "$MATRIX_TMP/fixtures/fim/known-file"
upstream="https://raw.githubusercontent.com/wazuh/wazuh-docker/$(jq -r .docker_source <<< "$row")/single-node"
curl --fail --silent --show-error --retry 8 --retry-delay 10 "$upstream/config/wazuh_indexer/wazuh.indexer.yml" -o "$MATRIX_TMP/indexer.yml"
if [[ $memory_lock == false ]]; then
  sed -i '/^bootstrap.memory_lock:/d' "$MATRIX_TMP/indexer.yml"
  printf '\nbootstrap.memory_lock: false\n' >> "$MATRIX_TMP/indexer.yml"
fi
curl --fail --silent --show-error --retry 8 --retry-delay 10 "$upstream/config/wazuh_indexer/internal_users.yml" -o "$MATRIX_TMP/internal_users.yml"
curl --fail --silent --show-error --retry 8 --retry-delay 10 "$upstream/config/wazuh_cluster/wazuh_manager.conf" -o "$MATRIX_TMP/manager.conf.original"
sed '/<vulnerability-detection>/,/<\/vulnerability-detection>/s/<enabled>yes<\/enabled>/<enabled>no<\/enabled>/;
     /<indexer>/,/<\/indexer>/s/<enabled>yes<\/enabled>/<enabled>no<\/enabled>/;
     /<sca>/,/<\/sca>/s/<enabled>yes<\/enabled>/<enabled>no<\/enabled>/;
     /<rootcheck>/,/<\/rootcheck>/s/<disabled>no<\/disabled>/<disabled>yes<\/disabled>/' \
  "$MATRIX_TMP/manager.conf.original" | awk '
  /<\/ossec_config>/ {
    print "<command><name>wazuh-rs-marker</name><executable>wazuh-rs-marker</executable><timeout_allowed>no</timeout_allowed></command>"
    print "<active-response><command>wazuh-rs-marker</command><location>local</location><rules_id>100999</rules_id><timeout>0</timeout></active-response>"
  } {print}' > "$MATRIX_TMP/manager.conf"
if [[ "$native" == true ]]; then
  sed -i '/<indexer>/,/<\/indexer>/s/<enabled>no<\/enabled>/<enabled>yes<\/enabled>/' "$MATRIX_TMP/manager.conf"
  sed -i '/<vulnerability-detection>/,/<\/vulnerability-detection>/s/<enabled>no<\/enabled>/<enabled>yes<\/enabled>/' "$MATRIX_TMP/manager.conf"
  sed -i '/<vulnerability-detection>/a\    <offline-url>file:///matrix-feed/vulnerability-feed.ndjson</offline-url>' "$MATRIX_TMP/manager.conf"
fi
feed_sha256=$(jq -r .fixture_dependencies.vulnerability_feed_sha256 "$config")
printf '%s  %s\n' "$feed_sha256" "$MATRIX_ROOT/ci/fixtures/vulnerability-feed.ndjson" | sha256sum --check --status

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=wazuh-rs-fixture-ca' \
  -keyout "$MATRIX_TMP/certs/root-ca.key" -out "$MATRIX_TMP/certs/root-ca.pem" >/dev/null 2>&1
for name in wazuh.manager wazuh.indexer admin; do
  openssl req -new -newkey rsa:2048 -nodes -subj "/C=US/L=California/O=Wazuh/OU=Wazuh/CN=$name" \
    -keyout "$MATRIX_TMP/certs/$name-key.pem" -out "$MATRIX_TMP/certs/$name.csr" >/dev/null 2>&1
  printf 'subjectAltName=DNS:%s,DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth,clientAuth\n' "$name" > "$MATRIX_TMP/certs/extensions"
  openssl x509 -req -days 2 -in "$MATRIX_TMP/certs/$name.csr" \
    -CA "$MATRIX_TMP/certs/root-ca.pem" -CAkey "$MATRIX_TMP/certs/root-ca.key" -CAcreateserial \
    -extfile "$MATRIX_TMP/certs/extensions" -out "$MATRIX_TMP/certs/$name.pem" >/dev/null 2>&1
done
cp "$MATRIX_TMP/certs/wazuh.indexer-key.pem" "$MATRIX_TMP/certs/wazuh.indexer.key"
chmod 644 "$MATRIX_TMP"/certs/*.pem "$MATRIX_TMP/certs/wazuh.indexer.key"
cat > "$MATRIX_TMP/manager-init.sh" <<'INIT'
#!/usr/bin/env bash
set -euo pipefail
install -o wazuh -g wazuh -m 640 /matrix-certs/wazuh.manager.pem /var/ossec/api/configuration/ssl/server.crt
install -o wazuh -g wazuh -m 640 /matrix-certs/wazuh.manager-key.pem /var/ossec/api/configuration/ssl/server.key
INIT
chmod 755 "$MATRIX_TMP/manager-init.sh"

phase=images
"${compose[@]}" pull manager indexer
curl --fail --silent --show-error --retry 8 --retry-delay 10 "$(jq -r .fixture_dependencies.ca_package "$config")" \
  -o "$MATRIX_TMP/ca-certificates.deb"
printf '%s  %s\n' "$(jq -r .fixture_dependencies.ca_sha256 "$config")" "$MATRIX_TMP/ca-certificates.deb" | sha256sum --check

build_agent() {
  local agent_version=$1 checksum=$2 image=$3 context=$4 name=$5
  local url="https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_${agent_version}-1_amd64.deb"
  if [[ "$agent_version" == *-* ]]; then
    url=$(jq -er .agent_url <<< "$row")
  fi
  mkdir -p "$context"
  curl --fail --silent --show-error --retry 8 --retry-delay 10 "$url" -o "$context/wazuh-agent.deb"
  printf '%s  %s\n' "$checksum" "$context/wazuh-agent.deb" | sha256sum --check
  cp "$MATRIX_TMP/ca-certificates.deb" "$context/"
  cp ci/fixtures/{agent.Dockerfile,agent.conf,sca.yaml,marker.sh,agent-entrypoint.sh} "$context/"
  sed -i "s#<agent_name>matrix-agent</agent_name>#<agent_name>$name</agent_name>#" "$context/agent.conf"
  docker build --platform linux/amd64 --build-arg "AGENT_BASE=$(jq -r .agent_base "$config")" \
    --build-arg "UBUNTU_SNAPSHOT=$(jq -r .fixture_dependencies.ubuntu_snapshot "$config")" \
    --tag "$image" --file "$context/agent.Dockerfile" "$context"
}

build_agent "$version" "$(jq -r .agent_sha256 <<< "$row")" "$AGENT_IMAGE" "$MATRIX_TMP/agent" matrix-agent
WAZUH_MATRIX_ENV=$(jq -c --arg image "$(docker image inspect "$AGENT_IMAGE" --format '{{.Id}}')" \
  '. + {fixture_agent_image:$image}' <<< "$WAZUH_MATRIX_ENV")

# The upgrade agent enrolls at an older version and is upgraded to this row's
# version during the catch-up tests, from a WPK staged in the manager's cache.
if [[ "$upgrade" == true ]]; then
  UPGRADE_AGENT_IMAGE="wazuh-rs-upgrade-fixture:$project"
  cp -a "$MATRIX_TMP/fixtures" "$MATRIX_TMP/upgrade-fixtures"
  build_agent "$(jq -r .upgrade.from <<< "$row")" "$(jq -r .upgrade.agent_sha256 <<< "$row")" \
    "$UPGRADE_AGENT_IMAGE" "$MATRIX_TMP/upgrade-agent" matrix-upgrade-agent
  WAZUH_MATRIX_ENV=$(jq -c --arg image "$(docker image inspect "$UPGRADE_AGENT_IMAGE" --format '{{.Id}}')" \
    '. + {fixture_upgrade_agent_image:$image}' <<< "$WAZUH_MATRIX_ENV")
  curl --fail --silent --show-error --retry 8 --retry-delay 10 "$(jq -r .upgrade.wpk <<< "$row")" -o "$MATRIX_TMP/upgrade.wpk"
  printf '%s  %s\n' "$(jq -r .upgrade.wpk_sha512 <<< "$row")" "$MATRIX_TMP/upgrade.wpk" | sha512sum --check
fi

phase=startup
"${compose[@]}" up --detach
export WAZUH_API_URL WAZUH_API_USER=wazuh-wui WAZUH_API_PASSWORD='MyS3cr37P450r.*-'
export WAZUH_INDEXER_URL WAZUH_INDEXER_USER=admin WAZUH_INDEXER_PASSWORD=SecretPassword
export WAZUH_API_CA="$MATRIX_TMP/certs/root-ca.pem" WAZUH_INDEXER_CA="$MATRIX_TMP/certs/root-ca.pem"
export WAZUH_MATRIX_DISPOSABLE=1 WAZUH_MATRIX_FIXTURES="$MATRIX_TMP/fixtures"
WAZUH_API_URL="https://$("${compose[@]}" port manager 55000)"
WAZUH_INDEXER_URL="https://$("${compose[@]}" port indexer 9200)"

phase=readiness
ready=false
deadline=$((SECONDS + 480))
while ((SECONDS < deadline)); do
  if token=$(curl --fail --silent --max-time 3 --cacert "$WAZUH_API_CA" \
      --user "$WAZUH_API_USER:$WAZUH_API_PASSWORD" --request POST "$WAZUH_API_URL/security/user/authenticate" | jq -er .data.token) \
    && curl --fail --silent --max-time 3 --cacert "$WAZUH_INDEXER_CA" \
      --user "$WAZUH_INDEXER_USER:$WAZUH_INDEXER_PASSWORD" "$WAZUH_INDEXER_URL/" >/dev/null; then
    ready=true
    break
  fi
  sleep 2
done
[[ $ready == true ]] || { printf 'Manager/indexer readiness timed out\n' >&2; exit 1; }

phase=agent_readiness
ready=false
deadline=$((SECONDS + 360))
while ((SECONDS < deadline)); do
  agent=$(curl --fail --silent --max-time 3 --cacert "$WAZUH_API_CA" \
    -H "Authorization: Bearer $token" --get --data-urlencode 'q=name=matrix-agent;status=active' \
    "$WAZUH_API_URL/agents" | jq -r '.data.affected_items[0].id // empty') || agent=''
  if [[ -n "$agent" ]] && curl --fail --silent --max-time 3 --cacert "$WAZUH_API_CA" \
      -H "Authorization: Bearer $token" "$WAZUH_API_URL/syscollector/$agent/os" \
      | jq -e '.data.total_affected_items > 0' >/dev/null \
    && "${compose[@]}" exec -T agent sh -c \
      'test -S /var/ossec/queue/alerts/execq && grep -q "^wazuh-rs-marker0 - " /var/ossec/etc/shared/ar.conf' 2>/dev/null \
    && curl --fail --silent --max-time 3 --cacert "$WAZUH_API_CA" \
      -H "Authorization: Bearer $token" "$WAZUH_API_URL/agents/$agent/config/com/active-response" \
      | jq -e '.error == 0 and (.data | type == "object")' >/dev/null; then
    ready=true
    break
  fi
  sleep 2
done
[[ $ready == true ]] || { printf 'Enrolled agent inventory/response readiness timed out\n' >&2; exit 1; }
export WAZUH_TEST_AGENT="$agent"
if [[ "$upgrade" == true ]]; then
  phase=upgrade_agent_readiness
  ready=false
  deadline=$((SECONDS + 180))
  while ((SECONDS < deadline)); do
    upgrade_agent=$(curl --fail --silent --max-time 3 --cacert "$WAZUH_API_CA" \
      -H "Authorization: Bearer $token" --get --data-urlencode 'q=name=matrix-upgrade-agent;status=active' \
      "$WAZUH_API_URL/agents" | jq -r '.data.affected_items[0].id // empty') || upgrade_agent=''
    if [[ -n "$upgrade_agent" ]]; then
      ready=true
      break
    fi
    sleep 2
  done
  [[ $ready == true ]] || { printf 'Upgrade agent readiness timed out\n' >&2; exit 1; }
  export WAZUH_UPGRADE_AGENT="$upgrade_agent"
  # The manager checks a cached WPK against repository metadata before sending
  # it; the checksum is read back afterwards so a fallback download is noticed.
  "${compose[@]}" exec -T manager mkdir -p /var/ossec/var/upgrade
  "${compose[@]}" cp "$MATRIX_TMP/upgrade.wpk" "manager:/var/ossec/var/upgrade/$(jq -r .upgrade.wpk_filename <<< "$row")"
fi
phase=tests
cargo test --locked --test compatibility -- --ignored --nocapture 2>&1 | tee "$results/tests.log"
if [[ "$native" == true ]]; then
  export WAZUH_CATCHUP_REPORT="$results/catchup-result.json"
  phase=catchup_tests
  cargo test --locked --test catchup -- --ignored --nocapture 2>&1 | tee "$results/catchup-tests.log"
fi
if [[ "$upgrade" == true ]]; then
  phase=upgrade_verification
  binary_version=$("${compose[@]}" exec -T upgrade-agent /var/ossec/bin/wazuh-control info -v)
  package_version=$("${compose[@]}" exec -T upgrade-agent dpkg-query -W -f="\${Version}" wazuh-agent)
  wpk_checksum=$("${compose[@]}" exec -T manager sha512sum "/var/ossec/var/upgrade/$(jq -r .upgrade.wpk_filename <<< "$row")" | cut -d ' ' -f 1)
  verified=false
  if [[ "$binary_version" == "v$version" && "$package_version" == "$version-1" \
    && "$wpk_checksum" == "$(jq -r .upgrade.wpk_sha512 <<< "$row")" ]]; then
    verified=true
  fi
  jq --arg binary "$binary_version" --arg package "$package_version" --arg checksum "$wpk_checksum" --argjson verified "$verified" \
    '. + {upgrade_verification:{binary:$binary,package:$package,wpk_sha512:$checksum,verified:$verified}} |
     .cases |= map(if .name == "upgrades.version_change_and_reconnect" then
       .passed = (.passed and $verified) |
       if $verified then . else .detail = "upgrade binary/package/WPK verification failed" end
       else . end)' \
    "$results/catchup-result.json" > "$results/verified.json"
  mv "$results/verified.json" "$results/catchup-result.json"
  [[ $verified == true ]] || { printf 'Upgrade binary/package/WPK verification failed\n' >&2; exit 1; }
fi
