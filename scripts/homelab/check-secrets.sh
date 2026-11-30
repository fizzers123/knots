#!/usr/bin/env bash
# The homelab stack holds no published local-dev-only secret (LV-050, AC 2). Checks the
# generated configuration (the env file, the demo users' passwords and one-time code seeds,
# compose's resolved configuration), every container's environment, the token volumes and
# which passwords and seeds the last Keycloak init set. Prints file, variable and user names
# only, never a value.
. "$(dirname "$0")/lib.sh"
load_env
marker=local-dev-only
bad=0
fail() { echo "FAIL $*"; bad=1; }

names_with_marker() {  # KEY=VALUE lines on stdin -> the keys whose value has the marker
  awk -v m="$marker" '{ i = index($0, "="); if (i > 0 && index(substr($0, i + 1), m) > 0) print substr($0, 1, i - 1) }'
}

for file in "$ENV_FILE" "$USERS_FILE" "$SEEDS_FILE"; do
  if [ ! -f "$file" ]; then fail "$file is missing"; continue; fi
  hits=$(grep -c -- "$marker" "$file" || true)
  [ "$hits" = 0 ] || fail "$file: $hits line(s) with $marker: $(names_with_marker <"$file" | tr '\n' ' ')"
  perm=$(stat -c %a "$file")
  [ "$perm" = 600 ] || fail "$file has mode $perm, not 600"
done
# The seeds are base32: decode them (in this pipe only) and name the users whose seed is
# missing, malformed or the realm export's published one.
if [ -f "$SEEDS_FILE" ]; then
  weak=$(python3 -I -c '
import base64, re, sys
for line in open(sys.argv[1], encoding="utf-8"):
    parts = line.split()
    if len(parts) < 2 or parts[0].startswith("#"):
        continue
    try:
        raw = base64.b32decode(parts[1]).decode("ascii")
    except ValueError:
        raw = ""
    if sys.argv[2] in raw or not re.fullmatch(r"[A-Za-z0-9]{20,64}", raw):
        print(parts[0])' "$SEEDS_FILE" "$marker" | tr '\n' ' ')
  [ -z "$weak" ] || fail "$SEEDS_FILE: no generated seed for: $weak"
fi

# Compose's resolved environment of every service (values stay in this pipe).
config_keys=$(compose --profile reset config --format json | python3 -I -c '
import json, sys
marker = sys.argv[1]
for name, svc in sorted(json.load(sys.stdin).get("services", {}).items()):
    env = svc.get("environment") or {}
    for key, value in sorted(env.items()):
        if value is not None and marker in str(value):
            print(f"{name}:{key}")' "$marker")
[ -z "$config_keys" ] || fail "compose configuration: $(echo "$config_keys" | tr '\n' ' ')"

# Every container of the project, running or not.
count=0
for id in $(docker ps -aq --filter "label=com.docker.compose.project=$KNOTS_COMPOSE_PROJECT"); do
  count=$((count + 1))
  name=$(docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}}' "$id")
  keys=$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$id" | names_with_marker)
  [ -z "$keys" ] || fail "container $name: $(echo "$keys" | tr '\n' ' ')"
done
echo "checked $count containers of $KNOTS_COMPOSE_PROJECT"

# The token volumes (random tokens from the init services): no published value.
if [ "$count" -gt 0 ]; then
  if ! compose run --rm --no-deps -T --entrypoint sh dev-secrets -c \
    "! grep -rqs -- $marker /run/vibesoar/secrets /run/vibesoar/mock-world-admin"; then
    fail "volume dev-secrets or mock-world-admin holds $marker"
  fi
  # AN-026: the insider case subject key, generated in the volume by vs-sim dev-secrets
  # (the init service of every make homelab-up); its length only, never its value.
  if ! compose run --rm --no-deps -T --entrypoint python dev-secrets -I -c \
    'import json, sys; v = json.load(open(sys.argv[1])).get("insider/subject-key", ""); sys.exit(0 if isinstance(v, str) and len(v) >= 32 else 1)' \
    /run/vibesoar/secrets/dev-secrets.json; then
    fail "volume dev-secrets has no insider/subject-key of at least 32 characters; run make homelab-up"
  fi
  if ! compose run --rm --no-deps -T --entrypoint sh scenario-db-secrets -c \
    "! grep -rqs -- $marker /run/vibesoar/scenario-db"; then
    fail "volume scenario-db-secrets holds $marker"
  fi
  mode=$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' \
    "$(compose ps -aq keycloak-homelab)" 2>/dev/null | sed -n 's/^KNOTS_DEMO_PASSWORDS=//p')
  case $mode in
    generated) echo "ok   Keycloak: the last init set the generated passwords and one-time code seeds" ;;
    *) fail "Keycloak: the last init set '${mode:-unknown}' passwords; run make homelab-up" ;;
  esac
fi
if [ "$bad" = 0 ]; then echo "ok   no $marker secret in the homelab configuration or containers"; fi
exit "$bad"
