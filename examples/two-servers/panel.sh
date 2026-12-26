#!/usr/bin/env bash
# Connects the server in this folder with the web panel: makes a Cloudflare
# Tunnel to its API, writes it to .env, and starts it. Once on each server, in the
# folder with .env:
#
#   ../panel.sh --panel panel.example.com --api dns-api.example.com
#
# or one above: make panel dns PANEL=panel.example.com API=dns-api.example.com
#
# --panel is where the panel is, and --api a new address for this server. It asks
# for a Cloudflare API token, which isn't kept. DNS is off for some seconds, as the
# server starts again. Running it again changes nothing that is right already.
set -euo pipefail

CLOUDFLARE=https://api.cloudflare.com/client/v4
CONFIG=/etc/routedns-rs/config.toml

say() { echo "==> $*"; }
die() {
    echo "panel.sh: $*" >&2
    exit 1
}

# Changes or adds a line of .env, also one that is only a comment so far.
set_env() {
    if grep -q "^$1=" .env; then
        sed -i "s|^$1=.*|$1=$2|" .env
    elif grep -q "^# $1=" .env; then
        sed -i "s|^# $1=.*|$1=$2|" .env
    else
        [ -z "$(tail -c1 .env)" ] || echo >> .env
        echo "$1=$2" >> .env
    fi
}

# The result of a call. The token isn't among the arguments, which others on this
# machine can see.
cloudflare() {
    local answer
    answer=$(curl -sS -m 30 -X "$1" -H @<(printf 'Authorization: Bearer %s\n' "$TOKEN") \
        -H 'Content-Type: application/json' ${3:+--data "$3"} "$CLOUDFLARE$2") || die "can't reach Cloudflare"
    if ! jq -e '.success == true' <<< "$answer" > /dev/null 2>&1; then
        die "Cloudflare refuses $1 ${2%%\?*}: $(jq -r '[.errors[]?.message] | join(", ")' <<< "$answer" 2> /dev/null || echo "no reason")"
    fi
    jq '.result' <<< "$answer"
}

# Asks from outside. Not with the DNS of this machine, which may still remember
# that there was no such address.
ask() { curl -sS -m 10 --doh-url https://cloudflare-dns.com/dns-query "$@" 2> /dev/null; }

PANEL='' API=''
while [ $# -gt 0 ]; do
    [ $# -ge 2 ] || die "$1 needs an address"
    case $1 in
        --panel) PANEL=$2 ;;
        --api) API=$2 ;;
        *) die "there is no $1, only --panel and --api" ;;
    esac
    shift 2
done
HOST='^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*$'
PANEL=${PANEL#https://} API=${API#https://}
PANEL=${PANEL%/} API=${API%/}
[[ $PANEL =~ $HOST ]] || die "where is the panel? PANEL=panel.example.com"
[[ $API =~ $HOST ]] || die "which address should this server get? API=$(basename "$PWD")-api.example.com"
[ "$PANEL" != "$API" ] || die "the panel and this server need two addresses"

[ -f .env ] || die "there is no .env here"
for program in docker curl jq; do
    command -v "$program" > /dev/null || die "$program is missing: sudo apt install -y $program"
done
SETTINGS=$(docker compose --profile panel config --format json) || die "correct .env or docker-compose.yml first"
SERVICE=$(jq -r '.services | keys[]' <<< "$SETTINGS" | grep -xE 'dns|proxy') || die "this isn't the folder of a server"
jq -e '.services.tunnel' <<< "$SETTINGS" > /dev/null || die "this version has no panel yet, update first: make update $SERVICE"
[ -n "$(docker compose ps --quiet "$SERVICE")" ] || die "the server doesn't run, start it first: docker compose up -d --wait"

if [ "$SERVICE" = dns ]; then
    ZONE_NAME=$(jq -r '.services.dns.environment.ZONE' <<< "$SETTINGS")
    ORIGIN=$(jq -n --arg name "api.$ZONE_NAME" '{service: "https://dns:8443", originRequest: {originServerName: $name}}')
else
    ORIGIN='{"service": "http://proxy:8443"}'
fi

TOKEN=${CLOUDFLARE_API_TOKEN-}
if [ -z "$TOKEN" ]; then
    echo "Make a token at https://dash.cloudflare.com/profile/api-tokens with these permissions:"
    echo "  Account > Cloudflare Tunnel > Edit,  Zone > Zone > Read,  Zone > DNS > Edit"
    read -rsp 'Token: ' TOKEN
    echo
fi
[[ $TOKEN =~ ^[A-Za-z0-9_.-]+$ ]] || die "that isn't a token"

# --- What is there already ---

domain=$API zone=null
while [[ $domain == *.*.* && $zone == null ]]; do
    domain=${domain#*.}
    found=$(cloudflare GET "/zones?name=$domain")
    zone=$(jq '.[0]' <<< "$found")
done
[ "$zone" != null ] || die "the token can't see the domain of $API"
[ "${API%".$domain"}" = "${API%%.*}" ] ||
    die "$API has too many parts, the free certificate of Cloudflare is only for names like ${API%%.*}.$domain"
ZONE_ID=$(jq -r .id <<< "$zone")
ACCOUNT=$(jq -r .account.id <<< "$zone")

tunnels=$(cloudflare GET "/accounts/$ACCOUNT/cfd_tunnel?name=$API&is_deleted=false")
TUNNEL=$(jq -r --arg name "$API" 'first(.[] | select(.name == $name) | .id) // ""' <<< "$tunnels")

records=$(cloudflare GET "/zones/$ZONE_ID/dns_records?name=$API")
RECORD=$(jq -r 'first(.[] | "\(.type) \(.content)") // ""' <<< "$records")
if [ -n "$RECORD" ] && [ "$RECORD" != "CNAME $TUNNEL.cfargotunnel.com" ]; then
    die "$API is used already: $RECORD. Take another address, or delete the record if nobody needs it"
fi

# The middle of a token is the tunnel.
present=$(jq -r '.services.tunnel.environment.TUNNEL_TOKEN // ""' <<< "$SETTINGS")
if [ -n "$present" ]; then
    used=$(base64 -d <<< "$present" 2> /dev/null | jq -r .t 2> /dev/null || true)
    [ -n "$TUNNEL" ] && [ "$used" = "$TUNNEL" ] ||
        die "this server has another tunnel already. To replace it, empty TUNNEL_TOKEN in .env"
fi

# --- Cloudflare ---

if [ -z "$TUNNEL" ]; then
    say "Making the tunnel $API"
    made=$(cloudflare POST "/accounts/$ACCOUNT/cfd_tunnel" "$(jq -n --arg name "$API" '{name: $name, config_src: "cloudflare"}')")
    TUNNEL=$(jq -r .id <<< "$made")
fi
# Only the API. The metrics on the same port need no password.
rules=$(jq -n --arg name "$API" --argjson origin "$ORIGIN" \
    '{config: {ingress: [{hostname: $name, path: "^/api/"} + $origin, {service: "http_status:404"}]}}')
cloudflare PUT "/accounts/$ACCOUNT/cfd_tunnel/$TUNNEL/configurations" "$rules" > /dev/null
if [ -z "$RECORD" ]; then
    say "Making the address $API"
    record=$(jq -n --arg name "$API" --arg to "$TUNNEL.cfargotunnel.com" \
        '{type: "CNAME", name: $name, content: $to, proxied: true, ttl: 1}')
    cloudflare POST "/zones/$ZONE_ID/dns_records" "$record" > /dev/null
fi
secret=$(cloudflare GET "/accounts/$ACCOUNT/cfd_tunnel/$TUNNEL/token")
secret=$(jq -r . <<< "$secret")
[[ $secret =~ ^[A-Za-z0-9+/=_-]+$ ]] || die "Cloudflare gave no token for the tunnel"
unset TOKEN

# --- This server ---

docker compose --profile panel pull --quiet tunnel || die "can't get cloudflared, nothing has changed here"
BEFORE=$(cat .env)
present=$(jq -r --arg service "$SERVICE" '.services[$service].environment.PANEL_ORIGIN // ""' <<< "$SETTINGS")
if [[ ,${present// /}, != *",https://$PANEL,"* ]]; then
    [ -z "$present" ] || say "The panel was at $present"
    set_env PANEL_ORIGIN "https://$PANEL"
fi
set_env TUNNEL_TOKEN "$secret"
profiles=$(sed -n 's/^COMPOSE_PROFILES=//p' .env | tail -1)
[[ ,$profiles, == *,panel,* ]] || set_env COMPOSE_PROFILES "${profiles:+$profiles,}panel"
chmod go= .env

say "Starting with the panel"
if ! docker compose up -d --wait --wait-timeout 150 "$SERVICE"; then
    docker compose logs --no-log-prefix --tail 15 "$SERVICE"
    say "It doesn't start with the panel, so it goes on without"
    printf '%s\n' "$BEFORE" > .env
    docker compose up -d --wait "$SERVICE" || true
    exit 1
fi
docker compose up -d tunnel

say "Waiting for https://$API"
answer=
for _ in {1..30}; do
    answer=$(ask -f "https://$API/api/v1/login" | jq -c 'select(has("has_account"))' 2> /dev/null) || true
    [ -z "$answer" ] || break
    sleep 3
done
if [ -z "$answer" ]; then
    docker compose logs --no-log-prefix --tail 8 tunnel
    die "https://$API doesn't answer yet. A new address can take some minutes, then run this again"
fi
status=$(ask -o /dev/null -w '%{http_code}' "https://$API/routedns/vars") || true
if [ "$status" != 404 ]; then
    docker compose stop tunnel
    die "https://$API/routedns/vars should give 404, and not $status. The tunnel is off"
fi

[[ $(ask "https://$PANEL/") == *rdns-panel* ]] || say "There is no panel at https://$PANEL yet, see README.md"
say "Done. Open https://$PANEL and enter https://$API"
if [ "$(jq .has_account <<< "$answer")" = false ]; then
    # A new one, as that in the log may be too old.
    say "Setup code, for one hour: $(docker compose exec -T "$SERVICE" /routedns-rs --reset-panel "$CONFIG")"
fi
