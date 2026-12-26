#!/usr/bin/env bash
# Updates the server in this folder, and goes back by itself if the new version
# doesn't start. First on the proxy server. In the folder with .env:
#
#   ../update.sh            to the last release        make update dns
#   ../update.sh v1.2.3     to this one                make update dns VERSION=v1.2.3
#   ../update.sh --back     to what ran before that    make back dns
#
# DNS is off for some seconds while the container is replaced. What was there
# before is kept in backup/, with the customers and the keys in it.
set -euo pipefail

REPOSITORY=rtlbd/routedns-rs
KEEP=3 # backups
CONFIG=/etc/routedns-rs/config.toml
FILES=(config.toml docker-compose.yml)

say() { echo "==> $*"; }
die() {
    echo "update.sh: $*" >&2
    exit 1
}

# Changes or adds a line of .env.
set_env() {
    if grep -q "^$1=" .env; then
        sed -i "s|^$1=.*|$1=$2|" .env
    else
        [ -z "$(tail -c1 .env)" ] || echo >> .env
        echo "$1=$2" >> .env
    fi
}

# From the oldest to the newest
backups() { find backup -mindepth 1 -maxdepth 1 -type d 2> /dev/null | sort; }

container() { docker compose ps --quiet "$SERVICE"; }

# Whether the server starts, and is still well after a while.
start() {
    docker compose up -d --wait --wait-timeout 150 "$SERVICE" || return
    sleep 10
    [ "$(docker inspect -f '{{.State.Health.Status}} {{.RestartCount}}' "$(container)")" = "healthy 0" ]
}

pack() { docker run --rm --network none -v "$VOLUME:/data:ro" alpine:3 tar cf - -C /data .; }
unpack() {
    docker run --rm --network none -i -v "$VOLUME:/data" alpine:3 \
        sh -c 'find /data -mindepth 1 -delete && tar xpf - -C /data'
}

roll_back() {
    set +e
    trap '' HUP INT TERM
    SWITCHING=
    say "It doesn't work. The last lines of its log:"
    docker compose logs --no-log-prefix --tail 15 "$SERVICE"
    say "Going back to $OLD"
    docker compose stop "$SERVICE"
    for file in "${FILES[@]}" .env; do cat "$BACKUP/$file" > "$file"; done
    # Only complete once it has its name.
    [ -f "$BACKUP/data.tar" ] && unpack < "$BACKUP/data.tar"
    if start; then
        say "$OLD runs again, nothing has changed"
        rm -rf "$BACKUP"
    else
        say "$OLD doesn't start either, see: docker compose logs $SERVICE"
    fi
}

finish() {
    code=$?
    [ -z "$SWITCHING" ] || roll_back
    [ -z "$NEXT" ] || rm -rf "$NEXT"
    exit "$code"
}

SWITCHING='' NEXT=''
trap finish EXIT
trap 'exit 1' HUP INT TERM

[ $# -le 1 ] || die "one version at most"
[ -f .env ] || die "there is no .env here"
for program in docker curl; do command -v "$program" > /dev/null || die "$program is missing"; done
docker compose config --quiet || die "correct .env or docker-compose.yml first"
SERVICE=$(docker compose config --services | grep -xE 'dns|proxy') || die "this isn't the folder of a server"
[ -n "$(container)" ] || die "the server doesn't run, start it first: docker compose up -d --wait"

# --- What runs, and what comes ---

OLD=$(docker compose exec -T "$SERVICE" /routedns-rs --version | awk '{print $2}')
[[ $OLD =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "\"$OLD\" runs, which isn't a release"
VOLUME=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}}{{end}}{{end}}' "$(container)")
[ -n "$VOLUME" ] || die "/data isn't a volume"
IMAGE=$(docker inspect -f '{{.Config.Image}}' "$(container)")
IMAGE=${IMAGE%%@*}
IMAGE=${IMAGE%:*}

NEXT=$(mktemp -d "$PWD/.update.XXXXXX")
PREVIOUS=
case ${1-} in
    --back)
        PREVIOUS=$(backups | grep -v -- "-$OLD\$" | tail -1) || true
        [ -n "$PREVIOUS" ] || die "there is no backup of another version"
        NEW=v${PREVIOUS##*-v}
        ;;
    '')
        # Leads to .../releases/tag/v1.2.3
        NEW=$(curl -fsSLI -m 30 -o /dev/null -w '%{url_effective}' "https://github.com/$REPOSITORY/releases/latest")
        NEW=${NEW##*/}
        ;;
    *) NEW=$1 ;;
esac
[[ $NEW =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "\"$NEW\" isn't a version like v1.2.3"
if [ "$NEW" = "$OLD" ]; then
    say "$OLD runs already"
    exit
fi
say "$SERVICE: from $OLD to $NEW"

release() {
    curl -fsSL -m 30 -o "$3" "https://raw.githubusercontent.com/$REPOSITORY/$1/examples/two-servers/$SERVICE/$2" ||
        die "can't get $2 of $1"
}
for file in "${FILES[@]}"; do
    if [ -n "$PREVIOUS" ]; then
        cp "$PREVIOUS/$file" "$NEXT/$file"
        continue
    fi
    release "$NEW" "$file" "$NEXT/$file"
    release "$OLD" "$file" "$NEXT/$file.old"
    # Changes that were made here, such as more ports, are made to the new file.
    if ! cmp -s "$file" "$NEXT/$file.old"; then
        command -v git > /dev/null || die "$file was changed here. Install git, so that the changes can be kept"
        cp "$file" "$NEXT/$file.mine"
        git merge-file -q "$NEXT/$file.mine" "$NEXT/$file.old" "$NEXT/$file" ||
            die "$file was changed here, at a place that also changed in $NEW. Change it by hand: https://github.com/$REPOSITORY/compare/$OLD...$NEW"
        mv "$NEXT/$file.mine" "$NEXT/$file"
        say "Keeping your changes in $file"
    fi
done
chmod 644 "$NEXT"/* # the container has another user

# --- Everything that can fail while the old one still runs ---

next() {
    ROUTEDNS_RS_IMAGE="$IMAGE:$NEW" docker compose --project-directory "$PWD" -f "$NEXT/docker-compose.yml" "$@"
}
next config --quiet || die "nothing has changed. Add what is missing to .env, then run this again"
say "Getting the image"
next pull --quiet "$SERVICE" || die "can't get the image, nothing has changed"
docker image inspect alpine:3 > /dev/null 2>&1 || docker pull --quiet alpine:3 > /dev/null || die "can't get alpine for the backup"
next run --rm --no-deps -T -v "$NEXT/config.toml:$CONFIG:ro" "$SERVICE" --check "$CONFIG" ||
    die "$NEW doesn't accept the configuration, nothing has changed"

# --- The change ---

BACKUP=backup/$(date +%Y%m%d-%H%M%S)-$OLD
(umask 077 && mkdir -p "$BACKUP")
chmod 700 backup
for file in "${FILES[@]}" .env; do cp -p "$file" "$BACKUP/$file"; done

say "Changing to $NEW"
SWITCHING=1
docker compose stop "$SERVICE" # so that the database is complete in the backup
(umask 077 && pack > "$BACKUP/data.part")
mv "$BACKUP/data.part" "$BACKUP/data.tar"
for file in "${FILES[@]}"; do cat "$NEXT/$file" > "$file"; done
set_env ROUTEDNS_RS_IMAGE "$IMAGE:$NEW"
start || exit 1
SWITCHING=

# The tunnel of the panel. Customers don't need it.
docker compose up -d || say "The panel has a problem, DNS doesn't: docker compose ps"
backups | head -n "-$KEEP" | xargs -r rm -rf
say "$NEW runs. To go back: make back $SERVICE"
