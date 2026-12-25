#!/usr/bin/env bash
# Install or update Cisco CLM on Debian 13, on a host set up by cisco-apps. As root:
#
#   bash deploy/install.sh [--dry-run] [--host svc.example.net] [--repo URL]
#
# cisco-apps comes first (its README.md, "Install on Debian 13"): it installs every Debian package
# Cisco CLM needs (Python, git, Apache...), Apache's modules, the host's two sites, CUCM's images, and
# the host's login page, https://<host>/, which every application shares. This script checks it (cisco-apps-update --require) and
# installs no package itself, then adds only Cisco CLM's own pieces: its system user, its code and
# service, its bootstrap file, its two Apache snippets in the folders of cisco-apps' sites, and its
# product file (Cisco CLM then uses the shared login, and "Navigation" lists it).
#
# Run it from the clone of the repository in /opt/cisco-clm/src (README.md, "Install on Debian 13"):
#   git clone https://github.com/darkponay/cisco-clm.git /opt/cisco-clm/src
#   bash /opt/cisco-clm/src/deploy/install.sh --dry-run
# Run from a copy elsewhere, it copies that copy to /opt/cisco-clm/src; run alone, it clones --repo
# there, or updates that clone. To upgrade Cisco CLM: git -C /opt/cisco-clm/src pull --ff-only, then
# run /opt/cisco-clm/src/deploy/install.sh again (cisco-apps first when the level it needs changes).
# Each time:
#   - the host's name is checked before anything is changed: once installed, it is the one of
#     /etc/cisco-clm/config.toml (web.admin_base_url; another --host is refused);
#   - /etc/cisco-clm/config.toml is left as it is;
#   - the systemd unit is replaced by Cisco CLM's (the one it replaces is kept as
#     cisco-clm.service.old; local changes go in "systemctl edit cisco-clm");
#   - an Apache snippet or the product file that differs from Cisco CLM's is shown, and replaced
#     (kept as .bak) unless you say no: the shared login needs them;
#   - cisco-clm is restarted, apache2 only if Cisco CLM's snippets or www-data's groups changed;
#   - "cisco-clm check" tells, at the end, whether the shared login answers.
#
# No secret file at any point: the login, CUCM's settings and the time zone are cisco-apps'; every
# other setting is set on Cisco CLM's pages.
#
# --dry-run: says what each step would do, changes nothing (it may be run as any user).
#
# Not yet tried on a real server: read the output of --dry-run first.

set -euo pipefail

REPO_URL="https://github.com/darkponay/cisco-clm.git"
PREFIX=/opt/cisco-clm
SRC=$PREFIX/src
VENV=$PREFIX/venv
STATE=/var/lib/cisco-clm
ETC=/etc/cisco-clm
CONFIG=$ETC/config.toml
UNIT=/etc/systemd/system/cisco-clm.service
APACHE=/etc/apache2
# cisco-apps, the host's foundation, and the level of it Cisco CLM relies on (cisco-apps' README.md,
# "For applications"): level 7, the shared login (level 6) and the library with the pages' common parts,
# Cisco CLM's preset (level 4) and the Debian packages git, ca-certificates, curl and sudo (level 3).
CISCO_APPS=/usr/local/sbin/cisco-apps-update
CISCO_APPS_LEVEL=7
CISCO_APPS_CLIENT=/opt/cisco-apps/src/client   # the library, installed in Cisco CLM's own environment
APPS=/etc/cisco-apps.d
PRODUCT=$APPS/cisco-clm.toml             # Cisco CLM's product file: the shared login and its menu
SITE=""                                  # cisco-apps' sites: $SITE (80) and $SITE-ssl (443), as
                                         # cisco-apps-update --site names them; set by cisco_apps()
APPS_HOST=""                             # the host's name, as cisco-apps has it (--host)
EXAMPLE_HOST_RE='svc\.example\.net'      # the host name written in deploy/apache/*.conf
EXAMPLE_SITE_RE='\bsvc\b'                # and its sites' name, there too (svc.d/, svc-ssl.d/...)

DRY_RUN=0
HOST=""
APACHE_CHANGED=0                         # Apache restarts only if this script changed what it reads
WROTE=0                                  # put() wrote its file
CHECK_PAUSE=2                            # seconds between two tries of check_login
PLACED=()                                # what put() wrote: "new DEST" or "bak DEST" (take_back)

say() { printf '\n==> %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

usage() {
    sed -n '2,/^$/s/^# \{0,1\}//p' "$0"   # the comment above, up to its first blank line
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1 ;;
        --host) [ $# -ge 2 ] || die "--host needs a host name"; HOST=$2; shift ;;
        --host=*) HOST=${1#--host=} ;;
        --repo) [ $# -ge 2 ] || die "--repo needs a URL"; REPO_URL=$2; shift ;;
        --repo=*) REPO_URL=${1#--repo=} ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1 (see --help)" ;;
    esac
    shift
done

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# A command that changes the system: with --dry-run, only printed.
run() {
    if [ "$DRY_RUN" = 1 ]; then
        printf '    would run:'
        printf ' %q' "$@"
        printf '\n'
    else
        "$@"
    fi
}

# ask QUESTION DEFAULT (y or n): true for yes. Without a terminal, or with --dry-run: the default.
ask() {
    local question=$1 default=$2 answer hint=y/N
    [ "$default" = y ] && hint=Y/n
    if [ "$DRY_RUN" = 1 ] || [ ! -t 0 ]; then
        note "$question [$hint] -> $default (the default: no terminal, or --dry-run)"
        [ "$default" = y ]
        return
    fi
    read -r -p "$question [$hint] " answer || answer=""
    case "${answer:-$default}" in
        [yYoO]*) return 0 ;;
        *) return 1 ;;
    esac
}

lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

valid_host() {  # an ASCII host name with at least one dot (the name browsers use)
    [[ $1 =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]]
}

valid_site() {  # the name of cisco-apps' sites (the host's first label)
    [[ $1 =~ ^[a-z0-9][a-z0-9-]*$ ]]
}

# ----- 1. the system, cisco-apps and the host's name ----------------------------------

check_system() {
    say "Checking the system"
    if [ "$DRY_RUN" = 1 ]; then
        note "dry run: nothing is changed; each step says what it would do"
    elif [ "$(id -u)" != 0 ]; then
        # Not "sudo $0": the script is not executable in git, so it is always run by bash.
        die "run as root (su - or sudo -i first, then bash $0), or with --dry-run to see the steps"
    fi
    local id="" version=""
    if [ -r /etc/os-release ]; then
        id=$(. /etc/os-release && printf '%s' "${ID:-}")
        version=$(. /etc/os-release && printf '%s' "${VERSION_ID:-}")
    fi
    if [ "$id" = debian ] && [ "$version" = 13 ]; then
        note "Debian 13"
    else
        warn "this script is written for Debian 13, not ${id:-an unknown system} ${version}"
        if [ "$DRY_RUN" = 0 ]; then
            ask "Continue anyway?" n || die "stopped: nothing was changed"
        fi
    fi
    if [ ! -d /run/systemd/system ]; then
        [ "$DRY_RUN" = 1 ] || die "systemd is not running here: Cisco CLM runs as a systemd service"
        warn "systemd is not running here"
    fi
}

# cisco-apps: installed first, at the level Cisco CLM relies on; the Debian packages are its own (git
# included: this script never runs apt-get). The name of its sites, where Cisco CLM's snippets go, is
# the one it gives (never worked out here), and so is its host's name.
cisco_apps() {
    say "cisco-apps, the host's foundation (the Debian packages, Apache and its sites, CUCM's images): level $CISCO_APPS_LEVEL or later"
    local first="install or upgrade cisco-apps (level $CISCO_APPS_LEVEL) first"
    if [ ! -x "$CISCO_APPS" ]; then
        [ "$DRY_RUN" = 1 ] || die "$first: it is not installed here (cisco-apps' README.md, \"Install on Debian 13\")"
        warn "$CISCO_APPS is not there: $first (cisco-apps' README.md, \"Install on Debian 13\")"
        note "without --dry-run: it stops here"
        return
    fi
    local version older
    version=$("$CISCO_APPS" --version 2>/dev/null | head -n 1 || true)
    if "$CISCO_APPS" --require "$CISCO_APPS_LEVEL" >/dev/null 2>&1; then
        note "${version:-cisco-apps}: installed"
    else
        older="$first: Cisco CLM needs its level $CISCO_APPS_LEVEL or later, not ${version:-an older cisco-apps}"
        older="$older (cisco-apps' README.md, \"Upgrade\")"
        [ "$DRY_RUN" = 1 ] || die "$older"
        warn "$older"
        note "without --dry-run: it stops here"
    fi
    SITE=$("$CISCO_APPS" --site 2>/dev/null || true)
    APPS_HOST=$(lower "$("$CISCO_APPS" --host 2>/dev/null || true)")
    if ! valid_site "$SITE"; then
        [ "$DRY_RUN" = 1 ] || die "cisco-apps-update --site names no site ('$SITE'): check cisco-apps' install"
        warn "cisco-apps-update --site names no site ('$SITE')"
        SITE=""
        return
    fi
    note "its sites: $SITE (port 80) and $SITE-ssl (port 443), for ${APPS_HOST:-its host}"
}

ask_host() {
    local default answer
    if [ -z "$HOST" ] && [ -n "$APPS_HOST" ]; then
        HOST=$APPS_HOST                  # cisco-apps' host, without asking (another one: --host)
        return
    fi
    default=${HOST:-$(hostname -f 2>/dev/null || hostname 2>/dev/null || true)}
    default=$(lower "$default")
    if [ -z "$HOST" ] && [ "$DRY_RUN" = 0 ] && [ -t 0 ]; then
        read -r -p "This server's host name, without https:// or a path (Cisco CLM is then https://<host>/clm/) [$default]: " answer || answer=""
        HOST=${answer:-$default}
    else
        HOST=$default
    fi
    HOST=$(lower "$HOST")
}

# The host's name, before anything is changed (the bootstrap file and Apache's snippets are written
# for it): once installed, the one of the bootstrap file's web.admin_base_url (another --host is
# refused); else --host, else cisco-apps' host, else asked (default: hostname -f). Always in lower case.
find_host() {
    say "The host's name"
    local found=""
    HOST=$(lower "$HOST")
    if [ -e "$CONFIG" ]; then
        if [ -r "$CONFIG" ]; then
            found=$(sed -n 's|^[[:space:]]*admin_base_url[[:space:]]*=[[:space:]]*"https://\([^/:"]*\).*|\1|p' "$CONFIG" |
                    head -n 1 || true)
            found=$(lower "$found")
        else
            note "$CONFIG cannot be read by this user: the host it names is not known here"
        fi
    fi
    if [ -n "$found" ]; then
        if [ -n "$HOST" ] && [ "$HOST" != "$found" ]; then
            die "Cisco CLM is installed for $found (web.admin_base_url in $CONFIG), not $HOST: to move it, edit web.admin_base_url there first"
        fi
        HOST=$found
        note "$HOST (web.admin_base_url in $CONFIG)"
    else
        ask_host
    fi
    valid_host "$HOST" || die "not a full host name: '$HOST' (give one with --host, e.g. --host svc.example.net)"
    if [ -z "$SITE" ]; then
        SITE=${HOST%%.*}
        note "cisco-apps' sites taken as $SITE and $SITE-ssl (the host's first label) for this dry run"
    fi
    if [ -n "$APPS_HOST" ] && [ "$HOST" != "$APPS_HOST" ]; then
        warn "cisco-apps' sites $SITE and $SITE-ssl are for $APPS_HOST, Cisco CLM's addresses for $HOST: a ServerAlias of theirs must name $HOST"
    fi
    note "Cisco CLM's address: https://$HOST/clm/ (the config page; http://$HOST/clm/ redirects there)"
}

# ----- 2. where the code comes from -------------------------------------------

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
CHECKOUT=$(cd "$HERE/.." && pwd)
FROM=clone      # copy: from the repository this script is in ($SRC itself, as documented);
                # clone: git clone/pull into $SRC (this script run alone)
CODE=$SRC       # where the files below are read from (config.example.toml, deploy/...)

find_code() {
    if [ -f "$CHECKOUT/pyproject.toml" ] && grep -q '^name = "cisco-clm"' "$CHECKOUT/pyproject.toml"; then
        FROM=copy
        CODE=$CHECKOUT
    fi
}

system_user() {
    say "The cisco-clm system user"
    if getent passwd cisco-clm >/dev/null 2>&1; then
        note "cisco-clm exists"
    else
        run useradd --system --user-group --home-dir "$STATE" --no-create-home --shell /usr/sbin/nologin cisco-clm
    fi
}

copy_code() {
    say "The code: $SRC"
    if [ "$FROM" = clone ]; then
        if [ -d "$SRC/.git" ]; then
            run git -C "$SRC" pull --ff-only
        elif [ -e "$SRC" ]; then
            [ "$DRY_RUN" = 1 ] || die "$SRC is there but is not a git clone: run $SRC/deploy/install.sh instead"
            warn "$SRC is there but is not a git clone"
            note "without --dry-run: it stops here (run $SRC/deploy/install.sh instead)"
        else
            run install -d -m 755 "$PREFIX"
            run git clone "$REPO_URL" "$SRC"
        fi
        return
    fi
    if [ "$CHECKOUT" = "$SRC" ]; then
        note "running from $SRC: the code is already there (an upgrade pulls it first: git -C $SRC pull --ff-only)"
        return
    fi
    if [ -d "$SRC/.git" ]; then
        warn "$SRC is a git clone (an earlier install)"
        if [ "$DRY_RUN" = 1 ]; then
            note "without --dry-run: asks whether to replace it with a copy of $CHECKOUT (no: it stops here)"
        else
            ask "Replace it with a copy of $CHECKOUT?" n ||
                die "stopped: update that clone (git -C $SRC pull --ff-only) and run $SRC/deploy/install.sh"
        fi
    fi
    note "copied from $CHECKOUT (without .git, .venv, build files), owned by root"
    run install -d -m 755 "$PREFIX"
    run rm -rf "$SRC.new"
    run install -d -m 755 "$SRC.new"
    if [ "$DRY_RUN" = 1 ]; then
        note "would copy $CHECKOUT to $SRC.new with tar"
    else
        # Never the local configuration or data a test checkout may hold (.gitignore): a
        # config.toml, secrets/, a cisco-clm.db (its secret table holds passwords).
        tar -C "$CHECKOUT" --exclude=.git --exclude=.venv --exclude=__pycache__ --exclude='*.egg-info' \
            --exclude=./build --exclude=./dist --exclude=./config.toml --exclude=./secrets \
            --exclude='*.db' --exclude='*.db-wal' --exclude='*.db-shm' --exclude='*.db.bak*' \
            --exclude=.pytest_cache -cf - . | tar -C "$SRC.new" --no-same-owner -xf -
    fi
    run chmod -R u=rwX,go=rX "$SRC.new"
    if [ -e "$SRC" ]; then
        run rm -rf "$SRC.old"
        run mv "$SRC" "$SRC.old"
    fi
    run mv "$SRC.new" "$SRC"
    run rm -rf "$SRC.old"
}

python_env() {
    say "The Python environment: $VENV"
    if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' >/dev/null 2>&1; then
        [ "$DRY_RUN" = 1 ] || die "Cisco CLM needs Python 3.11 or later (python3, which cisco-apps installs)"
        warn "Cisco CLM needs Python 3.11 or later: python3 is missing here, or older"
    fi
    [ -x "$VENV/bin/python" ] || run python3 -m venv "$VENV"
    # pip builds in $SRC, the long-lived git clone: setuptools reuses its build/ and never removes
    # from it, so a file deleted upstream would stay in the wheel after a git pull.
    run rm -rf "$SRC/build" "$CISCO_APPS_CLIENT/build"
    # cisco-apps' library first, from its folder: it is on no package index.
    run "$VENV/bin/pip" install --quiet --disable-pip-version-check --upgrade "$CISCO_APPS_CLIENT"
    run "$VENV/bin/pip" install --quiet --disable-pip-version-check --upgrade "$SRC"
    run ln -sfn "$VENV/bin/cisco-clm" /usr/local/bin/cisco-clm
    note "the command line: sudo -u cisco-clm cisco-clm ... (as the cisco-clm user)"
}

# ----- 3. the database and the bootstrap file ---------------------------------

state_dir() {
    say "The database folder: $STATE (0700, cisco-clm)"
    run install -d -m 700 -o cisco-clm -g cisco-clm "$STATE"
}

bootstrap_file() {
    say "The bootstrap file: $CONFIG"
    run install -d -m 755 "$ETC"
    if [ -e "$CONFIG" ]; then
        note "already there: kept (never overwritten)"
        if [ -e "$ETC/secrets" ]; then
            note "$ETC/secrets (an older version's secrets folder) is never read: delete it (rm -r $ETC/secrets)"
        fi
        return
    fi
    if [ ! -f "$CODE/config.example.toml" ]; then
        note "would write it from $CODE/config.example.toml (not there yet: the code is cloned first)"
        return
    fi
    {
        printf '# Written by deploy/install.sh on %s for %s.\n' "$(date +%Y-%m-%d)" "$HOST"
        sed "s/svc\.example\.net/$HOST/g" "$CODE/config.example.toml"
    } > "$TMP/config.toml"
    note "the database, the socket, and the config page's address: https://$HOST/clm"
    note "(every other setting is set on the config page)"
    run install -m 640 -o root -g cisco-clm "$TMP/config.toml" "$CONFIG"
}

# ----- 4. the service -----------------------------------------------------------

service() {
    say "The systemd unit: $UNIT"
    local unit=$CODE/deploy/systemd/cisco-clm.service
    if [ ! -f "$unit" ]; then
        note "would install $unit (not there yet: the code is cloned first)"
    elif [ -f "$UNIT" ] && cmp -s "$unit" "$UNIT"; then
        note "unchanged"
    else
        if [ -f "$UNIT" ]; then
            note "replaced by Cisco CLM's version; the old one is kept as $UNIT.old"
            note "(local changes belong in a drop-in: systemctl edit cisco-clm)"
            run cp -p "$UNIT" "$UNIT.old"
        fi
        run install -m 644 "$unit" "$UNIT"
    fi
    run systemctl daemon-reload
    run systemctl enable cisco-clm
    run systemctl restart cisco-clm
    if [ "$DRY_RUN" = 1 ]; then
        return
    fi
    # Where it listens, as the kept config.toml says (an existing install may use another socket,
    # or TCP: listen_socket = "").
    local i sock
    sock=$(sed -n 's|^[[:space:]]*listen_socket[[:space:]]*=[[:space:]]*"\([^"]*\)".*|\1|p' "$CONFIG" | head -n 1)
    for i in $(seq 1 30); do
        if [ -n "$sock" ]; then
            [ -S "$sock" ] && break
        else
            systemctl is-active --quiet cisco-clm && break
        fi
        sleep 0.5
    done
    if { [ -n "$sock" ] && [ ! -S "$sock" ]; } || ! systemctl is-active --quiet cisco-clm; then
        journalctl -u cisco-clm -n 30 --no-pager || true
        die "Cisco CLM did not start (above: its last log lines; systemctl status cisco-clm)"
    fi
    note "running, listening on ${sock:-the TCP address of $CONFIG}"
}

# ----- 5. Apache: Cisco CLM's snippets in cisco-apps' sites ------------------------

# put NEW DEST: the file NEW at DEST (0644, root). A DEST that differs is shown, and replaced (kept as
# DEST.bak) unless the admin says no: nobody could log in with an older one. Sets WROTE=1 when it writes DEST.
put() {
    local new=$1 dest=$2
    if [ ! -e "$dest" ]; then
        note "$dest: written"
        run install -m 644 -o root -g root "$new" "$dest"
        PLACED+=("new $dest")
        WROTE=1
    elif cmp -s "$new" "$dest"; then
        note "$dest: unchanged"
    else
        note "$dest differs from Cisco CLM's version:"
        diff -u "$dest" "$new" | sed 's/^/      /' | head -n 80 || true
        if ask "Replace $dest (kept as $dest.bak)?" y; then
            run cp -p "$dest" "$dest.bak"
            run install -m 644 -o root -g root "$new" "$dest"
            PLACED+=("bak $dest")
            WROTE=1
        else
            warn "$dest: kept as it is; Cisco CLM's login may not work with it"
        fi
    fi
}

# place FILE DEST: deploy/apache/FILE, written for $HOST and $SITE, at DEST (see put).
place() {
    local file=$CODE/deploy/apache/$1 dest=$2 new
    new=$TMP/$(basename "$dest")
    if [ ! -f "$file" ]; then
        note "would write $dest (not there yet: the code is cloned first)"
        WROTE=1
        return
    fi
    # $HOST and $SITE: checked by valid_host and valid_site, safe here. The host is held as a newline
    # (no line has one) while the sites' name is written: the example host holds that name.
    sed -e "s/$EXAMPLE_HOST_RE/\n/g" -e "s/$EXAMPLE_SITE_RE/$SITE/g" -e "s/\n/$HOST/g" "$file" > "$new"
    put "$new" "$dest"
}

# Only Cisco CLM's own pieces: cisco-apps enabled the modules and the sites, and made their folders.
apache() {
    say "Apache: Cisco CLM's snippets in the folders of cisco-apps' sites $SITE (port 80) and $SITE-ssl (port 443)"
    local folder
    for folder in "$APACHE/$SITE.d" "$APACHE/$SITE-ssl.d"; do
        if [ ! -d "$folder" ]; then
            [ "$DRY_RUN" = 1 ] || die "$folder is not there: cisco-apps makes it (its deploy/install.sh)"
            warn "$folder is not there (cisco-apps makes it): without --dry-run, it stops here"
        fi
    done
    if id -nG www-data 2>/dev/null | tr ' ' '\n' | grep -x cisco-clm >/dev/null; then
        note "www-data is in the cisco-clm group (it opens Cisco CLM's socket)"
    else
        run usermod -aG cisco-clm www-data
        APACHE_CHANGED=1
    fi
    WROTE=0
    PLACED=()
    place cisco-clm.conf "$APACHE/$SITE.d/cisco-clm.conf"
    place cisco-clm-ssl.conf "$APACHE/$SITE-ssl.d/cisco-clm-ssl.conf"
    [ "$WROTE" = 0 ] || APACHE_CHANGED=1
    if [ "$APACHE_CHANGED" = 0 ]; then
        note "nothing changed: apache2 is not restarted"
        return
    fi
    if ! run apache2ctl configtest; then
        # Cisco CLM shares this Apache: never leave it a configuration it refuses.
        [ ${#PLACED[@]} -gt 0 ] ||
            die "Apache refuses its configuration (above; not Cisco CLM's snippets: unchanged): apache2 was not restarted"
        take_back
        run apache2ctl configtest || true
        die "Apache refused Cisco CLM's snippets (above): they were taken back, apache2 was not restarted"
    fi
    run systemctl restart apache2   # a restart, not a reload: www-data's new group
}

# take_back: Apache refused what put wrote. Each file it replaced comes back from its .bak; each
# new one is removed (as Cisco UMB's installer does).
take_back() {
    local entry dest
    for entry in "${PLACED[@]}"; do
        dest=${entry#* }
        if [ "${entry%% *}" = bak ]; then
            run mv -f "$dest.bak" "$dest"
        else
            run rm -f "$dest"
        fi
        note "$dest: taken back"
    done
    PLACED=()
}

# ----- 6. the shared login (cisco-apps) ------------------------------------------

# Cisco CLM's product file (cisco-apps has Cisco CLM's preset: its name, its address), then
# cisco-apps-update, which opens the login's private socket to Cisco CLM and fetches CUCM's missing images.
shared_login() {
    say "The shared login, https://$HOST/: Cisco CLM's product file $PRODUCT"
    local file=$CODE/deploy/cisco-apps/cisco-clm.toml
    if [ ! -f "$file" ]; then
        note "would write $PRODUCT (not there yet: the code is cloned first)"
    else
        put "$file" "$PRODUCT"
    fi
    if ! run "$CISCO_APPS"; then
        warn "cisco-apps-update failed (above): nobody may be able to log in to Cisco CLM yet; run $CISCO_APPS once fixed"
    fi
}

# ----- 7. the login answers ----------------------------------------------------------

# As Cisco CLM's own user: cisco-apps opens the private socket a few seconds after cisco-apps-update.
check_login() {
    say "The shared login, seen from Cisco CLM"
    local command=("$VENV/bin/cisco-clm" -c "$CONFIG" check) i answer=""
    if [ "$DRY_RUN" = 1 ]; then
        printf '    would run: runuser -u cisco-clm --'
        printf ' %q' "${command[@]}"
        printf '\n'
        return
    fi
    for i in $(seq 1 10); do
        if answer=$(cd / && runuser -u cisco-clm -- "${command[@]}" 2>&1); then
            note "it answers"
            return
        fi
        sleep "$CHECK_PAUSE"
    done
    printf '%s\n' "$answer" | sed 's/^/    /'
    warn "the shared login does not answer Cisco CLM (above): systemctl status cisco-apps"
}

main() {
    check_system
    cisco_apps
    find_code
    find_host
    system_user
    copy_code
    CODE=$SRC
    [ "$DRY_RUN" = 1 ] && [ "$FROM" = copy ] && CODE=$CHECKOUT   # not copied: read from the checkout
    python_env
    state_dir
    bootstrap_file
    service
    apache
    shared_login
    check_login
    say "Done"
    note "Log in at https://$HOST/ and choose Cisco Certificate Lifecycle Manager in Navigation. The first time, add"
    note "your servers and certificates (Help > Contents, \"To begin\")."
}

main
