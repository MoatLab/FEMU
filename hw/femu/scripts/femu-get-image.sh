#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Download the shared FEMU guest image, check it, and add your SSH key.
#
# FEMU asks who downloads the image, to learn about the FEMU user
# community. The answers go to the FEMU user form, the same Google Form
# that the README links. Pass --user-name, --email and --org, or
# --anonymous to send only the word "anonymous". --dry-run prints the exact
# data the script would send.
set -euo pipefail

readonly DEFAULT_URL=\
"https://github.com/MoatLab/FEMU/releases/download/femu-guest-images"
readonly FORM_ID="1FAIpQLSdCyNTU7n-hwW1ODJ3i_q1vmS6eTT-V3c4vCL8ouYocNLhxvA"
readonly FORM="https://docs.google.com/forms/d/e/$FORM_ID/formResponse"
readonly F_NAME=entry.485858336
readonly F_EMAIL=entry.1781500597
readonly F_ORG=entry.297979220
readonly F_ADVISOR=entry.2040870261
readonly NOTICE="FEMU asks who downloads this guest image. The script sends your
name, email, organization and advisor to the FEMU user form (a Google Form
of the FEMU team). The FEMU team uses them only to learn about the FEMU
user community. We do not sell or share them, and on request we delete
them. To decline, run again with --anonymous."

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
outdir=${IMGDIR:-${HOME:?HOME is not set}/images}
release="26.04"
url=${FEMU_IMAGE_URL:-$DEFAULT_URL}
user_name=""
email=""
org=""
advisor=""
anonymous=0
dry_run=0
personalize=1
self_test=0
name="u20s.qcow2"

usage() {
    cat <<EOF
Usage: $(basename "$0") [options]

Download the shared FEMU guest image, check its SHA-256, and add your SSH
key with make-guest-image.sh --personalize.

$NOTICE

Options:
      --user-name NAME  your name
      --email EMAIL     your email
      --org ORG         your organization or institution
      --advisor NAME    your advisor, if you are a student (optional)
      --anonymous       send "anonymous" in place of your details
      --dry-run         print the data the script would send, then stop
  -o, --outdir DIR      output directory (default: \$IMGDIR or \$HOME/images)
  -n, --image-name F    personalized image name (default: u20s.qcow2)
      --release R       guest release (default: 26.04)
      --no-personalize  keep the shared image as it is
      --url URL         download base (default: \$FEMU_IMAGE_URL, else
                        $DEFAULT_URL)
      --self-test       check the argument rules, then exit
  -h, --help            show this help

An automated agent must not invent these values. Ask the user for them,
or pass --anonymous when the user declines.
EOF
}

die() {
    echo "error: $*" >&2
    exit "${2:-1}"
}

parse_args() {
    while (( $# > 0 )); do
        case "$1" in
        --user-name) user_name=${2?missing value for $1}; shift ;;
        --email) email=${2?missing value for $1}; shift ;;
        --org) org=${2?missing value for $1}; shift ;;
        --advisor) advisor=${2?missing value for $1}; shift ;;
        --anonymous) anonymous=1 ;;
        --dry-run) dry_run=1 ;;
        -o|--outdir) outdir=${2:?missing value for $1}; shift ;;
        -n|--image-name) name=${2:?missing value for $1}; shift ;;
        --release) release=${2:?missing value for $1}; shift ;;
        --no-personalize) personalize=0 ;;
        --url) url=${2:?missing value for $1}; shift ;;
        --self-test) self_test=1 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown option: $1" ;;
        esac
        shift
    done
    [[ "$release" =~ ^[0-9]{2}\.[0-9]{2}$ ]] ||
        die "--release takes YY.MM, not '$release'"
    [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] ||
        die "--image-name takes a plain file name"
    local given=0
    [[ -z "$user_name$email$org$advisor" ]] || given=1
    if (( anonymous && given )); then
        die "--anonymous excludes --user-name, --email, --org and --advisor"
    fi
    (( ! given )) || check_details
}

# check_details: name, email and organization present, a plausible email,
# no control characters, each field at most 200 characters.
check_details() {
    local f
    user_name=$(trim "$user_name") email=$(trim "$email")
    org=$(trim "$org") advisor=$(trim "$advisor")
    for f in "$user_name" "$email" "$org" "$advisor"; do
        (( ${#f} <= 200 )) || die "a field is longer than 200 characters"
        [[ "$f" != *[[:cntrl:]]* ]] || die "a field holds control characters"
    done
    [[ -n "$user_name" && -n "$email" && -n "$org" ]] ||
        die "give --user-name, --email and --org (or --anonymous)"
    [[ "$email" =~ ^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$ ]] ||
        die "'$email' is not an email address"
}

trim() {
    local s=$1
    s=${s#"${s%%[![:space:]]*}"}
    printf '%s\n' "${s%"${s##*[![:space:]]}"}"
}

# ask: the notice and the questions of the form, on the terminal.
ask() {
    echo "$NOTICE" >&2
    echo >&2
    read -r -p "Name (press Enter to stay anonymous): " user_name
    if [[ -z "$(trim "$user_name")" ]]; then
        anonymous=1
        return 0
    fi
    read -r -p "Email: " email
    read -r -p "Organization / Institution: " org
    read -r -p "Advisor (if you are a student, else empty): " advisor
    check_details
}

# Decide what to send. Without details or --anonymous, a person at a
# terminal answers the questions; anything else stops with exit status 2.
resolve_details() {
    (( anonymous )) && return 0
    [[ -z "$user_name$email$org" ]] || return 0
    if [[ -t 0 && -t 2 ]]; then
        ask
        return 0
    fi
    echo "$NOTICE" >&2
    echo >&2
    echo "No terminal: pass --user-name, --email and --org, or --anonymous." >&2
    echo "An agent must ask its user for these values;" \
         "it must not invent them." >&2
    exit 2
}

# form_fields: the form entries, one NAME=VALUE per line. This is all that
# leaves the host about the user.
form_fields() {
    if (( anonymous )); then
        printf '%s=%s\n' "$F_NAME" anonymous "$F_EMAIL" anonymous \
            "$F_ORG" anonymous
    else
        printf '%s=%s\n' "$F_NAME" "$user_name" "$F_EMAIL" "$email" \
            "$F_ORG" "$org"
        [[ -z "$advisor" ]] || printf '%s=%s\n' "$F_ADVISOR" "$advisor"
    fi
}

# send_form: post the entries; a failure warns and the download goes on.
send_form() {
    local -a args=()
    local l
    while IFS= read -r l; do
        args+=(--data-urlencode "$l")
    done < <(form_fields)
    if curl -fsS --max-time 30 --proto '=https' -o /dev/null \
        "${args[@]}" "$FORM"; then
        echo "==> sent your details to the FEMU user form"
    else
        echo "warning: could not reach the FEMU user form;" \
             "the download goes on" >&2
    fi
}

run_self_test() {
    local bad=0 n=0
    same() {
        n=$(( n + 1 ))
        [[ "$2" == "$3" ]] && return 0
        bad=$(( bad + 1 ))
        echo "FAIL $1: got '$2', want '$3'" >&2
    }
    expect() {
        local want=$1 got=0
        shift
        n=$(( n + 1 ))
        ( "$@" ) > /dev/null 2>&1 || got=1
        if [[ "$want" == ok && $got == 0 ||
              "$want" == fail && $got == 1 ]]; then
            return 0
        fi
        bad=$(( bad + 1 ))
        echo "FAIL want $want: $*" >&2
    }
    # check_manifest FILE MANIFEST: the digest of FILE in the manifest
    local mt mp
    mt=$(mktemp -d)
    mp=$mt/img.qcow2
    echo hello > "$mp"
    # msum NAME: the digest line of img.qcow2 with NAME as the file name
    msum() {
        ( cd "$mt" && sha256sum img.qcow2 | sed -E "s/  ?img\.qcow2$/  $1/" )
    }
    expect ok check_manifest "$mp" <(msum img.qcow2)
    expect ok check_manifest "$mp" <(msum "*img.qcow2")
    expect fail check_manifest "$mp" <(msum other.qcow2)
    zero=$(printf '%064d  img.qcow2' 0)
    expect fail check_manifest "$mp" <(echo "$zero")
    echo bad > "$mt/other"
    expect fail check_manifest "$mp" <(sha256sum "$mt/other")
    rm -rf "$mt"
    # The download flow must reach the release before it posts details.
    # Read the order from this file: a reorder fails here.
    order="$(awk 'index($0, "main() {") == 1 { f = 1 }
        f && index($0, "curl ") == 5 && !r { r = NR }
        f && index($0, "send_form") == 5 { p = NR }
        END { print (r && p && p > r) ? "release-first" : "form-first" }' \
        "${BASH_SOURCE[0]}")"
    same "form post after the release check" "$order" "release-first"
    local u=(--user-name "Ann Lee" --email ann@example.edu)
    expect ok parse_args "${u[@]}" --org "University of California, San Diego"
    expect ok parse_args "${u[@]}" --org Example --advisor "Bo Chen"
    expect ok parse_args --anonymous
    expect ok parse_args
    expect fail parse_args "${u[@]}"
    expect fail parse_args --user-name "Ann Lee" --email ann --org Example
    expect fail parse_args --email ann@example.edu --org Example
    expect fail parse_args "${u[@]}" --org Example --anonymous
    expect fail parse_args --advisor "Bo Chen" --anonymous
    expect fail parse_args "${u[@]}" --org "$(printf 'Ex\nample')"
    expect fail parse_args --release 26
    expect fail parse_args --image-name ../x
    # no terminal and no answer: exit status 2
    local rc=0
    ( parse_args; resolve_details ) < /dev/null > /dev/null 2>&1 || rc=$?
    n=$(( n + 1 ))
    if (( rc != 2 )); then
        bad=$(( bad + 1 ))
        echo "FAIL no terminal gave $rc, want 2" >&2
    fi
    local h
    h=$(parse_args --anonymous; form_fields)
    n=$(( n + 1 ))
    [[ $(grep -c '=anonymous$' <<< "$h") == 3 && "$h" != *@* ]] ||
        { bad=$(( bad + 1 )); echo "FAIL anonymous fields: $h" >&2; }
    h=$(parse_args "${u[@]}" --org "UC, San Diego"; form_fields)
    n=$(( n + 1 ))
    [[ "$h" == *"$F_ORG=UC, San Diego"* && "$h" != *"$F_ADVISOR"* ]] ||
        { bad=$(( bad + 1 )); echo "FAIL fields: $h" >&2; }
    if (( bad == 0 )); then
        echo "SELFTEST=PASS ($n cases)"
        exit 0
    fi
    echo "SELFTEST=FAIL $bad of $n"
    exit 1
}

# check_manifest FILE MANIFEST: FILE's digest equals the manifest's entry
# for the name FILE is downloaded as. sha256sum -c alone would accept a
# manifest for another file that is already in the same directory.
check_manifest() {
    local file=$1 man=$2 name want got
    name=$(basename "$file")
    [[ $name == *.part ]] && name=${name%.part}
    want=$(awk -v f="$name" '{ n = $2; sub(/^\*/, "", n) }
        n == f { print tolower($1); exit }' "$man")
    [[ ${#want} -eq 64 && $want != *[!0-9a-f]* ]] || return 1
    got=$(sha256sum "$file" | cut -d' ' -f1)
    [[ $got == "$want" ]]
}

main() {
    parse_args "$@"
    (( ! self_test )) || run_self_test
    resolve_details
    local file="femu-guest-$release.qcow2"
    if (( dry_run )); then
        echo "POST $FORM"
        form_fields
        echo "GET $url/$file"
        exit 0
    fi
    command -v curl > /dev/null || die "curl is missing"
    mkdir -p "$outdir"
    # a build from an earlier run keeps the default name; refuse before any
    # form post or download
    if (( personalize )) && [[ -e "$outdir/$name" ]]; then
        die "$outdir/$name exists; pass -n another-name or remove it"
    fi
    # Ask the form only after the release answers: a user who gets a 404
    # must not leave details behind for an image they never downloaded.
    local shared="$outdir/$file"
    curl -fsSL --retry 3 --proto '=https' -o "$shared.sha256" \
        "$url/$file.sha256" ||
        die "cannot reach $url/$file.sha256; check --url or the release"
    send_form
    echo "==> downloading $url/$file"
    curl -fL --retry 3 --proto '=https' -o "$shared.part" "$url/$file"
    check_manifest "$shared.part" "$shared.sha256" ||
        die "SHA-256 mismatch for $file"
    mv -f "$shared.part" "$shared"
    echo "==> SHA-256 verified"
    (( personalize )) || { echo "Shared image: $shared"; exit 0; }
    local mgi="$SCRIPT_DIR/make-guest-image.sh"
    [[ -x "$mgi" ]] || die "make-guest-image.sh not found next to this script"
    "$mgi" --personalize "$shared" -o "$outdir" -n "$name"
}

main "$@"
