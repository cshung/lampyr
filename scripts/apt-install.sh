#!/usr/bin/env bash
set -euo pipefail

trap 'exit 130' INT
trap 'exit 143' TERM

if (( $# == 0 )); then
    echo "usage: scripts/apt-install.sh PACKAGE..." >&2
    exit 2
fi

for pkg in "$@"; do
    if [[ ! "$pkg" =~ ^[a-z0-9]([a-z0-9+.-]*[a-z0-9])?$ ]]; then
        printf 'apt-install: invalid package name: %s\n' "$pkg" >&2
        exit 2
    fi
done

attempts=${LAMPYR_APT_ATTEMPTS:-3}
delay=${LAMPYR_APT_RETRY_DELAY:-2}

if [[ ! "$attempts" =~ ^([1-9]|10)$ ]]; then
    printf 'apt-install: LAMPYR_APT_ATTEMPTS must be an integer in 1..10: %s\n' "$attempts" >&2
    exit 2
fi
if [[ ! "$delay" =~ ^(0|[1-9][0-9]?)$ ]] || (( 10#$delay > 60 )); then
    printf 'apt-install: LAMPYR_APT_RETRY_DELAY must be an integer in 0..60: %s\n' "$delay" >&2
    exit 2
fi

run_priv() {
    case "${LAMPYR_APT_SUDO:-auto}" in
        0) "$@" ;;
        1) sudo "$@" ;;
        auto)
            if (( EUID == 0 )); then
                "$@"
            else
                sudo "$@"
            fi
            ;;
        *)
            printf 'apt-install: invalid LAMPYR_APT_SUDO: %s\n' "${LAMPYR_APT_SUDO}" >&2
            exit 2
            ;;
    esac
}

apt_flags=(
    -o Acquire::Retries=3
    -o Acquire::http::Pipeline-Depth=0
    -o Acquire::http::No-Cache=true
    -o Acquire::http::Timeout=20
    -o DPkg::Lock::Timeout=30
)
status=0
for (( attempt = 1; attempt <= 10#$attempts; attempt++ )); do
    status=0
    update_flags=("${apt_flags[@]}")
    if (( attempt < 10#$attempts )); then
        update_flags+=(-o APT::Update::Error-Mode=any)
    fi
    run_priv env DEBIAN_FRONTEND=noninteractive apt-get "${update_flags[@]}" update -q &&
        run_priv env DEBIAN_FRONTEND=noninteractive apt-get "${apt_flags[@]}" install -y --no-install-recommends --no-remove -- "$@" ||
        status=$?
    if (( status == 0 )); then
        exit 0
    fi
    if (( status >= 128 )); then
        exit "$status"
    fi
    if (( attempt < 10#$attempts )); then
        clean_status=0
        run_priv env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=30 clean || clean_status=$?
        if (( clean_status >= 128 )); then
            exit "$clean_status"
        fi
        sleep $(( attempt * 10#$delay ))
    fi
done
exit "$status"
