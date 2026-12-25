#!/usr/bin/env bash
# Copies the licence files of Go and of every module inside the afw program to
# third_party_licenses/. The release archives need them, because the licences ask
# for their text in copies of the program. Fails if a module has none.
set -euo pipefail

cd "$(dirname "$0")/.."
out=third_party_licenses
rm -rf "${out}"

copy() {
    local name="$1" dir="$2" file found=
    mkdir -p "${out}/${name}"
    for file in "${dir}"/LICENSE* "${dir}"/COPYING* "${dir}"/NOTICE* "${dir}"/PATENTS*; do
        [[ -f "${file}" ]] || continue
        install -m 0644 "${file}" "${out}/${name}/"
        case "${file##*/}" in LICENSE* | COPYING*) found=1 ;; esac
    done
    if [[ -z "${found}" ]]; then
        echo "licenses: no licence file for ${name}" >&2
        exit 1
    fi
}

copy go "$(go env GOROOT)"
modules="$(for os in darwin linux; do
    CGO_ENABLED=0 GOOS="${os}" go list -deps \
        -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' ./cmd/afw
done | sort -u)"
while read -r path dir; do
    [[ -z "${path}" ]] || copy "${path}" "${dir}"
done <<<"${modules}"
