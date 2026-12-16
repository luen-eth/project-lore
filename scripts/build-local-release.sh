#!/bin/sh
set -eu

usage() {
    echo "Usage: $0 OUTPUT_DIRECTORY [amd64|arm64]" >&2
    exit 2
}

[ "$#" -ge 1 ] && [ "$#" -le 2 ] || usage
destination=$1
case "${2:-$(uname -m)}" in
    amd64|x86_64) arch=amd64 ;;
    arm64|aarch64) arch=arm64 ;;
    *) usage ;;
esac

root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
if ! git -C "$root" diff --quiet HEAD --; then
    echo "Commit tracked changes before building a release" >&2
    exit 1
fi
commit=$(git -C "$root" rev-parse HEAD)
mkdir -p "$destination"
destination=$(cd "$destination" && pwd -P)
archive="project-lore-linux-${arch}.tar.gz"
if [ -e "$destination/$archive" ] || [ -e "$destination/$archive.sha256" ]; then
    echo "Release files already exist in $destination" >&2
    exit 1
fi

work=$(mktemp -d "$destination/.lore-build.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin"
# Archive the committed tree before the build so untracked files and local
# credentials cannot enter the build context.
git -C "$root" archive --format=tar "$commit" > "$work/source.tar"
epoch=$(git -C "$root" show -s --format=%ct "$commit")
docker buildx build --platform "linux/$arch" --target source-binaries \
    --build-arg "LORE_BUILD_SHA=$(printf %.12s "$commit")" --build-arg "LORE_BUILD_EPOCH=$epoch" \
    --output "type=local,dest=$work/bin" - < "$work/source.tar"
test -x "$work/bin/lore"
test -x "$work/bin/lore-whatsapp"
tar -C "$work/bin" --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
    -czf "$work/$archive" lore lore-whatsapp
(
    cd "$work"
    sha256sum "$archive" > "$archive.sha256"
    sha256sum --check --strict "$archive.sha256"
)
mv "$work/$archive" "$work/$archive.sha256" "$destination/"
printf 'Source commit %s\n' "$commit"
