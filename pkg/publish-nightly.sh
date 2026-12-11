#!/usr/bin/env bash
# Publish the tested packages downloaded from this run.
set -euo pipefail
packages=${1:?Package artifact directory required}
staging=$(mktemp -d)
trap 'rm -rf "$staging"' EXIT
for arch in amd64 arm64; do
    files=("$packages/package-deb-$arch/"*.deb)
    test "${#files[@]}" -eq 1
    test "$(dpkg-deb -f "${files[0]}" Package)" = netom
    test "$(dpkg-deb -f "${files[0]}" Architecture)" = "$arch"
    version=$(dpkg-deb -f "${files[0]}" Version)
    [[ $version == *"-1+nightly.$GITHUB_RUN_NUMBER.g$GITHUB_SHA" ]]
    cp "${files[0]}" "$staging/netom-nightly-$arch.deb"
done

title="Nightly DEBs (build $GITHUB_RUN_NUMBER)"
notes="Built from [$GITHUB_SHA](https://github.com/$GH_REPO/commit/$GITHUB_SHA). [Build and installation tests](https://github.com/$GH_REPO/actions/runs/$GITHUB_RUN_ID)."
if ! release=$(gh release view nightly --json name,isPrerelease,isDraft); then
    gh release create nightly "$staging/"*.deb --target "$GITHUB_SHA" \
        --prerelease --latest=false --title "$title" --notes "$notes"
    exit
fi

# A slower build or a rerun must not roll the downloads back.
published=$(jq -er 'select(.isPrerelease) | .name | capture("^Nightly DEBs \\(build (?<n>[0-9]+)\\)$").n' <<< "$release")
if (( published > GITHUB_RUN_NUMBER )); then
    exit 0
fi

# Upload both replacements before touching the public download names.
for deb in "$staging/"*.deb; do mv "$deb" "$deb.pending"; done
gh release upload nightly "$staging/"*.pending --clobber
assets=$(gh release view nightly --json assets)
# Reserve this build number before modifying the public names. A retry of
# this run can finish an interrupted update without admitting an older build.
gh release edit nightly --title "$title"
for arch in amd64 arm64; do
    name="netom-nightly-$arch.deb"
    pending_url=$(jq -er --arg name "$name.pending" '.assets[] | select(.name == $name) | .apiUrl' <<< "$assets")
    old_url=$(jq -r --arg name "$name" '.assets[] | select(.name == $name) | .apiUrl' <<< "$assets")
    if [[ -n $old_url ]]; then
        if jq -e --arg name "$name.previous" 'any(.assets[]; .name == $name)' <<< "$assets" > /dev/null; then
            gh release delete-asset nightly "$name.previous" --yes
        fi
        gh api --method PATCH "$old_url" -f name="$name.previous" --silent
    fi
    if ! gh api --method PATCH "$pending_url" -f name="$name" --silent; then
        if [[ -n $old_url ]]; then gh api --method PATCH "$old_url" -f name="$name" --silent; fi
        exit 1
    fi
    if [[ -n $old_url ]]; then gh api --method DELETE "$old_url" --silent; fi
done
if [[ $(jq -r .isDraft <<< "$release") == true ]]; then
    gh release edit nightly --draft=false --target "$GITHUB_SHA" --latest=false --notes "$notes"
else
    gh api --method PATCH "repos/$GH_REPO/git/refs/tags/nightly" -f sha="$GITHUB_SHA" --silent
    gh release edit nightly --latest=false --notes "$notes"
fi
