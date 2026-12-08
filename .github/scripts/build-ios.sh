#!/usr/bin/env bash
set -euo pipefail
umask 077

output="$RUNNER_TEMP/nbprobe-encrypted"
mkdir -p "$output"
work=$(mktemp -d "$RUNNER_TEMP/nbprobe-build.XXXXXX")
diagnostics="$work/build.log"
keychain=""
profile_path=""

cleanup() {
    local result=$?
    trap - EXIT
    if [[ -s "$diagnostics" ]]; then
        if ! age -R ipa-recipient.txt -o "$output/build-diagnostics.log.age" "$diagnostics" 2>/dev/null; then
            rm -f "$output/build-diagnostics.log.age"
            result=1
        fi
    fi
    if [[ -n "$profile_path" ]]; then rm -f "$profile_path"; fi
    if [[ -n "$keychain" ]]; then security delete-keychain "$keychain" >/dev/null 2>&1 || true; fi
    rm -rf "$work"
    if (( result != 0 )); then
        printf '%s\n' 'Build failed. Download and decrypt the diagnostics artifact if available.'
    fi
    exit "$result"
}
trap cleanup EXIT

# Never stream build paths, source excerpts, or signing details to Actions logs.
if [[ ! -s ipa-recipient.txt ]]; then
    printf '%s\n' 'Missing IPA recipient.'
    exit 1
fi

configure_signing() {
    mkdir "$work/signing"
    age -d -i "$work/source-identity" signing.tar.age |
        tar -xf - -C "$work/signing" signing.p12 profile.mobileprovision
    security cms -D -i "$work/signing/profile.mobileprovision" > "$work/profile.plist"
    /usr/bin/python3 - "$work/profile.plist" "$work" <<'PY'
import datetime
import pathlib
import plistlib
import re
import sys

profile_path, work_path = map(pathlib.Path, sys.argv[1:])
with profile_path.open("rb") as stream:
    profile = plistlib.load(stream)

entitlements = profile["Entitlements"]
team = profile["TeamIdentifier"][0]
prefix = profile["ApplicationIdentifierPrefix"][0]
app_id = entitlements["application-identifier"]
uuid = profile["UUID"]
if not re.fullmatch(r"[A-Z0-9]{10}", team):
    raise ValueError("Invalid signing team")
if not re.fullmatch(r"[0-9a-fA-F-]{36}", uuid):
    raise ValueError("Invalid provisioning profile UUID")
if not app_id.startswith(prefix + "."):
    raise ValueError("The profile does not identify an application bundle")
bundle = app_id[len(prefix) + 1:]
if not re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", bundle):
    raise ValueError("Use a provisioning profile for an explicit bundle identifier")
if profile["ExpirationDate"] <= datetime.datetime.utcnow():
    raise ValueError("Provisioning profile has expired")
if not profile.get("ProvisionedDevices") or profile.get("ProvisionsAllDevices"):
    raise ValueError("Use an iOS development or ad hoc profile listing your iPhone")
if entitlements.get("get-task-allow"):
    method, certificate = "debugging", "Apple Development"
else:
    method, certificate = "release-testing", "Apple Distribution"

options = {
    "method": method,
    "signingStyle": "manual",
    "signingCertificate": certificate,
    "teamID": team,
    "provisioningProfiles": {bundle: uuid},
    "destination": "export",
}
with (work_path / "export-options.plist").open("wb") as stream:
    plistlib.dump(options, stream)
(work_path / "signing-settings").write_text("\n".join((team, bundle, uuid, certificate)) + "\n")
PY

    {
        IFS= read -r team
        IFS= read -r bundle
        IFS= read -r profile_uuid
        IFS= read -r certificate
    } < "$work/signing-settings"

    keychain="$work/build.keychain-db"
    local keychain_password
    keychain_password=$(openssl rand -hex 32)
    security create-keychain -p "$keychain_password" "$keychain"
    security set-keychain-settings -lut 21600 "$keychain"
    security unlock-keychain -p "$keychain_password" "$keychain"
    security list-keychains -d user -s "$keychain"
    security import "$work/signing/signing.p12" -k "$keychain" -P "$p12_password" -T /usr/bin/codesign
    unset p12_password
    security set-key-partition-list -S apple-tool:,apple: -s -k "$keychain_password" "$keychain"
    mkdir -p "$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles"
    profile_path="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles/$profile_uuid.mobileprovision"
    cp "$work/signing/profile.mobileprovision" "$profile_path"
}

build() {
    local mode="$BUILD_TYPE"
    if [[ "$mode" != "compile" && "$mode" != "test" && "$mode" != "ipa" ]]; then
        printf '%s\n' 'Unknown build type'
        return 1
    fi
    if [[ -z "${NBPROBE_SOURCE_KEY:-}" ]]; then
        printf '%s\n' 'Missing NBPROBE_SOURCE_KEY'
        return 1
    fi
    if [[ "$mode" == ipa ]]; then
        if [[ ! -f signing.tar.age || -z "${NBPROBE_P12_PASSWORD:-}" ]]; then
            printf '%s\n' 'IPA build needs signing.tar.age and NBPROBE_P12_PASSWORD.'
            return 1
        fi
        p12_password="$NBPROBE_P12_PASSWORD"
    fi
    printf '%s\n' "$NBPROBE_SOURCE_KEY" > "$work/source-identity"
    unset NBPROBE_SOURCE_KEY NBPROBE_P12_PASSWORD

    age -d -i "$work/source-identity" -o "$work/source.tar" source.tar.age
    mkdir "$work/source"
    tar -xf "$work/source.tar" -C "$work/source"
    rm -f "$work/source.tar"
    local project="$work/source/NBProbe-iOS/NBProbe.xcodeproj"
    local derived="$work/derived"
    xcodebuild -version

    if [[ "$mode" == test ]]; then
        rm -f "$work/source-identity"
        local simulator
        simulator=$(xcrun simctl list devices available -j | python3 -c '
import json, sys
runtimes = json.load(sys.stdin)["devices"]
def version(runtime):
    return tuple(map(int, runtime.split(".iOS-")[-1].split("-")))
for runtime in sorted((r for r in runtimes if ".iOS-" in r), key=version, reverse=True):
    for device in runtimes[runtime]:
        if device["name"].startswith("iPhone") and device.get("isAvailable"):
            print(device["udid"])
            sys.exit(0)
sys.exit("No available iPhone simulator runtime")
')
        xcodebuild -project "$project" -scheme NBProbe -configuration Debug \
            -destination "platform=iOS Simulator,id=$simulator" -derivedDataPath "$derived" \
            -parallel-testing-enabled NO -test-timeouts-enabled YES -maximum-test-execution-time-allowance 90 test
        return
    fi

    if [[ "$mode" == compile ]]; then
        rm -f "$work/source-identity"
        xcodebuild -project "$project" -scheme NBProbe -configuration Release \
            -destination 'generic/platform=iOS' -derivedDataPath "$derived" \
            CODE_SIGNING_ALLOWED=NO build
        ditto -c -k --keepParent "$derived/Build/Products/Release-iphoneos/NBProbe.app" "$work/NBProbe-unsigned-app.zip"
        age -R ipa-recipient.txt -o "$work/NBProbe-unsigned-app.zip.age" "$work/NBProbe-unsigned-app.zip"
        mv "$work/NBProbe-unsigned-app.zip.age" "$output/"
        return
    fi

    configure_signing
    rm -f "$work/source-identity"
    xcodebuild -project "$project" -scheme NBProbe -configuration Release \
        -destination 'generic/platform=iOS' -derivedDataPath "$derived" \
        -archivePath "$work/NBProbe.xcarchive" \
        CODE_SIGN_STYLE=Manual "DEVELOPMENT_TEAM=$team" "PRODUCT_BUNDLE_IDENTIFIER=$bundle" \
        "CODE_SIGN_IDENTITY=$certificate" "PROVISIONING_PROFILE_SPECIFIER=$profile_uuid" archive
    xcodebuild -exportArchive -archivePath "$work/NBProbe.xcarchive" \
        -exportPath "$work/export" -exportOptionsPlist "$work/export-options.plist"
    shopt -s nullglob
    local files=("$work/export/"*.ipa)
    if (( ${#files[@]} != 1 )); then
        printf '%s\n' 'Expected exactly one exported IPA.'
        return 1
    fi
    age -R ipa-recipient.txt -o "$work/NBProbe.ipa.age" "${files[0]}"
    mv "$work/NBProbe.ipa.age" "$output/"
}

build > "$diagnostics" 2>&1
printf '%s\n' 'Build succeeded. The result was encrypted.'
