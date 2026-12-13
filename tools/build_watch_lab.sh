#!/bin/zsh
set -eu
cd "${0:A:h}/.."
[[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_REPOSITORY:-}" == naghuale/GOST2GO ]] || exit 2
app=build/Watch.app
mkdir -p $app/Contents/{MacOS,Resources} build/watch
cp Info.plist $app/Contents/
plutil -replace CFBundleIdentifier -string local.gost2go.watchlab $app/Contents/Info.plist
cp -R Sources/*.{lproj,py} $app/Contents/Resources/
cp Sources/*.swift build/watch/
sed '/^@main/,$d' Sources/main.swift >build/watch/main.swift
sed -i '' 's/FileManager.default.homeDirectoryForCurrentUser/URL(fileURLWithPath:ProcessInfo.processInfo.environment["HOME"]!)/g' build/watch/Controls.swift
for script in $app/Contents/Resources/{profile_probe,telemetry}.py; do
    sed -i '' -e 's|https://api.ipify.org|https://127.0.0.1:24443|g' -e "s|'/usr/bin/curl', '-q',|'/usr/bin/curl', '-q', '--cacert', str(engine.ROOT/'ca.crt'),|" "$script"
    grep -q '24443' "$script"
    grep -q 'cacert' "$script"
    if grep -q 'ipify' "$script"; then exit 3; fi
done
if [[ "${INTEGRATED:-}" == true ]]; then /usr/bin/python3 -IB tests/adapt_guard.py; fi
xcrun swiftc -j 4 -parse-as-library -swift-version 5 -target arm64-apple-macos14.0 build/watch/*.swift tests/RecoveryWatch.swift -o $app/Contents/MacOS/GOST2GO
codesign --force --sign - "$app"
