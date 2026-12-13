#!/bin/zsh
set -eu
cd "${0:A:h}/.."
d=build/Preview73.app/Contents
mkdir -p $d/MacOS $d/Resources build/cache build/preview73
cp Info.plist $d/
plutil -replace CFBundleIdentifier -string local.gost2go.recovery-preview $d/Info.plist
cp -R Sources/*.lproj $d/Resources/
cp Sources/*.swift build/preview73/
sed '/^@main/,$d' Sources/main.swift >build/preview73/main.swift
sed -i '' 's|let home = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/GOST2GO")|let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)|' build/preview73/Controls.swift
sed -i '' 's/func refresh() {/func refresh() { return;/' build/preview73/SystemProxy.swift
xcrun swiftc -j 5 -parse-as-library -swift-version 5 -target arm64-apple-macos14.0 -module-cache-path build/cache build/preview73/*.swift tests/DesktopPreview.swift -o $d/MacOS/GOST2GO
codesign --force --sign - build/Preview73.app
