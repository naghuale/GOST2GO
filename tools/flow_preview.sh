#!/bin/zsh
set -eu
cd "${0:A:h}/.."
d=build/FlowPreview.app/Contents
mkdir -p $d/MacOS $d/Resources build/cache build/flowpreview
cp Info.plist $d/
plutil -replace CFBundleIdentifier -string local.gost2go.flow-preview $d/Info.plist
cp -R Sources/*.lproj $d/Resources/
cp Sources/*.swift build/flowpreview/
sed '/^@main/,$d' Sources/main.swift >build/flowpreview/main.swift
sed -i '' 's|let home = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/GOST2GO")|let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)|' build/flowpreview/Controls.swift
sed -i '' 's/func refresh() {/func refresh() { return;/' build/flowpreview/SystemProxy.swift
sed -i '' -e 's/private struct TrafficPulse/struct TrafficPulse/' -e 's/let frame = meter.motion.frame/let _ = FlowPreview.tick(); let frame = meter.motion.frame/' -e 's/\.onAppear { data.refresh(controls); controls.command() }/.onAppear { }/' -e 's/if activity == .active { data.refresh(controls) }/if false { data.refresh(controls) }/' build/flowpreview/Live.swift
for name in Overview Orbital ServiceGraph LiveRouteMap DiagnosticInstruments; do
    sed -i '' -E '/TimelineView.*(timeline|tick|frame) in$/a\
                let _ = FlowPreview.tick()
' build/flowpreview/$name.swift
done
sed -i '' 's/default: model.command()/default: break/' build/flowpreview/Orbital.swift
sed -i '' 's/\.onAppear { model.command() }/.onAppear { }/' build/flowpreview/Overview.swift
sed -i '' 's/private struct RouteBeam/struct RouteBeam/' build/flowpreview/LiveRouteMap.swift
xcrun swiftc -j 5 -parse-as-library -swift-version 5 -target arm64-apple-macos14.0 -module-cache-path build/cache build/flowpreview/*.swift tests/FlowPreview.swift -o $d/MacOS/GOST2GO
codesign --force --sign - build/FlowPreview.app
