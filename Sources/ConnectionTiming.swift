import SwiftUI

struct TimingStrip: View {
    let labels: [String]
    let values: [Double?]
    let caption: String
    var history: [[Double?]] = []
    @Environment(\.accessibilityReduceMotion) private var reduced

    var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 10) {
                ForEach(labels.indices, id: \.self) { i in
                    let value = values[i]
                    let points = history.map { $0[i] }
                    TelemetryTile(title:labels[i],
                                  symbol:["antenna.radiowaves.left.and.right","lock.shield","waveform.path.ecg"][i],
                                  value:value.map { String(format:$0 < 10 ? "%.2f" : "%.0f",$0) } ?? "—",
                                  unit:"ms",tone:i == 1 ? NexusTheme.signal : NexusTheme.accent,
                                  points:value == nil ? [] : points)
                }
            }.animation(reduced ? nil : NexusTheme.quick, value: values)
            Text(caption).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }
}

struct ProxyMilestones: View {
    @ObservedObject var meter: Telemetry
    @ObservedObject var controls: ControlModel
    var body: some View {
        let available = meter.rates.last?.canProbe == true
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label(uiText("HTTPS via Xray"), systemImage: "point.3.connected.trianglepath.dotted")
                    .font(.headline).foregroundStyle(NexusTheme.accent)
                Spacer()
                if meter.checking { ProgressView().controlSize(.small) }
                Button(uiText(meter.checking ? "Checking…" : "Check HTTPS · api.ipify.org")) {
                    Task { await meter.check(controls) }
                }.disabled(!available || meter.checking || controls.busy)
            }
            TimingStrip(labels: ["Local TCP", "TLS ready", "First byte"],
                        values: meter.milestones?.map { Optional($0) } ?? [nil,nil,nil],
                        caption: uiText("TCP to local SOCKS. TLS and first byte are timed from request start, including the proxy."), history:meter.timingHistory)
            if !available {
                Text(uiText("Requires a running Xray session with a verified proxy path.")).font(.caption).foregroundStyle(.secondary)
            } else if let failure = meter.probeFailure ?? (meter.result == "HTTPS unavailable" ? meter.result : nil) {
                Text(uiText(failure)).font(NexusTheme.metric).foregroundStyle(CyberState.failed.tone)
            }
        }.padding(16).nexusPanel()
    }
}
