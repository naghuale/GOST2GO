import SwiftUI
import Combine

final class ServiceHistory: ObservableObject {
    var corePIDs: [Int32] { traces.prefix(2).map { $0.last?.pid ?? 0 } }
    @Published var metric = 0
    @Published var traces = Array(repeating: ServiceTrend(), count: 3)
    @Published var host = [Double]()
    @Published var load = "—"
}

struct ServiceMonitor: View {
    @ObservedObject var controls: ControlModel
    let stats: Bool
    let probe: String
    @ObservedObject var history: ServiceHistory
    var compact = false
    @Environment(\.scenePhase) private var phase
    private let cyan = NexusTheme.accent

    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        let keys = ["xray", "sing-box"]
        let pins = keys.map { controls.engines[$0].flatMap { $0.active ? $0.pin : nil } }
        VStack(spacing: 10) {
            if !compact {
            HStack(spacing: 10) {
                card(0, "Xray", "bolt.fill", controls.engines["xray"])
                card(1, "sing-box", "network", controls.engines["sing-box"])
                card(2, "GOST2GO", "waveform.path.ecg", nil)
            }
            }
            HStack {
                Label(uiText("Load 1m") + "  " + history.load, systemImage: "cpu")
                Spacer()
                Text(uiText("TUN  ") + (controls.engines.isEmpty ? "—" : uiText(controls.tun ? "Loaded" : "Off")))
                Spacer()
                Text(uiText("Stats") + "  " + (stats ? uiText("Sampled") : "—"))
                Spacer()
                Text(uiText("utun  ") + uiText(probe))
            }.font(NexusTheme.metric).foregroundStyle(cyan).padding(.horizontal, 12).padding(.vertical, 8).nexusPanel()
        }
        .task(id: pins + [phase == .active ? "active" : "idle"]) {
            history.traces = Array(repeating: ServiceTrend(), count: 3)
            history.load = "—"
            history.host = []
            var old: HostTicks?
            guard phase == .active else { return }
            let home = controls.home
            while !Task.isCancelled {
                let previous = history.traces.map { $0.last }
                let (samples, average, ticks) = await Task.detached(priority: .utility) {
                    var avg = 0.0
                    let value = getloadavg(&avg, 1) == 1 ? String(format: "%.2f", avg) : "—"
                    let cores = keys.indices.map { i in
                        pins[i].flatMap { ServiceSample.core(keys[i], home: home, pin: $0, previous: previous[i]) }
                    }
                    return (cores + [ServiceSample.read(getpid())], value, HostTicks.read())
                }.value
                guard !Task.isCancelled else { return }
                if let old, let percent = ticks?.busy(since: old) {
                    history.host = Array((history.host + [percent]).suffix(30))
                } else { history.host = [] }
                old = ticks
                history.load = average
                for i in samples.indices { history.traces[i].record(samples[i]) }
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    private func card(_ index: Int, _ name: String, _ symbol: String, _ engine: EngineState?) -> some View {
        let trace = history.traces[index]
        let metric = history.metric
        let values = trace.metrics[metric]
        let sample = trace.last
        let live = sample != nil
        let color = live ? (index == 1 ? Color(red:0.15,green:0.9,blue:0.67) : cyan) : NexusTheme.muted
        let status = live ? "Running" : index == 2 ? "Sampling" : engine == nil ? "Unknown" : engine?.active == true ? "Unavailable" : "Stopped"
        let version = index == 2 ? NexusTheme.version : (engine?.pin ?? "")
        return VStack(alignment: .leading, spacing: 9) {
            HStack {
                CoreOrbit(icon:symbol,tint:color,live:live,cpu:trace.points.last)
                VStack(alignment: .leading, spacing: 4) {
                    Text(name).font(.system(size:15,weight:.semibold))
                    Text(uiText(status)).font(.system(size:12)).foregroundStyle(color)
                    Text(version.replacingOccurrences(of: "0.5.0-alpha.", with: "α")).font(.caption.monospaced()).foregroundStyle(.secondary)
                }
                Spacer(minLength:0)
            }
            HStack {
                Text(uiText("CPU ") + (trace.points.last.map { String(format: "%.1f%%", $0) } ?? "—"))
                Spacer()
                if metric == 2 {
                    Text(values.last.map { String(format:"≈ %.1f mW", $0) } ?? "mW —")
                } else {
                    Text(sample.map { String(format: "%.1f MiB", Double($0.rss)/1048576) } ?? "RSS —")
                }
            }.font(NexusTheme.metric)
            MetricWave(points:values,tint:color).frame(height:40)
                .overlay(alignment:.topLeading) {
                    Text(["CPU", "RSS", "≈ mW"][metric]).font(.caption2.monospaced())
                        .padding(2).background(NexusTheme.canvas.opacity(0.85)).foregroundStyle(color)
                }
            HStack {
                Text(sample.map { "PID \($0.pid) · \($0.threads) \(uiText("threads"))" } ?? "PID —")
                Spacer(minLength: 2)
                Text(sample.map {
                    let s = max(0, Int(Date().timeIntervalSince1970 - Double($0.start)/1e6))
                    return String(format: "%02d:%02d:%02d", s/3600, s/60%60, s%60)
                } ?? "—")
            }.font(.caption.monospaced()).foregroundStyle(.secondary)
        }.lineLimit(1).minimumScaleFactor(0.86).fixedSize(horizontal:false,vertical:true).padding(12).frame(maxWidth: .infinity)
            .background(RadialGradient(colors:[color.opacity(live ? 0.17 : 0),.clear],center:.topLeading,startRadius:5,endRadius:175)).nexusPanel().overlay(RoundedRectangle(cornerRadius: 12).stroke(color.opacity(0.45)))
            .help("CPU · 100% per core. Resident memory · MiB. History · last 30 intervals, independent scale. Uptime · hours, minutes, seconds.")
    }
}
