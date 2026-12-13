import SwiftUI
import Combine

private struct ProbeResult: Decodable {
    let session: String
    let ip, failure: String?
    let ms: Int?
    let tlsMS: Int?
    let viaChain: Bool?
}

@MainActor final class Telemetry: ObservableObject {
    @Published private(set) var rates = Rates()
    @Published private(set) var result = "HTTPS —"
    @Published private(set) var externalIP: String?
    @Published private(set) var probeFailure: String?
    @Published private(set) var tlsMS: Int?
    @Published private(set) var checking = false

    typealias Fetch = (ControlModel, String?) async -> Data?
    private let fetch: Fetch
    private var generation = UUID()
    private var probeID: UUID?

    init(fetch: @escaping Fetch = Telemetry.runHelper) {
        self.fetch = fetch
    }

    nonisolated static func runHelper(_ model: ControlModel, session: String?) async -> Data? {
        guard let script = Bundle.main.path(forResource: "telemetry", ofType: "py") else { return nil }
        return await Task.detached(priority: .utility) {
            let args = ["-I", "-B", script] + (session.map { ["probe", $0] } ?? [])
            guard let output = try? model.invoke("/usr/bin/python3", args) else { return nil }
            return Data(output.utf8)
        }.value
    }

    private func invalidateProbe() {
        probeID = nil
        checking = false
        probeFailure = nil
        tlsMS = nil
        externalIP = nil
        result = "HTTPS —"
    }

    func stop() {
        generation = UUID()
        rates = Rates()
        invalidateProbe()
    }

    func poll(_ model: ControlModel, enabled: Bool) async {
        guard !Task.isCancelled else { return }
        stop()
        let id = generation
        defer { if generation == id { stop() } }
        while enabled && !Task.isCancelled && generation == id {
            let data = await fetch(model, nil)
            guard !Task.isCancelled, generation == id else { return }
            let sample = data.flatMap { try? JSONDecoder().decode(Reading.self, from: $0) }
            if sample?.session != rates.last?.session { invalidateProbe() }
            rates.record(sample)
            try? await Task.sleep(nanoseconds: 2_000_000_000)
        }
    }

    func check(_ model: ControlModel) async {
        guard !checking, !model.busy, let sample = rates.last, sample.canProbe else { return }
        let id = UUID()
        invalidateProbe()
        probeID = id
        checking = true
        let data = await fetch(model, sample.session)
        guard probeID == id else { return }
        invalidateProbe()
        guard !Task.isCancelled, sample.session == rates.last?.session else { return }
        guard let data, let answer = try? JSONDecoder().decode(ProbeResult.self, from: data),
              answer.session == sample.session, answer.viaChain == sample.viaChain else {
            result = "HTTPS unavailable"
            return
        }
        guard answer.failure == nil, let ms = answer.ms, let ip = answer.ip else {
            switch answer.failure {
            case "tls": probeFailure = "TLS error"
            case "http": probeFailure = "HTTP error"
            case "timeout": probeFailure = "Timeout"
            default: probeFailure = "Connection failed"
            }
            result = "HTTPS unavailable"
            return
        }
        result = "HTTPS \(ms) ms"
        tlsMS = answer.tlsMS
        externalIP = ip
    }

    var intensity: Double {
        guard let speed = rates.current else { return 0 }
        return min(1, log1p(speed.rx + speed.tx) / log(10_000_001))
    }

    private func format(_ bytes: Double) -> String {
        if bytes < 1024 { return String(format: "%.0f B", bytes) }
        if bytes < 1048576 { return String(format: "%.1f KiB", bytes / 1024) }
        return String(format: "%.2f MiB", bytes / 1048576)
    }

    var speed: String {
        guard let s = rates.current else { return "↓ —   ↑ —" }
        return "↓ \(format(s.rx))/s   ↑ \(format(s.tx))/s"
    }

    var totals: String {
        guard let s = rates.last else { return "Xray SOCKS · Stats unavailable" }
        return "Xray SOCKS · RX \(format(Double(s.rx))) · TX \(format(Double(s.tx)))"
    }
}

struct RateHistory: View {
    @ObservedObject var meter: Telemetry
    var body: some View {
        let samples = meter.rates.history
        HStack {
            VStack(alignment: .leading) {
                if meter.rates.last == nil { Text("Xray SOCKS · Stats unavailable") }
                else { Text(meter.totals) }
                Text(meter.speed)
            }.font(.caption.monospaced())
            Canvas { ctx, size in
                let peak = max(1, samples.reduce(0.0) { max($0, $1.rx, $1.tx) })
                let step = size.width / 60
                for tick in 0...4 {
                    let x = size.width * Double(tick) / 4
                    ctx.fill(Path(CGRect(x: x, y: 0, width: 1, height: size.height)),
                             with: .color(.white.opacity(0.08)))
                }
                ctx.fill(Path(CGRect(x: 0, y: size.height - 1, width: size.width, height: 1)),
                         with: .color(.white.opacity(0.16)))
                for (i, point) in samples.enumerated() {
                    let x = size.width - step * Double(samples.count - i)
                    for (offset, value, color) in [(0.0, point.rx, Color.cyan), (0.5, point.tx, Color.mint)] {
                        let h = size.height * value / peak
                        ctx.fill(Path(CGRect(x: x + offset * step, y: size.height - h,
                                             width: step / 2, height: h)), with: .color(color))
                    }
                }
            }.frame(height: 34)
            Text("↓ RX").foregroundStyle(.cyan)
            Text("↑ TX").foregroundStyle(.mint)
        }.help("Last 60 speed samples · shared relative scale")
    }
}
