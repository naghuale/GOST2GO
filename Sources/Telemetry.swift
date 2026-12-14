import SwiftUI
import Combine

private struct ProbeResult: Decodable {
    let session: String
    let ip, failure: String?
    let ms: Int?
    let tlsMS: Int?
    let localTCPMS, readyMS, firstByteMS: Double?
    let viaChain: Bool?
}

extension ControlModel {
    // A guarded switch changes the engine PID, but keeps the same observation task.
    var telemetryKey: String {
        if let plan = fallback, plan.smart, engines["xray"]?.active == true {
            return "smart/" + plan.id.uuidString
        }
        return connection.generation.uuidString
    }
}

@MainActor final class Telemetry: ObservableObject {
    @Published private(set) var rates = Rates()
    @Published private(set) var result = "HTTPS —"
    @Published private(set) var externalIP: String?
    @Published private(set) var probeFailure: String?
    @Published private(set) var tlsMS: Int?
    private(set) var timingHistory: [[Double?]] = []
    @Published private(set) var milestones: [Double]?
    @Published private(set) var checking = false

    @Published private(set) var motion = FlowMotion()
    @Published private(set) var fading = false
    private var fadeTask: Task<Void,Never>?

    private func retarget() {
        guard motion.target != intensity else { return }
        fadeTask?.cancel()
        motion.set(intensity, at:Date.timeIntervalSinceReferenceDate)
        fading = intensity == 0
        if fading {
            let duration = motion.duration
            fadeTask = Task { [weak self] in
                do { try await Task.sleep(for:.seconds(duration)) } catch { return }
                if !Task.isCancelled { self?.fading = false }
            }
        }
    }

    typealias Fetch = (ControlModel, String?) async -> Data?
    private let fetch: Fetch
    private var generation = UUID()
    @Published private(set) var flow: FlowState = .waiting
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
        milestones = nil
        externalIP = nil
        result = "HTTPS —"
    }

    func stop(keepHistory: Bool = false) {
        generation = UUID()
        timingHistory.removeAll()
        if keepHistory { rates.interrupt() } else { rates = Rates() }
        flow = .waiting
        fadeTask?.cancel()
        fading = false
        motion = FlowMotion()
        invalidateProbe()
    }

    func poll(_ model: ControlModel, enabled: Bool) async {
        guard !Task.isCancelled else { return }
        stop(keepHistory:enabled || model.fallback != nil)
        let id = generation
        defer { if generation == id { stop(keepHistory:true) } }
        let clock = ContinuousClock()
        var burstEnd = clock.now
        var previousGeneration = model.connection.generation
        while enabled && !Task.isCancelled && generation == id {
            let started = clock.now
            let watchdog = Task { [weak self] in
                do { try await Task.sleep(for:.seconds(4)) } catch { return }
                guard let self, !Task.isCancelled, self.generation == id else { return }
                self.flow = .stale
                self.retarget()
            }
            let data = await fetch(model, nil)
            watchdog.cancel()
            guard !Task.isCancelled, generation == id else { return }
            let sample = data.flatMap { try? JSONDecoder().decode(Reading.self, from: $0) }
            if sample?.session != rates.last?.session { timingHistory.removeAll(); invalidateProbe() }
            let smart = model.fallback?.smart == true
            let changing = smart && (model.connection.phase == .reconnecting || !model.smartProgress.isEmpty)
            if smart && (changing || previousGeneration != model.connection.generation ||
                         (sample != nil && sample?.session != rates.last?.session)) {
                burstEnd = clock.now.advanced(by:.seconds(2))
            }
            previousGeneration = model.connection.generation
            rates.record(sample)
            let state: FlowState
            if sample == nil { state = changing ? .waiting : .failed }
            else if let speed = rates.current { state = speed.rx + speed.tx > 0 ? .active : .idle }
            else { state = .waiting }
            if state != flow { flow = state }
            retarget()
            // Never overlap subprocesses or replay missed ticks after wake.
            let fast = smart && (changing || clock.now < burstEnd)
            // The first sample of a new PID only establishes a baseline.
            // Shorten the two serial waits around handover, including a missed
            // sample while the old StatsService socket is closing.
            let transition = smart && (model.connection.phase == .reconnecting ||
                (fast && (sample == nil || rates.current == nil)))
            let cadence: Duration = transition ? .milliseconds(180) : fast ? .milliseconds(350) : smart ? .milliseconds(800) : .seconds(2)
            let rest: Duration = transition ? .milliseconds(30) : fast ? .milliseconds(80) : .milliseconds(150)
            try? await clock.sleep(until:max(started.advanced(by:cadence),clock.now.advanced(by:rest)))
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
        if let tcp = answer.localTCPMS, let ready = answer.readyMS, let first = answer.firstByteMS,
           tcp >= 0, tcp <= ready, ready <= first {
            timingHistory = Array(timingHistory.suffix(15)) + [[tcp,ready,first]]
            milestones = [tcp,ready,first]
        }
        externalIP = ip
    }

    var intensity: Double {
        guard flow == .active, let speed = rates.current else { return 0 }
        return min(1, log1p(speed.rx + speed.tx) / log(10_000_001))
    }

    private func format(_ bytes: Double) -> String {
        if bytes < 1024 { return String(format: "%.0f B", bytes) }
        if bytes < 1048576 { return String(format: "%.1f KiB", bytes / 1024) }
        return String(format: "%.2f MiB", bytes / 1048576)
    }

    func rate(rx: Bool) -> String {
        guard flow != .stale, let s = rates.current else { return "—" }
        return format(rx ? s.rx : s.tx) + "/s"
    }

    var speed: String { "↓ \(rate(rx:true))   ↑ \(rate(rx:false))" }

    var totals: String {
        guard let s = rates.last else { return "Xray SOCKS · Stats unavailable" }
        return uiText("Xray SOCKS · Session total") + " · RX \(format(Double(s.rx))) · TX \(format(Double(s.tx)))"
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
            SignalScope(samples:samples).frame(height:34)
            Text("↓ RX").foregroundStyle(.cyan)
            Text("↑ TX").foregroundStyle(.mint)
        }.help("Last 2 minutes · minimum scale 1 KiB/s · includes local SOCKS checks")
    }
}

struct RateValue: View {
    @ObservedObject var meter: Telemetry
    let rx: Bool
    var body: some View {
        HStack(spacing:5) {
            Text(verbatim:rx ? "↓ RX" : "↑ TX").foregroundStyle(rx ? NexusTheme.accent : NexusTheme.signal)
            Text(verbatim:meter.rate(rx:rx)).monospacedDigit().frame(minWidth:86,alignment:.trailing)
        }.font(NexusTheme.metric).fixedSize()
    }
}

struct FlowBadge: View {
    @ObservedObject var meter: Telemetry
    @Environment(\.scenePhase) private var scene
    @Environment(\.accessibilityReduceMotion) private var reduced
    var body: some View {
        let state = meter.flow
        let paused = reduced || scene != .active
        let title = state == .active && paused ? (reduced ? "Motion reduced" : "Window inactive") : state.rawValue
        CyberBadge(title, paused && state == .active ? .paused : state.tone)
            .help(uiText("RX/TX samples every 2 s. Log pause only affects the event list."))
    }
}

enum FlowState: String {
    case waiting = "Sampling…", failed = "No samples", stale = "Samples delayed"
    case idle = "Idle · 0 B/s", active = "Flow active"
    var tone: CyberState {
        switch self {
        case .failed, .stale: return .warning
        case .waiting: return .pending
        case .idle: return .inactive
        case .active: return .running
        }
    }
}
