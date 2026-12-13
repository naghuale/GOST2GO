import Foundation
import SwiftUI

enum GroupMode: String {
    case urlTest = "URL Test"
    case smart = "Smart"
    case fallback = "Fallback"
}

struct ProfileMeasurement: Decodable {
    let ms: Int?
    let ip: String?
    let error: String?
    var mbps: Double? = nil

    var upload: Double? = nil
    var uploadFailed: Bool? = nil
    var jitter: Double? = nil
    var udpSent: Int? = nil
    var udpReceived: Int? = nil

    var sample: SpeedSample {
        SpeedSample(date:Date(),mbps:mbps,ms:ms,failure:error,upload:upload,
                    uploadFailed:uploadFailed,jitter:jitter,udpSent:udpSent,udpReceived:udpReceived)
    }

    static func failed(_ code: String) -> Self { Self(ms: nil, ip: nil, error: code) }
    var passed: Bool { error == nil && ms != nil && (ip != nil || (mbps ?? 0) > 0) }
    var label: String {
        if passed, let mbps { return String(format:"%.1f Mbps",mbps) }
        if passed, let ms { return "\(ms) ms" }
        switch error {
        case "core": return "Verify pinned Xray"
        case "profile": return "Unsupported profile"
        case "access": return "Profile unavailable"
        case "listener": return "Listener failed"
        case "timeout": return "Timeout"
        case "http": return "HTTP error"
        case "tls": return "TLS error"
        case "download": return "Incomplete download"
        case "response": return "Invalid IP response"
        case "connection": return "Request failed"
        default: return "Local check failed"
        }
    }
}

@MainActor final class ProfileChecks: ObservableObject {
    typealias Measure = (String, Bool, Process) async -> ProfileMeasurement
    @Published private(set) var results: [String: ProfileMeasurement] = [:]
    @Published private(set) var current: String?
    @Published private(set) var progress = ""
    @Published private(set) var stopping = false
    @Published var prompt = false
    private var queue: [String] = []
    private var protected = Set<String>()
    private var task: Task<Void, Never>?
    private var process: Process?
    var running: Bool { current != nil }
    var title: String { queue.count == 1 ? "Test " + (queue.first ?? "") + "?" : "Test \(queue.count) profiles?" }
    var notice: String {
        let count = queue.filter { protected.contains($0) }.count
        let vault = count > 0 ? " Keychain access required for \(count)." : ""
        return "One HTTPS request to api.ipify.org per profile. The service sees each exit IP. Tests bypass routing rules and do not activate profiles." + vault
    }

    func prepare(_ names: [String], protected: Set<String>) {
        guard !running, !names.isEmpty else { return }
        queue = names
        self.protected = protected
        prompt = true
    }

    @Published private(set) var winner: String?

    @Published var showSpeed = false
    @Published var history = SpeedHistory()

    func speedTest(_ name:String, protected:Bool, home:URL) {
        guard !running, !name.isEmpty else { return }
        queue = [name]
        self.protected = protected ? [name] : []
        run(home:home, mode:nil, speed:true, measure:nil, completion:nil)
    }

    func runGroup(_ names:[String], mode:GroupMode, home:URL, incumbent:String? = nil, measure:Measure? = nil, completion:@escaping (String?) -> Void) {
        guard !running, !names.isEmpty else { return }
        queue = names
        protected = []
        results.removeAll()
        run(home:home, mode:mode, incumbent:incumbent, measure:measure, completion:completion)
    }

    func start(home: URL, measure: Measure? = nil) {
        run(home:home, mode:nil, measure:measure, completion:nil)
    }

    private func run(home: URL, mode:GroupMode?, incumbent:String? = nil, speed:Bool = false, measure:Measure?, completion:((String?) -> Void)?) {
        guard !running, let first = queue.first else { return }
        winner = nil
        let measuring = speed || mode == .smart
        let names = queue
        let vault = protected
        queue = []
        current = first
        progress = "1 / \(names.count)"
        stopping = false
        for key in names { results[key] = nil }
        task = Task {
            var completed = 0, successes = 0, best = Int.max
            var bestScore = -1.0
            var currentScore: Double?
            var revisions = [String:String]()
            var candidate: String?
            for name in names {
                guard !Task.isCancelled else { break }
                current = name
                progress = "\(completed + 1) / \(names.count)"
                let key = measuring ? SpeedHistory.key(home:home,name:name,protected:vault.contains(name)) : ""
                let proc = Process()
                process = proc
                let result: ProfileMeasurement
                if let measure {
                    result = await measure(name, vault.contains(name), proc)
                } else {
                    result = await Self.check(home: home, name: name, protected: vault.contains(name), process: proc, speed:measuring)
                }
                process = nil
                guard !Task.isCancelled else { break }
                if measuring {
                    guard key == SpeedHistory.key(home:home,name:name,protected:vault.contains(name)) else {
                        results[name] = .failed("access")
                        completed += 1
                        continue
                    }
                    revisions[name] = key
                    let sample = result.sample
                    history.record(sample,for:key)
                    if sample.valid, let score = SpeedSummary(history[key]).score {
                        if name == incumbent { currentScore = score }
                        if score > bestScore {
                            candidate = name
                            bestScore = score
                        }
                    }
                }
                results[name] = result
                completed += 1
                if result.passed, let ms = result.ms, ms >= 0 {
                    successes += 1
                    if !measuring && ms < best { best = ms; candidate = name }
                    if mode == .fallback { break }
                }
            }
            progress = Task.isCancelled ? "Cancelled · \(completed)/\(names.count)" : "\(successes)/\(completed) passed"
            current = nil
            stopping = false
            task = nil
            if !Task.isCancelled, mode != nil {
                // Avoid interrupting a live session for small fluctuations.
                if mode == .smart, let currentScore, !SpeedSummary.shouldSwitch(current:currentScore,alternative:bestScore) {
                    candidate = incumbent
                }
                if mode == .smart, let name = candidate,
                   revisions[name] != SpeedHistory.key(home:home,name:name,protected:false) { candidate = nil }
                winner = candidate
                completion?(candidate)
            }
        }
    }

    func cancel() {
        guard running else { return }
        stopping = true
        task?.cancel()
        if let process, process.isRunning { process.terminate() }
    }

    func reset() {
        cancel()
        winner = nil
        results.removeAll()
        progress = ""
        prompt = false
        queue = []
    }

    func tint(_ name: String) -> Color {
        if current == name { return .orange }
        guard let result = results[name] else { return .cyan }
        return result.passed ? .mint : .red
    }

    nonisolated static func check(home: URL, name: String, protected: Bool, process: Process, guarded: Bool = false, speed: Bool = false, pair:[String] = []) async -> ProfileMeasurement {
        guard let script = Bundle.main.path(forResource: "profile_probe", ofType: "py") else { return .failed("local") }
        let worker = Task.detached(priority: .utility) { () -> ProfileMeasurement in
            guard !Task.isCancelled,
                  let data = try? ProfileVault(home: home).exportData(name, protected: protected)
            else { return .failed("access") }
            var payload = data
            if guarded && speed {
                guard pair.count == 2, let index = pair.firstIndex(of:name), !protected,
                      let peer = try? ProfileVault(home:home).exportData(pair[1-index],protected:false)
                else { return .failed("access") }
                let ordered = index == 0 ? [data,peer] : [peer,data]
                guard let encoded = try? JSONSerialization.data(withJSONObject:[
                    ordered[0].base64EncodedString(),ordered[1].base64EncodedString(),index] as [Any])
                else { return .failed("local") }
                payload = encoded
            }
            let input = Pipe(), output = Pipe()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
            process.arguments = ["-I", "-B", script] + (guarded ? [speed ? "guard-speed" : "guarded"] : speed ? ["speed"] : [])
            process.standardInput = input
            process.standardOutput = output
            process.standardError = FileHandle.nullDevice
            do {
                try Task.checkCancellation()
                try process.run()
                defer {
                    try? input.fileHandleForWriting.close()
                    if process.isRunning { process.terminate() }
                    process.waitUntilExit()
                }
                try Task.checkCancellation()
                try input.fileHandleForWriting.write(contentsOf: payload)
                try input.fileHandleForWriting.close()
                let bytes = output.fileHandleForReading.readDataToEndOfFile()
                return try JSONDecoder().decode(ProfileMeasurement.self, from: bytes)
            } catch {
                try? input.fileHandleForWriting.close()
                return .failed("local")
            }
        }
        return await withTaskCancellationHandler(operation: { await worker.value }, onCancel: { worker.cancel(); if process.isRunning { process.terminate() } })
    }
}
