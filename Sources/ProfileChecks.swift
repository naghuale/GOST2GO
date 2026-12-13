import Foundation
import SwiftUI

enum GroupMode: String {
    case urlTest = "URL Test"
    case fallback = "Fallback"
}

struct ProfileMeasurement: Decodable {
    let ms: Int?
    let ip: String?
    let error: String?

    static func failed(_ code: String) -> Self { Self(ms: nil, ip: nil, error: code) }
    var passed: Bool { error == nil && ms != nil && ip != nil }
    var label: String {
        if passed, let ms { return "\(ms) ms" }
        switch error {
        case "core": return "Verify pinned Xray"
        case "profile": return "Unsupported profile"
        case "access": return "Profile unavailable"
        case "listener": return "Listener failed"
        case "timeout": return "Timeout"
        case "http": return "HTTP error"
        case "tls": return "TLS error"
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

    func runGroup(_ names:[String], mode:GroupMode, home:URL, measure:Measure? = nil, completion:@escaping (String?) -> Void) {
        guard !running, !names.isEmpty else { return }
        queue = names
        protected = []
        results.removeAll()
        run(home:home, mode:mode, measure:measure, completion:completion)
    }

    func start(home: URL, measure: Measure? = nil) {
        run(home:home, mode:nil, measure:measure, completion:nil)
    }

    private func run(home: URL, mode:GroupMode?, measure:Measure?, completion:((String?) -> Void)?) {
        guard !running, let first = queue.first else { return }
        winner = nil
        let names = queue
        let vault = protected
        queue = []
        current = first
        progress = "1 / \(names.count)"
        stopping = false
        for key in names { results[key] = nil }
        task = Task {
            var completed = 0, successes = 0, best = Int.max
            var candidate: String?
            for name in names {
                guard !Task.isCancelled else { break }
                current = name
                progress = "\(completed + 1) / \(names.count)"
                let proc = Process()
                process = proc
                let result: ProfileMeasurement
                if let measure {
                    result = await measure(name, vault.contains(name), proc)
                } else {
                    result = await Self.check(home: home, name: name, protected: vault.contains(name), process: proc)
                }
                process = nil
                guard !Task.isCancelled else { break }
                results[name] = result
                completed += 1
                if result.passed, let ms = result.ms, ms >= 0 {
                    successes += 1
                    if ms < best { best = ms; candidate = name }
                    if mode == .fallback { break }
                }
            }
            progress = Task.isCancelled ? "Cancelled · \(completed)/\(names.count)" : "\(successes)/\(completed) passed"
            current = nil
            stopping = false
            task = nil
            if !Task.isCancelled, mode != nil {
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

    nonisolated static func check(home: URL, name: String, protected: Bool, process: Process, guarded: Bool = false) async -> ProfileMeasurement {
        guard let script = Bundle.main.path(forResource: "profile_probe", ofType: "py") else { return .failed("local") }
        let worker = Task.detached(priority: .utility) { () -> ProfileMeasurement in
            guard !Task.isCancelled,
                  let data = try? ProfileVault(home: home).exportData(name, protected: protected)
            else { return .failed("access") }
            let input = Pipe(), output = Pipe()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
            process.arguments = ["-I", "-B", script] + (guarded ? ["guarded"] : [])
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
                try input.fileHandleForWriting.write(contentsOf: data)
                try input.fileHandleForWriting.close()
                let bytes = output.fileHandleForReading.readDataToEndOfFile()
                return try JSONDecoder().decode(ProfileMeasurement.self, from: bytes)
            } catch {
                try? input.fileHandleForWriting.close()
                return .failed("local")
            }
        }
        return await withTaskCancellationHandler(operation: { await worker.value }, onCancel: { worker.cancel() })
    }
}
