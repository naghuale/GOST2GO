import Foundation
import CryptoKit

struct SpeedSample: Codable {
    let date: Date
    let mbps: Double?
    let ms: Int?
    let failure: String?
    var upload: Double? = nil
    var uploadFailed: Bool? = nil
    var jitter: Double? = nil
    var udpSent: Int? = nil
    var udpReceived: Int? = nil
    var loss: Double? {
        guard let sent = udpSent, let received = udpReceived,
              sent > 0, received > 0, received <= sent else { return nil }
        return 100 * Double(sent-received)/Double(sent)
    }
    var valid: Bool {
        guard let mbps, let ms else { return false }
        return failure == nil && mbps.isFinite && mbps > 0 && ms >= 0
    }
}

struct SpeedSummary {
    let attempts: Int
    let successes: Int
    let availability: Double
    let score: Double?

    static func shouldSwitch(current:Double, alternative:Double) -> Bool {
        current < alternative * 0.9
    }

    init(_ samples: [SpeedSample], now: Date = Date()) {
        let recent = samples.filter { (0...604800).contains(now.timeIntervalSince($0.date)) }.prefix(10)
        attempts = recent.count
        let rates = recent.filter(\.valid).compactMap(\.mbps)
        successes = rates.count
        availability = Double(successes) / Double(max(1, attempts))
        guard let last = recent.first, last.valid, let rate = last.mbps, let ms = last.ms else {
            score = nil
            return
        }
        let mean = rates.reduce(0,+) / Double(rates.count)
        let deviation = sqrt(rates.reduce(0) { $0 + pow($1 - mean, 2) } / Double(rates.count))
        let consistency = mean / (mean + deviation)
        let download = rate / (rate + 25)
        let upstream = last.upload.map { $0 / ($0 + 10) } ?? (last.uploadFailed == true ? 0 : download)
        let latency = 400 / (400 + Double(ms))
        let variation = last.jitter.map { 30 / (30 + $0) } ?? 1
        let delivery = 1 - (last.loss ?? 0) / 100
        let throughput = 0.35 * download + 0.15 * upstream
        score = 100 * availability * delivery * (throughput + 0.3 * latency + 0.2 * consistency * variation)
    }
}

struct SpeedHistory {
    private let defaults: UserDefaults
    private let storage = "speed.history.v1"
    private var data: [String:[SpeedSample]]
    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        data = (try? JSONDecoder().decode([String:[SpeedSample]].self, from: defaults.data(forKey:storage) ?? Data())) ?? [:]
    }

    static func key(home: URL, name: String, protected: Bool) -> String {
        let url = home.appendingPathComponent("profiles").appendingPathComponent(name + (protected ? ".vault" : ".json"))
        let attrs = try? FileManager.default.attributesOfItem(atPath:url.path)
        let modified = (attrs?[.modificationDate] as? Date)?.timeIntervalSince1970 ?? 0
        let inode = (attrs?[.systemFileNumber] as? NSNumber)?.uint64Value ?? 0
        return Data(SHA256.hash(data:Data("\(url.path)|\(modified)|\(inode)".utf8))).base64EncodedString()
    }

    subscript(key:String) -> [SpeedSample] { data[key] ?? [] }

    mutating func record(_ sample:SpeedSample, for key:String) {
        guard sample.valid || ["timeout","connection","http","tls","download"].contains(sample.failure ?? "") else { return }
        data[key] = Array(([sample] + self[key]).prefix(30))
        if data.count > 256, let oldest = data.min(by: {
            ($0.value.first?.date ?? .distantPast) < ($1.value.first?.date ?? .distantPast)
        })?.key { data[oldest] = nil }
        save()
    }

    mutating func clear(_ key:String) {
        data[key] = nil
        save()
    }
    private func save() {
        if let bytes = try? JSONEncoder().encode(data) { defaults.set(bytes,forKey:storage) }
    }
}
