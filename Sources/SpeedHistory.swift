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

    enum Factor: Int, CaseIterable {
        case latency, loss, stability, jitter, speed, availability
        func label(_ ru:Bool) -> String {
            (ru ? ["Первый байт","Потери UDP","Стабильность","Джиттер","Скорость","Доступность"] :
                ["First byte","UDP loss","Stability","Jitter","Throughput","Availability"])[rawValue]
        }
    }
    private var points = [Double]()
    let latest: SpeedSample?
    var stability: Double { points.isEmpty ? 0 : points[2]/20 }

    func advantage(over other:SpeedSummary) -> Factor? {
        guard score != nil, other.score != nil else { return nil }
        return Factor.allCases.max { a,b in
            points[a.rawValue]-other.points[a.rawValue] < points[b.rawValue]-other.points[b.rawValue]
        }
    }

    init(_ samples: [SpeedSample], now: Date = Date()) {
        let recent = samples.filter { (0...604800).contains(now.timeIntervalSince($0.date)) }.prefix(10)
        attempts = recent.count
        let valid = recent.filter(\.valid)
        successes = valid.count
        availability = Double(successes) / Double(max(1, attempts))
        latest = recent.first
        guard let last = latest, last.valid, let rate = last.mbps, let ms = last.ms else {
            score = nil
            return
        }
        func consistency(_ values:[Double]) -> Double {
            let mean = values.reduce(0,+) / Double(values.count)
            let deviation = sqrt(values.reduce(0) { $0 + pow($1 - mean, 2) } / Double(values.count))
            return mean / (mean + deviation)
        }
        let stable = 0.6 * consistency(valid.compactMap(\.mbps)) +
                     0.4 * consistency(valid.compactMap(\.ms).map { Double($0)+10 })
        let download = rate / (rate + 25)
        let upstream = last.upload.map { $0 / ($0 + 10) } ?? (last.uploadFailed == true ? 0 : download)
        let jitter = last.jitter.map { 30 / (30 + $0) } ?? 0.6
        // No STUN replies can indicate unsupported UDP. Do not claim zero loss.
        let delivery = last.loss.map { 10 / (10 + $0) } ?? 0.6
        let base = [25 * 250 / (250 + Double(ms)), 20 * delivery, 20 * stable,
                    10 * jitter, 17 * download + 8 * upstream]
        let total = base.reduce(0,+)
        points = base + [total * (availability-1)]
        score = total * availability
    }
}

struct SmartDecision {
    enum State { case insufficient, hold, confirming, cooldown, switchNow, failure }
    let hosts:[String]
    let summaries:[SpeedSummary]
    let state:State
    let factor:SpeedSummary.Factor?
}

struct SmartPolicy {
    private var pending:[String] = []
    private var confirmedAt:ContinuousClock.Instant?
    private var until:ContinuousClock.Instant?

    mutating func resetEvidence() {
        pending=[]
        confirmedAt=nil
    }

    mutating func changed(at now:ContinuousClock.Instant = .now) {
        resetEvidence()
        until=now.advanced(by:.seconds(600))
    }

    mutating func evaluate(_ pair:[String], keys:[String], summaries:[SpeedSummary],
                           now:ContinuousClock.Instant = .now) -> SmartDecision {
        func result(_ state:SmartDecision.State, _ reason:SpeedSummary.Factor? = nil) -> SmartDecision {
            SmartDecision(hosts:pair,summaries:summaries,state:state,factor:reason)
        }
        guard summaries.count==2, let current=summaries[0].score, let next=summaries[1].score else {
            resetEvidence()
            return result(.insufficient)
        }
        guard SpeedSummary.shouldSwitch(current:current,alternative:next), next-current >= 5 else {
            resetEvidence()
            return result(.hold, current > next ? summaries[0].advantage(over:summaries[1]) : nil)
        }
        let reason=summaries[1].advantage(over:summaries[0])
        let same = pending==keys && confirmedAt.map { $0.duration(to:now) <= .seconds(450) } == true
        pending=keys
        confirmedAt=now
        if let until, now < until { return result(.cooldown,reason) }
        guard same else { return result(.confirming,reason) }
        resetEvidence()
        return result(.switchNow,reason)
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
