import Foundation

struct Reading: Decodable {
    let session: String
    // The bundled Python interpreter may use a per-process monotonic epoch.
    private enum CodingKeys: String, CodingKey { case session, rx, tx, canProbe, viaChain }
    var time = DispatchTime.now().uptimeNanoseconds
    let rx, tx: UInt64
    let canProbe: Bool
    var viaChain: Bool? = nil
}

struct Speed {
    static let window = 120.0
    let recorded: Double
    func position(at time: Double) -> Double {
        1 - max(0,time-recorded) / Self.window
    }
    let rx, tx: Double
}

struct Rates {
    private(set) var last: Reading?
    private(set) var history: [Speed] = []
    var current: Speed? { history.last }

    mutating func record(_ sample: Reading?) {
        defer { last = sample }
        guard let a = last, let b = sample, a.session == b.session,
              b.time > a.time, b.time - a.time <= 10_000_000_000,
              b.rx >= a.rx, b.tx >= a.tx else {
            history.removeAll(keepingCapacity: true)
            return
        }
        let seconds = Double(b.time - a.time) / 1e9
        history.append(Speed(recorded: Double(b.time) / 1e9, rx: Double(b.rx - a.rx) / seconds,
                             tx: Double(b.tx - a.tx) / seconds))
        // Retain the point immediately left of the visible window for clipping.
        let cutoff = Double(b.time) / 1e9 - Speed.window
        while history.count > 2 && (history[1].recorded < cutoff || history.count > 128) {
            history.removeFirst()
        }
    }
}
