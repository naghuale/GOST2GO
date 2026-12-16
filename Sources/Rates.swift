import Foundation

struct Reading: Decodable {
    let session: String
    // The bundled Python interpreter may use a per-process monotonic epoch.
    private enum CodingKeys: String, CodingKey { case session, rx, tx, canProbe, viaChain, relay }
    var time = DispatchTime.now().uptimeNanoseconds
    let rx, tx: UInt64
    let canProbe: Bool
    var viaChain: Bool? = nil
    struct Relay: Decodable {
        let epoch: String
        let rx, tx: UInt64
    }
    var relay: Relay? = nil
}

struct Speed {
    static let window = 120.0
    let recorded: Double
    func position(at time: Double) -> Double {
        1 - max(0,time-recorded) / Self.window
    }
    let rx, tx: Double
    let segment: UUID

    // Render one interval behind so the right edge can interpolate measured values.
    static func frame(_ samples: [Speed], at now: Double) -> (time: Double, points: [Speed]) {
        guard let last = samples.last else { return (now, []) }
        let time = now - 2.5
        var points = samples
        while let b = points.last, b.recorded > time {
            points.removeLast()
            guard let a = points.last, a.recorded <= time else { continue }
            if a.segment == b.segment {
                let t = (time-a.recorded)/(b.recorded-a.recorded)
                points.append(Speed(recorded:time, rx:a.rx+(b.rx-a.rx)*t,
                                    tx:a.tx+(b.tx-a.tx)*t, segment:a.segment))
            }
            break
        }
        // Tolerate polling jitter, but never extend stale data indefinitely.
        return (now-last.recorded < 4 ? min(time,last.recorded) : time, points)
    }
}

struct Rates {
    private(set) var last: Reading?
    private(set) var history: [Speed] = []
    private var segment = UUID()
    private var beforeMiss: Reading?
    var current: Speed? { history.last?.segment == segment ? history.last : nil }

    mutating func interrupt() {
        // A poll task may restart while the same guarded relay stays alive.
        if let prior = last { beforeMiss = prior.relay == nil ? nil : prior }
        last = nil
        segment = UUID()
    }

    mutating func record(_ sample: Reading?) {
        let previous = last ?? beforeMiss
        defer { last = sample }
        guard let b = sample else {
            // No displayed speed during a miss. Only a live relay may bridge it.
            beforeMiss = previous?.relay == nil ? nil : previous
            segment = UUID()
            return
        }
        beforeMiss = nil
        guard let a = previous, b.time > a.time,
              b.time - a.time <= 10_000_000_000 else {
            segment = UUID()
            return
        }
        let seconds = Double(b.time - a.time) / 1e9
        let rx, tx: UInt64
        if a.session == b.session, last != nil, a.relay?.epoch == b.relay?.epoch,
           b.rx >= a.rx, b.tx >= a.tx {
            rx = b.rx - a.rx
            tx = b.tx - a.tx
        } else if (a.session != b.session || last == nil),
                  seconds < 2.5 || (last == nil && seconds <= 5),
                  let old = a.relay, let new = b.relay, old.epoch == new.epoch,
                  new.rx >= old.rx, new.tx >= old.tx,
                  new.rx > old.rx || new.tx > old.tx {
            // Xray counters restart. Only the surviving relay has a
            // measurable delta across the boundary. Do not invent UDP bytes.
            rx = new.rx - old.rx
            tx = new.tx - old.tx
            if let prior = history.last { segment = prior.segment }
        } else {
            segment = UUID()
            return
        }
        history.append(Speed(recorded: Double(b.time) / 1e9, rx: Double(rx) / seconds,
                             tx: Double(tx) / seconds, segment:segment))
        // Retain the point immediately left of the visible window for clipping.
        let cutoff = Double(b.time) / 1e9 - Speed.window
        while history.count > 2 && (history[1].recorded < cutoff || history.count > 704) {
            history.removeFirst()
        }
    }
}
