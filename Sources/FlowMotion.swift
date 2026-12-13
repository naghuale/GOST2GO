import Foundation

/// Visual interpolation only. Never feed these values back into telemetry.
struct FlowMotion {
    private var start = 0.0
    private var initial = 0.0
    private var offset = 0.0
    private(set) var target = 0.0
    private(set) var duration = 1.0

    mutating func set(_ value: Double, at time: Double) {
        guard target != value else { return }
        let current = frame(at:time)
        offset = current.phase
        initial = current.power
        start = time
        target = value
        duration = value < initial ? 1.6 : 0.36
    }

    func frame(at time: Double) -> (power: Double, phase: Double) {
        let elapsed = max(0,time-start)
        let u = min(1,elapsed/duration)
        let power = u == 1 ? target : initial + (target-initial)*u*u*(3-2*u)
        // Integrate smoothstep so changing speed cannot move particles backwards.
        let distance = duration*(initial*u + (target-initial)*u*u*u*(1-u/2))
            + target*max(0,elapsed-duration)
        return (power,(offset+distance*1.35).truncatingRemainder(dividingBy:1))
    }
}
