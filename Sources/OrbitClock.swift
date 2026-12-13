import Foundation

/// Integrate velocity from the last transition, including a partially completed ramp.
struct OrbitClock {
    private var anchor: Double
    private var elapsed = 0.0
    private var initial = 0.0
    private var target = 0.0
    private let duration = 0.28

    init(now: Double, paused: Bool) {
        anchor = now
        target = paused ? 0 : 1
        initial = target
    }

    private func velocity(_ t: Double) -> Double {
        initial + (target - initial) * min(1, t / duration)
    }

    func seconds(at now: Double) -> Double {
        let t = max(0, now - anchor)
        return elapsed + min(t, duration) * (initial + velocity(t)) / 2
            + max(0, t - duration) * target
    }

    mutating func setPaused(_ paused: Bool, at now: Double, immediate: Bool) {
        elapsed = seconds(at: now)
        initial = velocity(max(0, now - anchor))
        target = paused ? 0 : 1
        if immediate { initial = target }
        anchor = now
    }
}
