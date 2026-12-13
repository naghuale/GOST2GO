import Foundation

struct Recovery {
    private(set) var wanted = false
    private(set) var attempts = 0
    private var healthySince: Date?
    private static let delays = [2, 5, 15]
    var delay: Int? { wanted && attempts < Self.delays.count ? Self.delays[attempts] : nil }

    mutating func arm(_ enabled: Bool) {
        wanted = enabled
        healthySince = nil
        attempts = 0
    }

    mutating func healthy(at now: Date) {
        if let since = healthySince {
            if now.timeIntervalSince(since) >= 60 { attempts = 0 }
        } else { healthySince = now }
    }

    mutating func reserve(online: Bool, busy: Bool, tun: Bool) -> Bool {
        guard delay != nil, online, !busy, !tun else { return false }
        healthySince = nil
        attempts += 1
        return true
    }
}
