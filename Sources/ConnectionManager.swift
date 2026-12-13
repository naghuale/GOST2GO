import Foundation

/// Process, local readiness and a recent end-to-end probe are distinct observations.
struct ConnectionManager {
    enum Phase: String {
        case unknown = "Unknown", stopped = "Stopped", starting = "Starting…"
        case verifying = "Verifying…", local = "Local ready", connected = "Connected"
        case degraded = "Degraded", failed = "Failed", reconnecting = "Reconnecting…"
        case offline = "Waiting for network"
        case stopping = "Stopping…"
    }
    struct Local: Decodable, Equatable {
        let pid: Int?
        let socks: Bool
        let mixed: Bool?
    }

    private(set) var phase: Phase = .unknown
    private(set) var generation = UUID()
    private(set) var local: Local?
    private(set) var probe: Bool?
    private(set) var expiry: Date?
    private(set) var offline = false
    mutating func pathChanged(offline: Bool) {
        self.offline = offline
        generation = UUID()
        invalidate()
    }
    private var running: Bool?
    private var pending: Phase?
    private var actionFailed = false
    private var checkingHTTPS = false

    mutating func begin(_ action:String) {
        switch action {
        case "start": pending = .starting
        case "restart", "switch-profile", "guard-switch", "deny", "allow": pending = .reconnecting
        case "stop": pending = .stopping
        default: return
        }
        generation = UUID()
        invalidate()
        update()
    }

    mutating func finish(active:Bool?, failed:Bool, refresh:Bool) {
        if pending != nil || running != active || refresh { actionFailed = failed }
        if running != active || pending != nil {
            generation = UUID()
            invalidate()
        }
        running = active
        pending = nil
        update()
    }

    mutating func invalidate() {
        local = nil
        probe = nil
        expiry = nil
        checkingHTTPS = false
        update()
    }

    mutating func observe(_ result:Local, generation token:UUID) {
        guard token == generation, running == true, pending == nil else { return }
        if local?.pid != result.pid || !result.socks || result.mixed == false { invalidate() }
        local = result
        update()
    }

    mutating func https(checking:Bool, success:Bool?, pid:Int?, now:Date = Date()) {
        guard pending == nil, running == true else { return }
        checkingHTTPS = checking
        probe = pid != nil && pid == local?.pid && !checking ? success : nil
        expiry = probe == true ? now.addingTimeInterval(60) : nil
        update()
    }

    mutating func expire(at now:Date) {
        guard let expiry, now >= expiry else { return }
        probe = nil
        self.expiry = nil
        update()
    }

    private mutating func update() {
        if let pending { phase = pending }
        else if offline { phase = .offline }
        else if actionFailed { phase = .failed }
        else if running == nil { phase = .unknown }
        else if running == false { phase = .stopped }
        else if let local {
            if local.pid == nil || !local.socks || local.mixed == false { phase = .degraded }
            else if checkingHTTPS { phase = .verifying }
            else if probe == false { phase = .degraded }
            else { phase = probe == true ? .connected : .local }
        } else { phase = .verifying }
    }
}
