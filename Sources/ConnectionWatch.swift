import SwiftUI

extension ConnectionManager.Phase {
    var tone: CyberState {
        switch self {
        case .connected: return .running
        case .local: return .selected
        case .failed: return .failed
        case .degraded, .offline: return .warning
        case .unknown, .stopped: return .inactive
        default: return .pending
        }
    }

    var explanation: String {
        switch self {
        case .local: return "Local SOCKS responds. Internet access has not been verified recently."
        case .connected: return "HTTPS via Xray succeeded in the last minute."
        case .degraded: return "A local listener or HTTPS check failed. See Diagnostics."
        case .failed: return "Engine command failed. Review the last operation."
        default: return rawValue
        }
    }
}

struct ConnectionWatch: View {
    @ObservedObject var model: ControlModel
    @ObservedObject var meter: Telemetry
    @ObservedObject var graph: GraphState
    @Environment(\.scenePhase) private var scene

    @StateObject private var network = RecoveryNetwork()
    var body: some View {
        let active = model.engines["xray"]?.active == true
        let mixed = model.engines["sing-box"]?.active == true
        let token = model.connection.generation
        let armed = model.autoReconnect && model.recovery.wanted && !model.tun
        let enabled = !model.busy && (armed ? network.online == true : active && scene == .active)
        let key = token.uuidString + String(enabled) + String(mixed) + "/\(armed)/\(network.revision)/\(network.exits)"
        planWatcher(key)
            .onChange(of:armed || model.fallback != nil,initial:true) { _, value in
                network.enable(value)
                if !value && model.connection.offline { model.connection.pathChanged(offline:false) }
            }
            .onChange(of:armed) { _, value in
                if !value && model.connection.offline { model.connection.pathChanged(offline:false) }
            }
            .onChange(of:network.revision) { _, _ in
                guard armed else { return }
                model.connection.pathChanged(offline:network.online == false)
                graph.track("Auto Reconnect",network.online == true ? "Checking network" : "Waiting for network",.connect)
            }
            .task(id:key) {
                guard enabled, let path = Bundle.main.path(forResource:"proxycheck",ofType:"py") else { return }
                let args = ["-I","-B",path,"ready"] + (mixed ? ["mixed"] : [])
                let controls = model
                if armed { try? await Task.sleep(for:.seconds(1)) }
                while !Task.isCancelled {
                    let result = await Task.detached(priority:.utility) { () -> ConnectionManager.Local? in
                        guard let raw = try? controls.invoke("/usr/bin/python3",args) else { return nil }
                        return try? JSONDecoder().decode(ConnectionManager.Local.self,from:Data(raw.utf8))
                    }.value
                    guard !Task.isCancelled, !controls.busy else { return }
                    let snapshot = result ?? .init(pid:nil,socks:false,mixed:nil)
                    network.watch(armed && snapshot.socks ? snapshot.pid : nil)
                    if controls.connection.local != snapshot {
                        controls.connection.observe(snapshot,generation:token)
                    }
                    if armed && (!snapshot.socks || !active) {
                        guard let delay = controls.recovery.delay else {
                            graph.track("Auto Reconnect","Retry limit reached",.connect,failed:true)
                            try? await Task.sleep(for:.seconds(15))
                            continue
                        }
                        try? await Task.sleep(for:.seconds(delay))
                        guard !Task.isCancelled, token == controls.connection.generation,
                              controls.autoReconnect, controls.recovery.wanted else { return }
                        guard !controls.systemProxy.checking,
                              controls.recovery.reserve(online:network.online == true,busy:controls.busy,tun:controls.tun)
                        else { continue }
                        graph.track("Auto Reconnect","Xray · \(controls.recovery.attempts)/3",.connect)
                        controls.command("xray","start",controls.engines["xray"]?.pin ?? "",automatic:true)
                        return
                    }
                    if armed && controls.recovery.attempts > 0 { controls.recovery.healthy(at:Date()) }
                    try? await Task.sleep(for:.seconds(15))
                }
            }
            .task(id:model.connection.expiry) {
                guard let end = model.connection.expiry else { return }
                try? await Task.sleep(for:.seconds(max(0,end.timeIntervalSinceNow)))
                if !Task.isCancelled { model.connection.expire(at:max(Date(),end)) }
            }
            .onChange(of:scene) { _, value in
                if value != .active && !armed { model.connection.invalidate() }
            }
            .onChange(of:meter.checking) { _, checking in
                let pid = meter.rates.last?.session.split(separator:"@").first.flatMap { Int($0) }
                let success:Bool? = meter.result == "HTTPS unavailable" ? false : meter.externalIP == nil ? nil : true
                model.connection.https(checking:checking,success:success,pid:pid)
            }
            .onChange(of:meter.rates.last?.session) { old, new in
                if old != nil && old != new {
                    model.connection.https(checking:false,success:nil,pid:nil)
                }
            }
            .onChange(of:model.connection.phase,initial:true) { _, phase in
                graph.track("Connection",phase.rawValue,.connect,failed:phase == .failed || phase == .degraded)
            }
    }

    private func planWatcher(_ key:String) -> some View {
        let planID = model.fallback?.id.uuidString ?? ""
        let planKey = "\(key)/\(planID)/\(model.activeHost)/\(model.tun)/\(model.busy)"
        return Color.clear.allowsHitTesting(false)
            .task(id:planKey) {
                if let plan = model.fallback, network.online == true, !model.busy, model.tun == plan.guarded {
                    await plan.run(model,network,graph)
                }
            }
            .task(id:planKey + String(model.guardPending)) {
                if let plan = model.fallback, plan.smart, model.tun, model.guardPending, !model.busy {
                    await plan.compare(model,network,graph)
                }
            }
    }
}
