import Foundation

struct FallbackPlan: Equatable {
    let group: String
    let hosts: [String]
    let primary: String
    let guarded: Bool
    let id = UUID()

    init(group:String, hosts:[String], primary:String, guarded:Bool = false) {
        self.group = group
        self.hosts = hosts
        self.primary = primary
        self.guarded = guarded
    }

    var backup: String? { hosts.first { $0 != primary } }

    @MainActor private func valid(_ model: ControlModel, _ network: RecoveryNetwork, _ revision: Int) -> Bool {
        guard !Task.isCancelled, model.fallback == self, network.online == true,
              network.revision == revision, !model.busy, !model.systemProxy.checking,
              model.tun == guarded, model.guardPending == guarded,
              model.engines["xray"]?.active == true,
              model.engines["xray"]?.entry == nil, hosts.contains(model.activeHost) else { return false }
        let groups = ProfileGroups()
        groups.current = group
        return groups.mode == .fallback &&
            groups.ranked(model.profiles).filter { !model.protectedProfiles.contains($0) } == hosts &&
            !["routing.conf","session-policy.json"].contains {
                FileManager.default.fileExists(atPath:model.home.appendingPathComponent($0).path)
            }
    }

    @MainActor func run(_ model: ControlModel, _ network: RecoveryNetwork, _ graph: GraphState) async {
        let revision = network.revision
        guard let script = Bundle.main.path(forResource:"telemetry",ofType:"py") else { return }
        var misses = 0
        var recovered = 0
        while !Task.isCancelled {
            do { try await Task.sleep(for:.seconds(misses == 0 ? 30 : 5)) } catch { return }
            guard valid(model,network,revision) else { misses = 0; recovered = 0; continue }
            let result = await Task.detached(priority:.utility) {
                try? model.invoke("/usr/bin/python3",["-I","-B",script,"health"])
            }.value
            guard valid(model,network,revision) else { continue }
            misses = result == "failed" ? misses + 1 : 0
            let returning = model.activeHost != primary && result == "healthy"
            if !returning { recovered = 0 }
            guard returning || misses >= 2 else { continue }
            misses = 0
            if !returning { graph.track("Auto Fallback","HTTPS × 2",.connect,failed:true) }
            let candidates = returning ? [primary] : hosts.filter { $0 != model.activeHost }
            for name in candidates {
                let check = await ProfileChecks.check(home:model.home,name:name,protected:false,process:Process(),guarded:guarded)
                guard valid(model,network,revision) else { return }
                if returning {
                    recovered = check.passed ? recovered + 1 : 0
                    guard recovered >= 2 else { break }
                }
                if check.passed {
                    graph.track("Auto Fallback",name == primary ? "Returning to primary" : "Switching to backup",.connect)
                    model.command("xray",guarded ? "guard-switch" : "switch-profile",name,planID:id)
                    return
                }
            }
            if !returning { graph.track("Auto Fallback","No healthy backup",.connect,failed:true) }
        }
    }
}
