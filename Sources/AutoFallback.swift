import Foundation

struct FallbackPlan: Equatable {
    let group: String
    let hosts: [String]
    let id = UUID()

    @MainActor private func valid(_ model: ControlModel, _ network: RecoveryNetwork, _ revision: Int) -> Bool {
        guard !Task.isCancelled, model.fallback == self, network.online == true,
              network.revision == revision, !model.busy, !model.systemProxy.checking,
              !model.tun, model.engines["xray"]?.active == true,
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
        while !Task.isCancelled {
            do { try await Task.sleep(for:.seconds(misses == 0 ? 30 : 5)) } catch { return }
            guard valid(model,network,revision) else { continue }
            let result = await Task.detached(priority:.utility) {
                try? model.invoke("/usr/bin/python3",["-I","-B",script,"health"])
            }.value
            guard valid(model,network,revision) else { return }
            misses = result == "failed" ? misses + 1 : 0
            guard misses >= 2 else { continue }
            misses = 0
            graph.track("Auto Fallback","HTTPS × 2",.connect,failed:true)
            for name in hosts where name != model.activeHost {
                let check = await ProfileChecks.check(home:model.home,name:name,protected:false,process:Process())
                guard valid(model,network,revision) else { return }
                if check.passed {
                    graph.track("Auto Fallback","Switching profile",.connect)
                    model.command("xray","switch-profile",name)
                    return
                }
            }
            graph.track("Auto Fallback","No healthy backup",.connect,failed:true)
        }
    }
}
