// Compile with AutoFallback.swift and SpeedHistory.swift only. No process or network calls.
import Foundation

enum Mode { case smart, fallback }
final class ProfileGroups {
    var current = ""
    var mode: Mode = .smart
    func ranked(_ names:[String]) -> [String] { names }
}
struct RecoveryNetwork { var revision = 1; var online:Bool? = true }
struct GraphState {
    enum Category { case connect }
    func track(_ title:String,_ message:String,_ category:Category,failed:Bool = false) {}
}
final class ControlModel {
    let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let profiles = ["one","two"]
    let protectedProfiles = Set<String>()
    var activeHost = "one"
    var fallback:FallbackPlan?
    let systemProxy = (checking:false,unused:false)
    let engines = ["xray":(active:true,entry:Optional<String>.none)]
    var busy = false, tun = true, guardPending = true
    var nextSmart = ContinuousClock.now
    var smartProgress = ""
    var smartRevision = 0
    var commands = [String]()
    func invoke(_ path:String,_ args:[String]) throws -> String { fatalError() }
    func command(_ key:String,_ action:String,_ target:String,planID:UUID) {
        precondition(planID == fallback?.id && key == "xray" && action == "guard-switch")
        commands.append(target)
    }
}
enum ProfileChecks {
    struct Result {
        let sample:SpeedSample
        var passed:Bool { sample.valid }
    }
    static func check(home:URL,name:String,protected:Bool,process:Process,guarded:Bool,
                      speed:Bool = false,pair:[String] = []) async -> Result {
        precondition(guarded && speed && !protected && pair.contains(name))
        let faster = name == pair.last
        return Result(sample:SpeedSample(date:Date(),mbps:faster ? 100 : 2,ms:faster ? 30 : 560,failure:nil))
    }
}
@main enum SmartGuard {
    @MainActor static func main() async {
        let model = ControlModel()
        let plan = FallbackPlan(group:"fixture",hosts:model.profiles,primary:"one",smart:true)
        model.fallback = plan
        precondition(plan.guarded)
        for host in model.profiles {
            model.activeHost = host
            model.nextSmart = .now
            let task = Task { await plan.compare(model,RecoveryNetwork(),GraphState()) }
            try? await Task.sleep(for:.milliseconds(150))
            task.cancel()
            await task.value
        }
        precondition(model.commands == ["two","one"] && model.smartRevision == 4)
        model.guardPending = false
        model.nextSmart = .now
        let blocked = Task { await plan.compare(model,RecoveryNetwork(),GraphState()) }
        try? await Task.sleep(for:.milliseconds(100))
        blocked.cancel()
        await blocked.value
        precondition(model.smartRevision == 4 && model.commands.count == 2)
        print("PASS guarded Smart A → B → A, no probes without guard, simulated control layer")
    }
}
