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
    var smartPolicy=SmartPolicy()
    var smartDecision:SmartDecision?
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
        let t=ContinuousClock.now
        var policy=SmartPolicy()
        let strong=SpeedSample(date:Date(),mbps:80,ms:20,failure:nil,jitter:1,udpSent:12,udpReceived:12)
        var lossy=strong
        lossy.udpReceived=9
        let good=SpeedSummary([strong])
        let bad=SpeedSummary([lossy])
        let unstable=SpeedSummary([strong,SpeedSample(date:Date(),mbps:2,ms:800,failure:nil)])
        precondition(good.advantage(over:bad) == .loss)
        precondition(good.advantage(over:unstable) == .stability)
        func decide(_ seconds:Int,_ alt:SpeedSummary,_ keys:[String]=["A","B"]) -> SmartDecision.State {
            policy.evaluate(model.profiles,keys:keys,summaries:[bad,alt],now:t.advanced(by:.seconds(seconds))).state
        }
        precondition(decide(0,good) == .confirming)
        precondition(decide(300,bad) == .hold)
        precondition(decide(600,good) == .confirming)
        precondition(decide(900,good,["A","C"]) == .confirming)
        precondition(decide(1200,good,["A","C"]) == .switchNow)
        policy.changed(at:t.advanced(by:.seconds(1200)))
        precondition(decide(1500,good) == .cooldown)
        precondition(decide(1799,good) == .cooldown)
        precondition(decide(1800,good) == .switchNow)
        precondition(decide(2100,good) == .confirming)
        precondition(decide(2700,good) == .confirming)
        precondition(decide(3000,SpeedSummary([])) == .insufficient)
        precondition(decide(3300,good) == .confirming)
        for host in ["one","one","two","two"] {
            model.activeHost = host
            model.nextSmart = .now
            let task = Task { await plan.compare(model,RecoveryNetwork(),GraphState()) }
            try? await Task.sleep(for:.milliseconds(150))
            task.cancel()
            await task.value
        }
        precondition(model.commands == ["two","one"] && model.smartRevision == 8)
        model.guardPending = false
        model.nextSmart = .now
        let blocked = Task { await plan.compare(model,RecoveryNetwork(),GraphState()) }
        try? await Task.sleep(for:.milliseconds(100))
        blocked.cancel()
        await blocked.value
        precondition(model.smartRevision == 8 && model.commands.count == 2)
        print("PASS guarded Smart A → B → A, no probes without guard, simulated control layer")
    }
}
