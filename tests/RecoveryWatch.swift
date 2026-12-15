import AppKit
import SwiftUI

private struct LabScope: View {
    @ObservedObject var model: ControlModel
    @ObservedObject var meter: Telemetry
    var body: some View {
        SignalScope(samples:meter.rates.history)
            .task(id:model.telemetryKey) {
                await meter.poll(model,enabled:model.engines["xray"]?.active == true)
            }
    }
}

/// The test driver owns the cores. Only the normal watcher can restart Xray.
@main enum RecoveryWatchLab {
    @MainActor static func main() throws {
        let environment = ProcessInfo.processInfo.environment
        guard environment["GITHUB_ACTIONS"] == "true",
              environment["GITHUB_REPOSITORY"] == "naghuale/GOST2GO",
              Bundle.main.bundleIdentifier == "local.gost2go.watchlab",
              let tmp = environment["RUNNER_TEMP"], environment["HOME"] == tmp + "/gost-lab",
              let arg = CommandLine.arguments.dropFirst().first, let old = Int(arg)
        else { exit(2) }
        _ = NSApplication.shared
        NSApp.setActivationPolicy(.accessory)
        NSApp.finishLaunching()
        let m = ControlModel()
        m.engines["xray"] = EngineState(pin:"26.11.9", active:true)
        m.connection.finish(active:true,failed:false,refresh:true)
        m.autoReconnect = true
        let fallback = environment["FALLBACK"] == "true"
        let integrated = environment["INTEGRATED"] == "true"
        let smart = integrated && environment["SMART_LAB"] == "true"
        let faults = smart && environment["WATCHER"] == "true"
        m.tun = integrated
        m.guardPending = integrated
        if fallback {
            let path = RecoveryNetwork()
            path.enable(true)
            RunLoop.main.run(until:Date().addingTimeInterval(1))
            path.pathChanged(false)
            precondition(path.online == false)
            let center = NSWorkspace.shared.notificationCenter
            center.post(name:NSWorkspace.willSleepNotification,object:nil)
            path.pathChanged(true)
            precondition(path.online == false)
            center.post(name:NSWorkspace.didWakeNotification,object:nil)
            RunLoop.main.run(until:Date().addingTimeInterval(1))
            precondition(path.online == true)
            path.enable(false)
            print("PASS injected path and workspace sleep/wake")
            let hosts = ["127.0.0.1","127.0.0.1~2"]
            UserDefaults.standard.set(["lab":hosts],forKey:"ui.profileGroups.v1")
            let groups = ProfileGroups()
            groups.current = "lab"
            groups.mode = smart ? .smart : .fallback
            m.profiles = hosts
            m.activeHost = hosts[0]
            m.fallback = FallbackPlan(group:"lab",hosts:hosts,primary:hosts[0],guarded:integrated,smart:smart)
            if smart { m.nextSmart = ContinuousClock.now.advanced(by:.seconds(75)) }
        }
        let meter = Telemetry()
        let view = ZStack {
            ConnectionWatch(model:m,meter:meter,graph:GraphState())
            if integrated { LabScope(model:m,meter:meter) }
        }.environment(\.scenePhase,.active)
        let w = NSWindow(contentViewController:NSHostingController(rootView:view))
        w.setContentSize(NSSize(width:720,height:90))
        w.orderFrontRegardless()
        let deadline = Date().addingTimeInterval(smart ? 740 : 190)
        var measured = 0
        var ready = false
        var backupPID:Int?
        var visited=[old]
        var prior:UInt64?
        var lastValid: (session:String, time:Double)?
        var baselineTime = 0.0
        var gaps = [Double]()
        var sessions = [String]()
        var traffic = Set<String>()
        let start = ProcessInfo.processInfo.systemUptime
        while Date() < deadline {
            RunLoop.main.run(until:Date().addingTimeInterval(0.1))
            if smart && m.smartRevision != measured {
                measured = m.smartRevision
                if let decision=m.smartDecision, measured%2==0 {
                    print("SMART policy",String(describing:decision.state),String(describing:decision.factor))
                }
                print("SMART sample",measured,Int(ProcessInfo.processInfo.systemUptime-start))
                fflush(stdout)
            }
            if integrated, let reading = meter.rates.last, reading.time != prior {
                prior = reading.time
                if sessions.last != reading.session {
                    if meter.rates.current != nil {
                        precondition(reading.relay != nil && !sessions.isEmpty)
                        print("SMART continuous relay across PID")
                    }
                    if !sessions.isEmpty { precondition(!meter.rates.history.isEmpty) }
                    baselineTime = Double(reading.time) / 1e9
                    sessions.append(reading.session)
                }
                let rate = meter.rates.current
                if let rate, smart {
                    if let previous = lastValid, previous.session != reading.session {
                        gaps.append(rate.recorded - previous.time)
                        print("SMART RX/TX interval",gaps.last!, "to baseline", baselineTime - previous.time, "to rate", rate.recorded - baselineTime)
                    }
                    lastValid = (reading.session, rate.recorded)
                }
                if let rate, rate.rx > 1024 && rate.tx > 1024 { traffic.insert(reading.session) }
                print("RATE",Int(ProcessInfo.processInfo.systemUptime-start),sessions.count,
                      Int(rate?.rx ?? -1),Int(rate?.tx ?? -1),meter.rates.history.count)
                fflush(stdout)
            }
            guard !m.busy, let state=m.connection.local, state.socks, let pid=state.pid else { continue }
            if !ready && pid == old {
                ready = true
                try Data().write(to:URL(fileURLWithPath:tmp+"/watch-ready"),options:.withoutOverwriting)
            } else if smart && ready {
                if !visited.contains(pid) {
                    let step=visited.count
                    precondition(m.fallback?.guarded==true && m.tun && m.guardPending)
                    precondition(measured==4*min(step,4) && m.activeHost==(step%2==1 ? "127.0.0.1~2" : "127.0.0.1"))
                    visited.append(pid)
                    let marker=step==1 ? "backup-ready" : "step-\(step)"
                    try Data().write(to:URL(fileURLWithPath:tmp+"/"+marker),options:.withoutOverwriting)
                }
                if faults && visited.count==6 && traffic.count>=6 {
                    print("PASS Smart emergency failover after four planned switches")
                    return
                }
                if visited.count==5 && traffic.count>=5 {
                    precondition(sessions.count==5 && gaps.count==4 && gaps.allSatisfy { $0>0 && $0<2.5 })
                    if faults {
                        let readyFile = tmp+"/baseline-ready"
                        if !FileManager.default.fileExists(atPath:readyFile) {
                            try Data().write(to:URL(fileURLWithPath:readyFile),options:.withoutOverwriting)
                        }
                        continue
                    }
                    print("PASS four Smart switches with five RX/TX sessions")
                    return
                }
            } else if fallback && ready && pid != old && m.activeHost == "127.0.0.1~2" && backupPID == nil {
                if integrated {
                    precondition(m.fallback?.guarded == true && m.tun && m.guardPending, "guarded plan lost")
                }
                if smart { precondition(measured == 2) }
                backupPID = pid
                try Data().write(to:URL(fileURLWithPath:tmp+"/backup-ready"),options:.withoutOverwriting)
            } else if ready && pid != old && (fallback ? backupPID != nil && pid != backupPID && m.activeHost == "127.0.0.1" : m.recovery.attempts > 0) {
                if integrated {
                    guard traffic.count >= 3 else { continue }
                    precondition(sessions.count == 3 && m.tun && m.guardPending)
                    if smart { precondition(measured == 4 && gaps.count == 2 && gaps.allSatisfy { $0 > 0 && $0 < 2.5 }) }
                    print("PASS three RX/TX sessions and preserved chart history")
                }
                print("PASS ConnectionWatch new healthy PID, attempts",m.recovery.attempts)
                return
            }
        }
        print("FAIL watcher timeout",m.connection.phase.rawValue,m.recovery.attempts)
        exit(3)
    }
}
