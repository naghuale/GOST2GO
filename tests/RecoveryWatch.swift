import AppKit
import SwiftUI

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
            groups.mode = .fallback
            m.profiles = hosts
            m.activeHost = hosts[0]
            m.fallback = FallbackPlan(group:"lab",hosts:hosts,primary:hosts[0])
        }
        let view = ConnectionWatch(model:m,meter:Telemetry(),graph:GraphState())
        let w = NSWindow(contentViewController:NSHostingController(rootView:view))
        w.setContentSize(NSSize(width:100,height:50))
        w.orderFrontRegardless()
        let deadline = Date().addingTimeInterval(190)
        var ready = false
        var backupPID:Int?
        while Date() < deadline {
            RunLoop.main.run(until:Date().addingTimeInterval(0.1))
            guard !m.busy, let state=m.connection.local, state.socks, let pid=state.pid else { continue }
            if !ready && pid == old {
                ready = true
                try Data().write(to:URL(fileURLWithPath:tmp+"/watch-ready"),options:.withoutOverwriting)
            } else if fallback && ready && pid != old && m.activeHost == "127.0.0.1~2" && backupPID == nil {
                backupPID = pid
                try Data().write(to:URL(fileURLWithPath:tmp+"/backup-ready"),options:.withoutOverwriting)
            } else if ready && pid != old && (fallback ? backupPID != nil && pid != backupPID && m.activeHost == "127.0.0.1" : m.recovery.attempts > 0) {
                print("PASS ConnectionWatch new healthy PID, attempts",m.recovery.attempts)
                return
            }
        }
        print("FAIL watcher timeout",m.connection.phase.rawValue,m.recovery.attempts)
        exit(3)
    }
}
