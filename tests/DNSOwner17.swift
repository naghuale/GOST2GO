// Disposable app lifecycle fixture. No privilege or DNS API access.
import AppKit

@main
struct DNSOwner {
    static func main() {
        guard getuid() >= 501 else { exit(2) }
        let network = RecoveryNetwork()
        network.enable(true)
        defer { network.enable(false) }
        print(ProcessInfo.processInfo.processIdentifier)
        fflush(stdout)
        while let command = readLine() {
            let center = NSWorkspace.shared.notificationCenter
            let revision = network.revision
            switch command {
            case "sleep":
                center.post(name: NSWorkspace.willSleepNotification, object: nil)
                guard network.online == false, network.revision > revision else { exit(3) }
            case "wake":
                center.post(name: NSWorkspace.didWakeNotification, object: nil)
                RunLoop.main.run(until: Date().addingTimeInterval(0.25))
                guard network.revision > revision else { exit(4) }
            default: exit(5)
            }
            print(command)
            fflush(stdout)
        }
    }
}
