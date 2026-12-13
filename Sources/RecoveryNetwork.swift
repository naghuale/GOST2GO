import Network
import AppKit
import Combine

/// Observe path changes without looking up the SSID or sending probes.
final class RecoveryNetwork: ObservableObject {
    @Published private(set) var online: Bool?
    @Published private(set) var revision = 0
    @Published private(set) var exits = 0
    private var watchedPID: pid_t?
    private var processSource: DispatchSourceProcess?
    private var monitor: NWPathMonitor?
    private var sleeping = false
    private var sleepObserver: AnyCancellable?
    private var wake: AnyCancellable?

    /// Only observe the PID already verified by proxycheck. An event wakes the
    /// existing readiness loop, which rechecks ownership before any recovery.
    func watch(_ verifiedPID: Int?) {
        let pid = verifiedPID.flatMap { pid_t(exactly: $0) }
        guard watchedPID != pid else { return }
        processSource?.cancel()
        processSource = nil
        watchedPID = nil
        guard let pid, pid > 1, monitor != nil else { return }
        watchedPID = pid
        let source = DispatchSource.makeProcessSource(identifier: pid, eventMask: .exit, queue: .main)
        source.setEventHandler { [weak self] in
            guard let self, self.watchedPID == pid else { return }
            self.watch(nil)
            self.exits += 1
        }
        processSource = source
        source.activate()
    }

    func enable(_ enabled: Bool) {
        watch(nil)
        monitor?.cancel()
        monitor = nil
        wake = nil
        sleepObserver = nil
        sleeping = false
        online = nil
        guard enabled else { return }
        let path = NWPathMonitor()
        monitor = path
        path.pathUpdateHandler = { [weak self, weak path] update in
            guard let self, let path, self.monitor === path else { return }
            self.pathChanged(update.status == .satisfied)
        }
        path.start(queue: .main)
        sleepObserver = NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.willSleepNotification)
            .sink { [weak self] _ in
                self?.sleeping = true
                self?.pathChanged(false)
            }
        wake = NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.didWakeNotification)
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in
                guard let self, let current = self.monitor else { return }
                self.sleeping = false
                self.pathChanged(current.currentPath.status == .satisfied)
            }
    }

    func pathChanged(_ available: Bool) {
        online = !sleeping && available
        revision += 1
    }

    deinit {
        processSource?.cancel()
        monitor?.cancel()
    }
}
