import Network
import AppKit
import Combine

/// Observe path changes without looking up the SSID or sending probes.
final class RecoveryNetwork: ObservableObject {
    @Published private(set) var online: Bool?
    @Published private(set) var revision = 0
    private var monitor: NWPathMonitor?
    private var wake: AnyCancellable?

    func enable(_ enabled: Bool) {
        monitor?.cancel()
        monitor = nil
        wake = nil
        online = nil
        guard enabled else { return }
        let path = NWPathMonitor()
        monitor = path
        path.pathUpdateHandler = { [weak self, weak path] update in
            guard let self, let path, self.monitor === path else { return }
            self.online = update.status == .satisfied
            self.revision += 1
        }
        path.start(queue: .main)
        wake = NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.didWakeNotification)
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in self?.revision += 1 }
    }

    deinit { monitor?.cancel() }
}
