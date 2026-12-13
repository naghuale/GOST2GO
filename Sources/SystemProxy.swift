import Foundation
import SystemConfiguration
import Security
import SwiftUI

// Only the selected network service is modified. Preserve its complete proxy dictionary.
final class SystemProxyModel: ObservableObject {
    weak var station: StationState?
    func feedback(_ summary: String, failed: Bool = false, details: String = "", lab: Bool = false) {
        lastCheckWasLab = lab
        message = details.isEmpty ? summary : details
        station?.post(.proxy, summary, failed: failed, detail: details)
    }
    @Published var services: [String] = []
    @Published var selected = ""
    @Published private(set) var hasJournal = false
    @Published private(set) var snapshot: ProxySnapshot = .unmanaged
    @Published private(set) var recordedService = ""
    var listenerMode: ProxyMode? {
        if case .managed(let saved) = snapshot { return saved }
        return snapshot == .unmanaged ? mode : nil
    }
    @Published var message = "Choose a network service"
    private var authorization: AuthorizationRef?
    deinit { if let authorization = authorization { AuthorizationFree(authorization, []) } }
    private var ids: [String:String] = [:]
    @Published var mode = ProxyMode.socks
    @Published private var pending: UUID?
    var checking: Bool { pending != nil }
    private var labTask: Process?
    @Published private(set) var checkingLab = false
    @Published private(set) var lastCheckWasLab = false
    private struct LabReport: Decodable {
        let passed: [String]
        let stage: String
    }

    // No activation ID, preferences, service selection or active-session files.
    func checkLab() {
        guard !checking else { return }
        guard let script = Bundle.main.path(forResource: "proxy_lab", ofType: "py") else {
            feedback("Local test unavailable", failed: true, lab: true)
            return
        }
        let proc = Process()
        let pipe = Pipe()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        proc.arguments = ["-I", "-B", script]
        proc.standardInput = FileHandle.nullDevice
        proc.standardOutput = pipe
        proc.standardError = FileHandle.nullDevice
        let token = UUID()
        pending = token
        checkingLab = true
        message = "Testing pinned cores on loopback…"
        do { try proc.run() } catch {
            pending = nil
            checkingLab = false
            feedback("Could not start local test", failed: true, lab: true)
            return
        }
        labTask = proc
        DispatchQueue.main.asyncAfter(deadline: .now() + 30) { [weak self] in
            guard let self, self.pending == token, self.checkingLab else { return }
            self.cancelCheck()
            self.feedback("Local test timed out", failed: true, lab: true)
        }
        DispatchQueue.global(qos: .userInitiated).async {
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()
            let report = try? JSONDecoder().decode(LabReport.self, from: data)
            let success = proc.terminationStatus == 0
            DispatchQueue.main.async {
                guard self.pending == token else { return }
                self.pending = nil
                self.checkingLab = false
                self.labTask = nil
                guard let report else {
                    self.feedback("Local test failed", failed: true, lab: true)
                    return
                }
                let methods = ["SOCKS5", "HTTP", "CONNECT"]
                let details = methods.map { name in
                    name + " · " + (report.passed.contains(name) ? "Passed" : report.stage == name ? "Failed" : "Not tested")
                }.joined(separator: "\n")
                if success && report.stage == "OK" && report.passed == methods {
                    self.feedback("Loopback passed · SOCKS5 / HTTP / CONNECT",
                                  details: details + "\nTemporary ports only. No external connection tested.")
                } else {
                    let hint = ["Xray","sing-box"].contains(report.stage)
                        ? "Check the pinned version in Settings → Network Cores."
                        : "Check local loopback access and try again."
                    self.feedback("Local test failed · " + report.stage, failed: true,
                                  details: details + "\n" + report.stage + " · " + hint, lab: true)
                }
            }
        }
    }

    func cancelCheck() {
        guard checking else { return }
        pending = nil
        if let proc = labTask {
            if proc.isRunning { proc.terminate() }
            labTask = nil
            checkingLab = false
            feedback("Local test cancelled")
        } else {
            feedback("Listener check cancelled")
        }
    }
    private let journal = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/GOST2GO/system-proxy.plist")
    private func fail(_ text: String) -> NSError { NSError(domain:"GOST2GO.SystemProxy",code:1,userInfo:[NSLocalizedDescriptionKey:text]) }
    private func preferences() throws -> SCPreferences {
        if authorization == nil {
            guard AuthorizationCreate(nil,nil,[],&authorization) == errAuthorizationSuccess else { throw fail("Authorization unavailable") }
        }
        guard let auth = authorization else { throw fail("Authorization unavailable") }
        guard let prefs = SCPreferencesCreateWithAuthorization(nil,"GOST2GO" as CFString,nil,auth) else { throw fail("Network preferences unavailable") }
        return prefs
    }
    private func list(_ prefs: SCPreferences) -> [SCNetworkService] {
        guard let set = SCNetworkSetCopyCurrent(prefs) else { return [] }
        return SCNetworkSetCopyServices(set) as? [SCNetworkService] ?? []
    }
    func refresh() {
        hasJournal = FileManager.default.fileExists(atPath: journal.path)
        recordedService = ""
        snapshot = .unavailable
        message = "Cannot read network preferences"
        services = []
        ids = [:]
        guard let prefs = SCPreferencesCreate(nil,"GOST2GO" as CFString,nil) else { return }
        for service in list(prefs) where SCNetworkServiceGetEnabled(service) {
            guard let name = SCNetworkServiceGetName(service) as String?,
                  let id = SCNetworkServiceGetServiceID(service) as String?,
                  let interface = SCNetworkServiceGetInterface(service),
                  let type = SCNetworkInterfaceGetInterfaceType(interface) as String?,
                  ["Ethernet", "IEEE80211"].contains(type) else { continue }
            ids[name] = id
        }
        services = ids.keys.sorted()
        if !services.contains(selected) { selected = services.count == 1 ? services[0] : "" }
        guard hasJournal else {
            snapshot = .unmanaged
            message = mode.rawValue
            return
        }
        guard let data = try? Data(contentsOf: journal),
              let record = try? PropertyListDecoder().decode(ProxyRecord.self, from: data) else {
            snapshot = .invalid
            message = "Unreadable recovery record. No settings changed."
            return
        }
        guard let service = list(prefs).first(where: { (SCNetworkServiceGetServiceID($0) as String?) == record.id }),
              let proto = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies) else {
            message = "Original service unavailable. Return to the original network location and refresh."
            return
        }
        recordedService = SCNetworkServiceGetName(service) as String? ?? "Network service"
        snapshot = record.snapshot(current: (SCNetworkProtocolGetConfiguration(proto) as NSDictionary?) ?? NSDictionary(),
                                   enabled: SCNetworkProtocolGetEnabled(proto))
        switch snapshot {
        case .managed(let saved):
            message = recordedService + " · " + saved.rawValue + " saved in macOS. Check listeners separately."
        case .original: message = recordedService + " · Original settings found. Finish recovery."
        case .conflict: message = recordedService + " · Settings changed externally. Restore blocked."
        default: message = "Invalid recovery record. No settings changed."
        }
    }

    // Refuse tunnel primary routes and connected macOS VPN services.
    private func checkNetwork(_ id: String) throws {
        guard let store = SCDynamicStoreCreate(nil, "GOST2GO" as CFString, nil, nil) else {
            throw fail("Cannot verify network state")
        }
        var found = false
        for family in ["IPv4", "IPv6"] {
            let key = "State:/Network/Global/" + family
            guard let state = SCDynamicStoreCopyValue(store, key as CFString) as? [String:Any],
                  let primary = state["PrimaryService"] as? String else { continue }
            guard primary == id, let name = state["PrimaryInterface"] as? String,
                  name.hasPrefix("en") else { throw fail("Another service or tunnel is primary") }
            found = true
        }
        guard found else { throw fail("Select the active Wi-Fi or Ethernet service") }
        guard let keys = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/[^/]+/(VPN|PPP|IPSec)$" as CFString) as? [String] else {
            throw fail("Cannot verify VPN state")
        }
        for key in keys {
            let state = SCDynamicStoreCopyValue(store, key as CFString) as? [String:Any]
            if (state?["Status"] as? NSNumber)?.intValue != 0 {
                throw fail("VPN or PPP service active or unknown")
            }
        }
        if let proxies = SCDynamicStoreCopyProxies(store) as NSDictionary? {
            _ = try ProxyRecord.plan(proxies, mode: mode)
        } else { throw fail("Cannot verify current proxies") }
    }

    func change(_ on: Bool, active: Bool) {
        guard !checking else { return }
        guard on else {
            refresh()
            guard snapshot.canRestore else { feedback("Recovery unavailable", failed: true, details: message); return }
            transact(nil)
            return
        }
        guard active, !hasJournal, snapshot == .unmanaged, let id = ids[selected],
              let script = Bundle.main.path(forResource: "proxycheck", ofType: "py") else {
            feedback("Start Xray and select an active service", failed: true)
            return
        }
        runCheck(script, mode: mode, activationID: id)
    }

    func checkListeners() {
        guard !checking, let choice = listenerMode,
              let script = Bundle.main.path(forResource: "proxycheck", ofType: "py") else { return }
        runCheck(script, mode: choice, activationID: nil)
    }

    private func runCheck(_ script: String, mode choice: ProxyMode, activationID: String?) {
        let token = UUID()
        pending = token
        message = "Checking local listeners…"
        DispatchQueue.global(qos: .userInitiated).async {
            let task = Process()
            task.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
            task.arguments = ["-I", "-B", script, choice.usesMixed ? "mixed" : "socks"]
            task.standardOutput = FileHandle.nullDevice
            task.standardError = FileHandle.nullDevice
            let ok: Bool
            do {
                try task.run()
                task.waitUntilExit()
                ok = task.terminationStatus == 0
            } catch { ok = false }
            let checked = ContinuousClock.now
            DispatchQueue.main.async {
                guard self.pending == token else { return }
                self.pending = nil
                guard self.listenerMode == choice else {
                    self.feedback("Configuration changed. Check again.", failed: true)
                    return
                }
                guard ok else {
                    self.feedback(choice.usesMixed ? "Check Xray + sing-box · 19081/19080" : "Check Xray SOCKS · 19081", failed: true)
                    return
                }
                guard let id = activationID else {
                    let ports = choice.usesMixed ? "19081 + 19080" : "19081"
                    self.feedback("Local SOCKS handshake passed · " + ports + " · Internet not tested")
                    return
                }
                guard self.ids[self.selected] == id, !self.hasJournal else {
                    self.feedback("Network service changed. Retry activation.", failed: true)
                    return
                }
                self.transact(id, checked: checked)
            }
        }
    }

    private func transact(_ requested: String?, checked: ContinuousClock.Instant? = nil) {
        do {
            let prefs = try preferences()
            guard SCPreferencesLock(prefs,false) else { throw fail("Network preferences busy or authorization denied") }
            defer { SCPreferencesUnlock(prefs) }
            SCPreferencesSynchronize(prefs)
            let saved = try requested == nil ? PropertyListDecoder().decode(ProxyRecord.self, from: Data(contentsOf: journal)) : nil
            guard let id = saved?.id ?? requested,
                  let service = list(prefs).first(where: { (SCNetworkServiceGetServiceID($0) as String?) == id }),
                  let proto = SCNetworkServiceCopyProtocol(service,kSCNetworkProtocolTypeProxies)
            else { throw fail("Network service unavailable") }
            let original = SCNetworkProtocolGetConfiguration(proto) as NSDictionary?
            let current = original ?? NSDictionary()
            let wasEnabled = SCNetworkProtocolGetEnabled(proto)
            let next: NSDictionary?
            let nextEnabled: Bool
            if let saved {
                let restore = try saved.recovery(current: current, enabled: wasEnabled)
                next = saved.absent == true ? nil : restore.original
                nextEnabled = saved.wasEnabled
                if !restore.changed {
                    // A previous commit may have succeeded while ApplyChanges failed.
                    guard SCPreferencesApplyChanges(prefs) else { throw fail("Apply failed. Recovery record retained") }
                    try FileManager.default.removeItem(at:journal)
                    refresh()
                    feedback("Previous settings restored")
                    return
                }
            } else {
                guard SCNetworkServiceGetEnabled(service), !FileManager.default.fileExists(atPath: journal.path)
                else { throw fail("Restore existing managed settings first") }
                guard let checked, checked.duration(to: .now) < .seconds(10) else {
                    throw fail("Listener check expired. Retry activation")
                }
                try checkNetwork(id)
                let updated = try ProxyRecord.plan(current, mode: mode)
                next = updated
                nextEnabled = true
                let record = ProxyRecord(id: id, before: try ProxyRecord.encode(current),
                                         applied: try ProxyRecord.encode(updated), wasEnabled: wasEnabled,
                                         absent: original == nil)
                try FileManager.default.createDirectory(at: journal.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions:0o700])
                try record.persist(to: journal)
            }
            guard SCNetworkProtocolSetConfiguration(proto, next as CFDictionary?),
                  SCNetworkProtocolSetEnabled(proto,nextEnabled), SCPreferencesCommitChanges(prefs)
            else { throw fail("Commit failed. Recovery record retained") }
            guard SCPreferencesApplyChanges(prefs) else {
                if saved == nil, SCNetworkProtocolSetConfiguration(proto, original as CFDictionary?),
                   SCNetworkProtocolSetEnabled(proto, wasEnabled), SCPreferencesCommitChanges(prefs),
                   SCPreferencesApplyChanges(prefs) {
                    try FileManager.default.removeItem(at: journal)
                    throw fail("Apply failed. Previous settings restored")
                }
                throw fail("Apply failed. Recovery record retained")
            }
            guard let verify = SCPreferencesCreate(nil, "GOST2GO verify" as CFString, nil),
                  let stored = list(verify).first(where: { (SCNetworkServiceGetServiceID($0) as String?) == id }),
                  let settings = SCNetworkServiceCopyProtocol(stored, kSCNetworkProtocolTypeProxies),
                  SCNetworkProtocolGetEnabled(settings) == nextEnabled,
                  ((SCNetworkProtocolGetConfiguration(settings) as NSDictionary?) ?? NSDictionary()).isEqual(next ?? NSDictionary())
            else { throw fail("Could not verify saved settings. Recovery record retained") }
            if saved != nil { try FileManager.default.removeItem(at:journal) }
            refresh()
            feedback(saved == nil ? mode.rawValue + " · localhost" : "Previous settings restored")
        } catch { refresh(); feedback("Proxy settings failed", failed: true, details: error.localizedDescription) }
    }
}
