import Foundation

enum ProxyMode: String, CaseIterable {
    case socks = "SOCKS5"
    case web = "HTTP + HTTPS"
    case all = "HTTP + HTTPS + SOCKS5"

    var usesMixed: Bool { self != .socks }
    var protocols: [String] {
        switch self {
        case .socks: return ["SOCKS"]
        case .web: return ["HTTP", "HTTPS"]
        case .all: return ["HTTP", "HTTPS", "SOCKS"]
        }
    }
}

// A preference snapshot never certifies a running listener or internet access.
enum ProxySnapshot: Equatable {
    case unmanaged, managed(ProxyMode), original, conflict, unavailable, invalid

    var canRestore: Bool {
        switch self {
        case .managed, .original: return true
        default: return false
        }
    }

    var label: String {
        switch self {
        case .unmanaged: return "Not managed"
        case .managed(let mode): return "Saved · " + mode.rawValue
        case .original: return "Finish restore"
        case .conflict: return "Conflict"
        case .unavailable: return "Unavailable"
        case .invalid: return "Invalid record"
        }
    }
}

struct ProxyError: LocalizedError {
    let errorDescription: String?
    init(_ text: String) { errorDescription = text }
}

// Keep the four fields of the original SOCKS-only journal readable.
struct ProxyRecord: Codable {
    let id: String
    let before, applied: Data
    let wasEnabled: Bool
    var absent: Bool? = nil

    func persist(to journal: URL) throws {
        let data = try PropertyListEncoder().encode(self)
        let temp = journal.deletingLastPathComponent().appendingPathComponent(UUID().uuidString)
        let fd = open(temp.path, O_WRONLY | O_CREAT | O_EXCL, 0o600)
        guard fd >= 0 else { throw ProxyError("Cannot create recovery record") }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? FileManager.default.removeItem(at: temp) }
        try file.write(contentsOf: data)
        try file.synchronize()
        try file.close()
        // Atomic publication without replacing a concurrent or dangling journal.
        try FileManager.default.linkItem(at: temp, to: journal)
        guard try Data(contentsOf: journal) == data else { throw ProxyError("Recovery verification failed") }
    }

    static func encode(_ dictionary: NSDictionary) throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: dictionary, format: .binary, options: 0)
    }

    static func decode(_ data: Data) throws -> NSDictionary {
        guard let dict = try PropertyListSerialization.propertyList(from: data, format: nil) as? NSDictionary
        else { throw ProxyError("Invalid recovery record") }
        return dict
    }

    static func plan(_ current: NSDictionary, mode: ProxyMode) throws -> NSDictionary {
        for key in ["HTTPEnable", "HTTPSEnable", "SOCKSEnable", "ProxyAutoConfigEnable",
                    "ProxyAutoDiscoveryEnable", "FTPEnable", "RTSPEnable", "GopherEnable"] {
            if let value = current[key], (value as? NSNumber)?.boolValue != false {
                throw ProxyError("Existing proxy, PAC or auto-discovery settings")
            }
        }
        return applying(current, mode: mode)
    }

    private static func applying(_ current: NSDictionary, mode: ProxyMode) -> NSDictionary {
        let next = current.mutableCopy() as! NSMutableDictionary
        for name in mode.protocols {
            next[name + "Enable"] = 1
            next[name + "Proxy"] = "127.0.0.1"
            next[name + "Port"] = name == "SOCKS" ? 19081 : 19080
        }
        return next
    }

    func snapshot(current: NSDictionary, enabled: Bool) -> ProxySnapshot {
        guard let old = try? Self.decode(before), let managed = try? Self.decode(applied),
              absent != true || old.count == 0,
              let mode = ProxyMode.allCases.first(where: { candidate in
                  guard let expected = try? Self.plan(old, mode: candidate) else { return false }
                  return managed.isEqual(expected)
              }) else { return .invalid }
        if current.isEqual(old) && enabled == wasEnabled { return .original }
        if current.isEqual(managed) && enabled { return .managed(mode) }
        return .conflict
    }

    func recovery(current: NSDictionary, enabled: Bool) throws -> (original: NSDictionary, changed: Bool) {
        switch snapshot(current: current, enabled: enabled) {
        case .original: return (try Self.decode(before), false)
        case .managed: return (try Self.decode(before), true)
        case .conflict: throw ProxyError("Settings changed externally. Recovery record retained")
        default: throw ProxyError("Invalid managed settings. Recovery record retained")
        }
    }

    static func requiresRestore(_ core: String, _ action: String) -> Bool {
        if core == "tun" { return action == "start" }
        return ["xray", "sing-box"].contains(core) &&
            ["stop", "restart", "pin", "rollback", "deny", "allow"].contains(action)
    }
}
