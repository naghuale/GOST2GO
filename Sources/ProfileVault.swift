import Foundation
import Security
import Darwin

// A new immutable account per version. Never replace or delete a prior backup.
protocol ProfileSecrets {
    func put(_ data: Data, account: String) throws
    func get(account: String) throws -> Data
}

struct VaultFailure: LocalizedError {
    let errorDescription: String?
    init(_ text: String) { errorDescription = text }
}

struct KeychainProfiles: ProfileSecrets {
    var service = "local.gost2go.client.profile.v1"
    var label = "GOST2GO profile"
    private func query(_ id: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: id,
         kSecAttrSynchronizable as String: false]
    }

    func put(_ data: Data, account: String) throws {
        var item = query(account)
        item[kSecValueData as String] = data
        item[kSecAttrLabel as String] = label + " · " + account
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw VaultFailure("Keychain write failed (\(status))") }
    }

    func get(account: String) throws -> Data {
        var item = query(account)
        item[kSecReturnData as String] = true
        item[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(item as CFDictionary, &result)
        guard status == errSecSuccess, let bytes = result as? Data else {
            throw VaultFailure("Keychain unavailable (\(status)). Keep the profile reference.")
        }
        return bytes
    }
}

struct ProfileVault {
    let home: URL
    let secrets: ProfileSecrets
    init(home: URL, secrets: ProfileSecrets = KeychainProfiles()) {
        self.home = home
        self.secrets = secrets
    }

    private func file(_ host: String, _ ext: String) throws -> URL {
        let folder = home.appendingPathComponent("profiles")
        guard host.range(of: "^[A-Za-z0-9.-]+(~[1-9][0-9]*)?$", options: .regularExpression) != nil,
              host != ".", host != "..",
              try folder.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink == false
        else { throw VaultFailure("Invalid profile location") }
        return folder.appendingPathComponent(host + "." + ext)
    }

    private func read(_ url: URL) throws -> Data {
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw VaultFailure("Cannot open profile safely") }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_uid == getuid(), info.st_size > 0, info.st_size <= 1_048_576,
              let data = try handle.read(upToCount: Int(info.st_size)), data.count == info.st_size
        else { throw VaultFailure("Unsupported profile file") }
        return data
    }

    private func publish(_ bytes: Data, to target: URL) throws {
        let temp = target.deletingLastPathComponent().appendingPathComponent(UUID().uuidString)
        let fd = open(temp.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw VaultFailure("Cannot create private file") }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? FileManager.default.removeItem(at: temp) }
        try handle.write(contentsOf: bytes)
        try handle.synchronize()
        try handle.close()
        guard link(temp.path, target.path) == 0 else { throw VaultFailure("Destination exists or cannot be created") }
        guard try read(target) == bytes else { throw VaultFailure("File verification failed") }
    }

    private func account(_ marker: Data) throws -> String {
        guard let id = String(data: marker, encoding: .utf8), UUID(uuidString: id)?.uuidString == id
        else { throw VaultFailure("Invalid Keychain reference") }
        return id
    }

    func exportData(_ host: String, protected: Bool) throws -> Data {
        let data: Data
        if protected {
            data = try secrets.get(account: account(read(file(host, "vault"))))
        } else {
            data = try read(file(host, "json"))
        }
        guard ProfileDetails.parse(data, host: host) != nil else { throw VaultFailure("Profile mismatch") }
        return data
    }

    func details(_ host: String) throws -> ProfileDetails {
        let id = try account(read(file(host, "vault")))
        guard let projection = ProfileDetails.parse(try secrets.get(account: id), host: host)
        else { throw VaultFailure("Keychain profile mismatch") }
        return projection
    }

    func transfer(_ host: String, restore: Bool) throws {
        let lock = open(home.appendingPathComponent("lock").path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard lock >= 0 else { throw VaultFailure("Profile lock unavailable") }
        defer { close(lock) }
        guard flock(lock, LOCK_EX | LOCK_NB) == 0 else { throw VaultFailure("Engine busy") }
        let active = try read(home.appendingPathComponent("xray.json"))
        guard let config = try JSONSerialization.jsonObject(with: active) as? [String:Any],
              let outputs = config["outbounds"] as? [[String:Any]], outputs.count == 1,
              let proto = outputs[0]["protocol"] as? String else { throw VaultFailure("Unknown active configuration") }
        if proto != "blackhole" {
            guard let settings = outputs[0]["settings"] as? [String:Any],
                  let rows = (settings["vnext"] ?? settings["servers"]) as? [[String:Any]], rows.count == 1,
                  let address = rows[0]["address"] as? String,
                  address.caseInsensitiveCompare(host.components(separatedBy: "~")[0]) != .orderedSame
            else { throw VaultFailure("Select another active profile first") }
        }
        let source = try file(host, "json"), marker = try file(host, "vault")
        if restore {
            let ref = try read(marker)
            let data = try secrets.get(account: account(ref))
            guard ProfileDetails.parse(data, host: host) != nil else { throw VaultFailure("Keychain profile mismatch") }
            if !FileManager.default.fileExists(atPath: source.path) { try publish(data, to: source) }
            // Also finishes a transfer interrupted after publishing the second file.
            guard try read(source) == data, try read(marker) == ref else {
                throw VaultFailure("Different local copy found. Both copies retained.")
            }
            try FileManager.default.removeItem(at: marker)
        } else {
            let data = try read(source)
            guard !FileManager.default.fileExists(atPath: marker.path),
                  ProfileDetails.parse(data, host: host) != nil else { throw VaultFailure("Unsupported or protected profile") }
            let id = UUID().uuidString
            try secrets.put(data, account: id)
            guard try secrets.get(account: id) == data else { throw VaultFailure("Backup verification failed") }
            let ref = Data(id.utf8)
            try publish(ref, to: marker)
            guard try read(source) == data, try read(marker) == ref,
                  try read(home.appendingPathComponent("xray.json")) == active else {
                throw VaultFailure("Files changed. Both copies retained.")
            }
            try FileManager.default.removeItem(at: source)
        }
    }
}
