import Foundation
import Security

enum IdentityLibrary {
    static let store = KeychainProfiles(service: "local.gost2go.client.identity.v1", label: "GOST2GO mTLS")
    static func list() throws -> [String] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: store.service,
            kSecAttrSynchronizable as String: false,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let rows = result as? [[String:Any]] else {
            throw VaultFailure("Cannot read Keychain list")
        }
        return rows.compactMap { $0[kSecAttrAccount as String] as? String }
            .filter { $0.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil }.sorted()
    }

    static func remove(_ id: String) throws {
        guard id.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else {
            throw VaultFailure("Invalid certificate identifier")
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: store.service,
            kSecAttrSynchronizable as String: false,
            kSecAttrAccount as String: id
        ]
        guard SecItemDelete(query as CFDictionary) == errSecSuccess else {
            throw VaultFailure("Could not delete the Keychain copy")
        }
    }

    static func save(_ data: Data, id: String, secrets: ProfileSecrets = store) throws {
        typealias Object = [String:Any]
        guard let config = try JSONSerialization.jsonObject(with: data) as? Object,
              let ob = (config["outbounds"] as? [Object])?.first,
              let stream = ob["streamSettings"] as? Object,
              let tls = stream["tlsSettings"] as? Object,
              let entries = tls["certificates"] as? [Object], entries.count == 1,
              let certs = entries[0]["certificate"] as? [String], !certs.isEmpty,
              let keys = entries[0]["key"] as? [String], keys.count == 1,
              ProfileDetails.identityID(certs) == id else { throw VaultFailure("Check the current certificate") }
        let bytes = try JSONSerialization.data(withJSONObject: ["certificate":certs,"key":keys])
        // The production store is add-only. Reuse an existing verified record.
        if (try? secrets.get(account: id)) == nil {
            try secrets.put(bytes, account: id)
        }
        let saved = try secrets.get(account: id)
        guard let entry = try JSONSerialization.jsonObject(with: saved) as? [String:[String]],
              entry["certificate"] == certs, entry["key"] == keys else {
            throw VaultFailure("Keychain copy differs. Existing entry retained.")
        }
    }
}
