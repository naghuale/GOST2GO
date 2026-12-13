import Foundation

struct SubscriptionRecord: Codable {
    let name: String
    let hash: String
}

struct SubscriptionFeed: Codable {
    let records: [String:SubscriptionRecord]
    let account: String?
    let updated: Date
}

struct SubscriptionPlan: Decodable {
    struct Row: Decodable {
        let endpoint, name, status: String
    }
    let rows: [Row]
    let records: [String:SubscriptionRecord]
    let token: String
}

struct SubscriptionRequest: Encodable {
    let text: String
    let previous: [String:SubscriptionRecord]
    var token: String?
}

final class SubscriptionDownload: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    static func fetch(_ address: String, configuration config:URLSessionConfiguration = .ephemeral) async throws -> String {
        guard let url = URL(string:address), url.scheme?.lowercased() == "https",
              url.host != nil, url.user == nil, url.password == nil, url.fragment == nil,
              address.utf8.count <= 8192 else { throw URLError(.badURL) }
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.urlCredentialStorage = nil
        config.timeoutIntervalForResource = 25
        let session = URLSession(configuration:config, delegate:SubscriptionDownload(), delegateQueue:nil)
        defer { session.invalidateAndCancel() }
        let (bytes,response) = try await session.bytes(from:url)
        guard (response as? HTTPURLResponse)?.statusCode == 200,
              response.expectedContentLength <= 1048576 else { throw URLError(.badServerResponse) }
        var data = Data()
        for try await byte in bytes {
            guard data.count < 1048576 else { throw URLError(.dataLengthExceedsMaximum) }
            data.append(byte)
        }
        guard let text = String(data:data,encoding:.utf8) else { throw URLError(.cannotDecodeContentData) }
        return text
    }
}

@MainActor final class SubscriptionEditor: ObservableObject {
    @Published var selected = ""
    @Published var name = ""
    @Published var online = false
    @Published var address = ""
    @Published var remember = false
    @Published var pasted = ""
    @Published var busy = false
    @Published var error = ""
    @Published var plan: SubscriptionPlan?
    private var snapshot = ""
    private let vault = KeychainProfiles(service:"local.gost2go.subscriptions.v1", label:"GOST2GO subscription")
    var title: String { selected.isEmpty ? name.trimmingCharacters(in:.whitespacesAndNewlines) : selected }

    func reset(_ feed: SubscriptionFeed?) {
        plan = nil
        error = ""
        address = ""
        pasted = ""
        snapshot = ""
        remember = false
        online = feed?.account != nil
    }

    func process(_ model:ControlModel, _ groups:ProfileGroups) async {
        guard !busy, !model.busy else { return }
        busy = true
        defer { busy = false }
        let group = title
        let old = groups.feeds[group]
        let applying = plan != nil
        guard !group.isEmpty, group.count <= 32, !group.contains("://"),
              !group.contains(where: { $0.isNewline }),
              selected.isEmpty ? !(groups.names + ["All profiles"]).contains(where: { $0.caseInsensitiveCompare(group) == .orderedSame }) : old != nil
        else { error = "Choose a unique group name"; return }
        error = ""
        var account = old?.account
        do {
            if !applying {
                if online {
                    error = "Check HTTPS link or Keychain access"
                    var source = address
                    if source.isEmpty, let account {
                        source = String(decoding:try vault.get(account:account),as:UTF8.self)
                    }
                    snapshot = try await SubscriptionDownload.fetch(source)
                } else { snapshot = pasted }
            }
            guard !snapshot.isEmpty, snapshot.utf8.count <= 1048576,
                  let path = Bundle.main.path(forResource:"subscriptions",ofType:"py") else {
                error = "Empty or oversized subscription"; return
            }
            let request = SubscriptionRequest(text:snapshot,previous:old?.records ?? [:],token:plan?.token)
            let input = String(decoding:try JSONEncoder().encode(request),as:UTF8.self)
            error = applying ? "Could not apply. Check Xray and refresh preview." : "Unsupported or ambiguous subscription"
            let result = try await Task.detached(priority:.utility) {
                let output = try model.invoke("/usr/bin/python3",["-I","-B",path],input:input)
                return try JSONDecoder().decode(SubscriptionPlan.self,from:Data(output.utf8))
            }.value
            error = ""
            if applying {
                var linkFailed = false
                if online && !address.isEmpty {
                    account = nil
                    if remember {
                        let id = UUID().uuidString
                        do {
                            try vault.put(Data(address.utf8),account:id)
                            account = id
                        } catch { linkFailed = true }
                    }
                }
                groups.sync(group,result,account:account)
                reset(nil)
                if linkFailed {
                    selected = group
                    error = "Imported. Link could not be saved to Keychain."
                } else { groups.subscribing = false }
                model.command()
            } else { plan = result }
        } catch { if applying { plan = nil } }
    }
}
