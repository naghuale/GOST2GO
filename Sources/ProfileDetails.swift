import SwiftUI
import Foundation
import CryptoKit

    struct MultiNode: Decodable, Equatable {
        static let labels = ["tuic":"TUIC","vless":"REALITY","wireguard":"WireGuard","hysteria2":"Hysteria2"]
        var title: String? { Self.labels[kind] }
        var transport: String { kind == "vless" ? "TCP" : kind == "wireguard" ? "UDP" : "QUIC" }
        var security: String { kind == "vless" ? "REALITY" : kind == "wireguard" ? "WireGuard" : "TLS 1.3" }
        var auth: String { ["tuic":"UUID + password","vless":"UUID","wireguard":"X25519"][kind] ?? "Password" }
        var symbol: String { ["tuic":"waveform.path.ecg","vless":"lock.shield","wireguard":"shield.lefthalf.filled"][kind] ?? "bolt.horizontal.circle" }
        let kind, host: String
        let port: Int
    }

// Only this projection leaves the reader. Never pass the original JSON to SwiftUI.
struct ProfileDetails: Identifiable {
    let host, kind, transport, security, sni, fingerprint, alpn, authentication, filteredJSON: String
    var cipher: String? = nil
    let clientCertificate: Bool
    let validity: CertificateWindow?
    let certificateID: String?
    static func identityID(_ chain: [String]) -> String {
        SHA256.hash(data: Data(chain.joined().utf8)).map { String(format: "%02x", $0) }.joined()
    }
    let port: Int
    let id: String
    var summary: String { "\(kind)  ·  \(transport)  ·  :\(port)  ·  \(clientCertificate ? "mTLS" : security)" }

    static func load(home: URL, host: String) -> Self? {
        guard host.range(of: "^[a-zA-Z0-9.-]+(~[1-9][0-9]*)?$", options: .regularExpression) != nil else { return nil }
        let folder = home.appendingPathComponent("profiles")
        let path = folder.appendingPathComponent(host + ".json")
        guard (try? folder.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == false,
              let file = try? path.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey]),
              file.isRegularFile == true, file.isSymbolicLink == false, let size = file.fileSize,
              size <= 1_048_576, let data = try? Data(contentsOf: path) else { return nil }
        return parse(data, host: host)
    }

    static func parse(_ data: Data, host: String) -> Self? {
        typealias Object = [String:Any]
        guard let config = try? JSONSerialization.jsonObject(with: data) as? Object,
              let outputs = config["outbounds"] as? [Object], outputs.count == 1,
              let ob = outputs.first, let proto = ob["protocol"] as? String,
              let kind = ["vmess":"VMess", "shadowsocks":"Shadowsocks", "vless":"VLESS", "trojan":"Trojan", "socks":"SOCKS5", "http":"HTTP"][proto],
              let settings = ob["settings"] as? Object else { return nil }
        let key = ["vless","vmess"].contains(proto) ? "vnext" : "servers"
        guard let rows = settings[key] as? [Object], rows.count == 1, let row = rows.first,
              let address = row["address"] as? String, address.lowercased() == host.components(separatedBy: "~")[0].lowercased(),
              let port = row["port"] as? Int, (1...65535).contains(port) else { return nil }
        if let meta = config["gostMulti"] as? Object {
            guard proto == "socks", address == "127.0.0.1",
                  let data = try? JSONSerialization.data(withJSONObject:meta),
                  let node = try? JSONDecoder().decode(MultiNode.self,from:data),
                  let label = node.title, (1...65535).contains(node.port) else { return nil }
            let safe = ["protocol":label,"host":node.host,"port":String(node.port)]
            guard let filtered = try? JSONSerialization.data(withJSONObject:safe,options:.prettyPrinted) else { return nil }
            return Self(host:node.host,kind:label,transport:node.transport,
                        security:node.security,sni:"—",fingerprint:"—",alpn:"—",
                        authentication:node.auth,filteredJSON:String(decoding:filtered,as:UTF8.self),
                        clientCertificate:false,validity:nil,certificateID:nil,port:node.port,id:host)
        }
        let stream = ob["streamSettings"] as? Object ?? [:]
        let network = stream["network"] as? String ?? "tcp"
        let security = stream["security"] as? String ?? "none"
        guard ["tcp","raw","ws","xhttp"].contains(network), ["none","tls"].contains(security) else { return nil }
        let tls = stream["tlsSettings"] as? Object ?? [:]
        let clientCertificate = !(tls["certificates"] as? [Object] ?? []).isEmpty
        let chain = (tls["certificates"] as? [Object])?.first?["certificate"] as? [String]
        let certificateID = chain.map(identityID)
        let auth: String
        switch proto {
        case "vmess","vless": auth = "UUID"
        case "shadowsocks","trojan": auth = "Password"
        default: auth = (row["users"] as? [Object] ?? []).isEmpty ? "None" : "Username + password"
        }
        let usesTLS = security == "tls"
        let insecure = tls["allowInsecure"] as? Bool == true
        var safeStream: Object = ["network": network, "security": security]
        var safeTLS: Object = [:]
        if usesTLS {
            for field in ["serverName", "fingerprint"] {
                if let value = tls[field] as? String, value.range(of: "^[A-Za-z0-9._:-]{1,253}$", options: .regularExpression) != nil {
                    safeTLS[field] = value
                }
            }
            if let values = tls["alpn"] as? [String] {
                safeTLS["alpn"] = values.filter { ["h2","http/1.1","h3","http/1.0"].contains($0) }
            }
            if insecure { safeTLS["allowInsecure"] = true }
            if clientCertificate {
                safeTLS["certificates"] = [["certificate": "[hidden]", "key": "[hidden]",
                    "chainPEMSHA256": certificateID ?? "unknown"]]
            }
            safeStream["tlsSettings"] = safeTLS
        }
        var safe: Object = ["protocol": proto, "settings": [key: [["address": address, "port": port] as Object]]]
        if proto == "shadowsocks" {
            guard let method = row["method"] as? String,
                  ["aes-128-gcm","aes-256-gcm","chacha20-ietf-poly1305"].contains(method),
                  ob["streamSettings"] == nil else { return nil }
            safe["settings"] = [key:[["address":address,"port":port,"method":method] as Object]]
        }
        if ob["streamSettings"] != nil { safe["streamSettings"] = safeStream }
        guard let json = try? JSONSerialization.data(withJSONObject: safe, options: [.prettyPrinted,.sortedKeys,.withoutEscapingSlashes]) else { return nil }
        let protocols = (safeTLS["alpn"] as? [String] ?? []).joined(separator: ", ")
        return Self(host: address, kind: kind, transport: network.uppercased(),
                    security: proto == "shadowsocks" ? "AEAD" : usesTLS ? (insecure ? "TLS · unverified" : "TLS") : "No TLS",
                    sni: safeTLS["serverName"] as? String ?? "—",
                    fingerprint: safeTLS["fingerprint"] as? String ?? "—",
                    alpn: protocols.isEmpty ? "—" : protocols, authentication: auth,
                    filteredJSON: String(decoding: json, as: UTF8.self),
                    cipher: proto == "shadowsocks" ? row["method"] as? String : nil, clientCertificate: clientCertificate, validity: CertificateWindow.leaf(chain), certificateID: certificateID, port: port, id: host)
    }
}

private final class InspectorState: ObservableObject {
    @Published var json = false
    @Published var certificateOpen = false
}

struct ProfileInspector: View {
    let profile: ProfileDetails
    let reveal: (() -> Void)?
    let close: () -> Void
    var export: (() async -> ProfileShare?)? = nil
    var manageIdentity: AnyView? = nil
    @StateObject private var state = InspectorState()
    @Environment(\.diagnose) private var diagnose

    private func field(_ icon: String, _ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Label(LocalizedStringKey(label), systemImage: icon).foregroundStyle(.secondary).font(.caption)
            if label == "Authentication" {
                Text(LocalizedStringKey(value)).font(.body.monospaced()).lineLimit(2)
            } else {
                Text(value).font(.body.monospaced()).lineLimit(2).textSelection(.enabled).help(value)
            }
        }.frame(maxWidth: .infinity, alignment: .leading)
    }

    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        VStack(alignment: .leading, spacing: 18) {
            HStack(spacing: 18) {
                ZStack {
                    Ellipse().stroke(.cyan.opacity(0.35)).frame(width: 92, height: 36).rotationEffect(.degrees(-28))
                    Circle().fill(RadialGradient(colors: [.white, .cyan, Color(red: 0.02, green: 0.26, blue: 0.42), NexusTheme.canvas],
                                                 center: .topLeading, startRadius: 0, endRadius: 65))
                        .overlay(Circle().strokeBorder(.cyan.opacity(0.65))).frame(width: 60, height: 60)
                        .shadow(color: .cyan.opacity(0.35), radius: 12)
                    Image(systemName: "server.rack").font(.title2).foregroundStyle(.white)
                }.frame(width: 88, height: 76)
                VStack(alignment: .leading, spacing: 6) {
                    Text("SAVED PROFILE").font(.caption.monospaced()).tracking(1.6).foregroundStyle(.cyan)
                    Text(profile.host).font(.title2.bold()).lineLimit(2).textSelection(.enabled).help(profile.host)
                    HStack(spacing:13) {
                        if profile.security == "AEAD" {
                            Label("AEAD",systemImage:"shield.lefthalf.filled").foregroundStyle(NexusTheme.accent)
                        } else if profile.security == "TLS" {
                            Label { Text("TLS") } icon: { InstrumentIcon(symbol:"lock.shield",tint:NexusTheme.signal,size:17) }.foregroundStyle(NexusTheme.signal)
                        } else {
                            Button {
                                close()
                                let issue = HealthIssue(source:"TLS",message:profile.security == "No TLS" ? "No TLS" : "TLS verification disabled",critical:true)
                                DispatchQueue.main.async { diagnose(issue) }
                            } label: { Label(uiText(profile.security) + " ›",systemImage:"exclamationmark.triangle").foregroundStyle(Color.orange) }
                            .buttonStyle(.plain)
                        }
                        if profile.clientCertificate {
                            let tone = (profile.validity?.tone ?? .warning).tone
                            Button { state.certificateOpen.toggle() } label: {
                                Label("mTLS",systemImage:"checkmark.seal.fill")
                                    .foregroundStyle(tone).shadow(color:tone.opacity(0.35),radius:3)
                                    .padding(.vertical,4).contentShape(Rectangle())
                            }.buttonStyle(.plain).help("Certificate details")
                                .popover(isPresented:$state.certificateOpen) { CertificateInfo(profile:profile) { issue in
                                    state.certificateOpen = false
                                    close()
                                    DispatchQueue.main.async { diagnose(issue) }
                                } }
                        }
                    }.font(.caption.monospaced().weight(.medium))
                }
                Spacer()
            }
            Picker("View", selection: $state.json) {
                Text("Connection").tag(false)
                Text("Filtered JSON").tag(true)
            }.pickerStyle(.segmented).labelsHidden()
            Group {
                if state.json {
                    ScrollView([.vertical, .horizontal]) {
                        Text(profile.filteredJSON).font(.system(.callout, design: .monospaced))
                            .foregroundStyle(NexusTheme.accent).textSelection(.enabled).padding(18)
                    }
                } else {
                    VStack(spacing: 16) {
                        HStack { field("point.3.connected.trianglepath.dotted", "Protocol", profile.kind); field("arrow.left.arrow.right", "Transport", profile.transport) }
                        Divider()
                        HStack { field("number", "Port", String(profile.port)); field("key", "Authentication", profile.authentication) }
                        Divider()
                        if let cipher = profile.cipher {
                            HStack { field("shield.lefthalf.filled","Security","AEAD"); field("key.horizontal","Cipher",cipher) }
                        } else {
                            HStack { field("lock.shield", "Security", profile.security); field("globe", "Server name · SNI", profile.sni) }
                            Divider()
                            HStack { field("touchid", "Fingerprint", profile.fingerprint); field("list.bullet", "ALPN", profile.alpn) }
                        }
                    }.padding(20)
                }
            }.frame(maxWidth: .infinity, minHeight: 296, maxHeight: 296).nexusPanel()
            HStack {
                Label("Credentials hidden", systemImage: "eye.slash").font(.caption).foregroundStyle(.secondary)
                Spacer()
                if let manageIdentity { manageIdentity }
                if let export { ProfileShareButton(clientCertificate:profile.clientCertificate, load: export) }
                if let reveal { Button("Show in Finder", action: reveal) }
                else { Label("Keychain", systemImage: "lock.fill").foregroundStyle(.cyan) }
                Button("Done", action: close).buttonStyle(CyberButton(kind: .primary)).keyboardShortcut(.defaultAction)
            }
        }.padding(24).frame(width: 580).background(NexusTheme.canvas)
            .foregroundStyle(.white).tint(NexusTheme.accent).preferredColorScheme(.dark)
    }
}
