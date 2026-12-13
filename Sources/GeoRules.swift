import SwiftUI

final class GeoDraft: ObservableObject {
    @Published var groups = [String]()
    @Published var group = "PRIVATE"
    @Published var action = "PROXY"
    @Published var transport = "off"
    @Published var family = "auto"
    @Published var resolver = ""
    @Published var error = ""
    @Published var busy = false
}

struct GeoRules: View {
    @ObservedObject var model: ControlModel
    let original: String
    let insert: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @StateObject private var form = GeoDraft()
    private var existingDNS: Bool {
        original.range(of: #"(?im)^\s*\[dns\]\s*$"#, options: .regularExpression) != nil
    }
    private var resolve: Bool { existingDNS || form.transport != "off" }
    private var resolverHint: String {
        switch form.transport {
        case "tls": return "DNS over TLS · Certificate must cover the IP. No plaintext fallback."
        case "https": return "DNS over HTTPS · /dns-query · Certificate must cover the IP."
        default: return "TCP · Unencrypted between proxy and resolver."
        }
    }
    private var rule: String {
        "GEOIP," + form.group + "," + form.action + (resolve ? "" : ",no-resolve")
    }

    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                CyberTitle("GEOIP & DNS", "globe")
                Spacer()
                CyberBadge("Draft only", .selected)
            }
            HStack(spacing: 14) {
                SignalDial(icon: "globe", active: !form.groups.isEmpty)
                VStack(alignment: .leading) {
                    Text("Local GeoIP database").font(.headline)
                    Text("\(uiText("Pinned Xray")) · \(form.groups.count) \(uiText("groups"))").font(NexusTheme.metric).foregroundStyle(NexusTheme.muted)
                }
                Spacer()
                Picker("Group", selection: $form.group) {
                    if form.groups.isEmpty { Text("—").tag(form.group) }
                    ForEach(form.groups, id: \.self) { Text($0).tag($0) }
                }.frame(width: 212)
            }.padding(14).nexusPanel()
            Picker("Route", selection: $form.action) {
                ForEach(["PROXY","DIRECT","REJECT"], id: \.self) { Text($0).tag($0) }
            }.pickerStyle(.segmented)
            VStack(alignment: .leading, spacing: 10) {
                Label("DNS for routing", systemImage: "network").foregroundStyle(NexusTheme.accent)
                if existingDNS {
                    Text("Uses the existing [DNS] section. Edit the resolver in the rule editor.")
                } else {
                    Picker("Resolution", selection: $form.transport) {
                        Text("IP only").tag("off")
                        Text("TCP · 53").tag("tcp")
                        Text("DoH · 443").tag("https")
                        Text("DoT · 853").tag("tls")
                    }.labelsHidden().pickerStyle(.segmented)
                    if resolve {
                        HStack {
                            TextField("Public resolver IP", text: $form.resolver).nexusInput()
                            Picker("Family", selection: $form.family) {
                                Text("Auto").tag("auto")
                                Text("IPv4").tag("ipv4")
                                Text("IPv6").tag("ipv6")
                            }.frame(width: 132)
                        }
                        Text(resolverHint).foregroundStyle(NexusTheme.warning)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                Text(resolve ? "Xray may resolve domains through the proxy for all IP rules. If DNS fails, later rules can still match. Incompatible with no-resolve. macOS DNS stays unchanged." : "Match numeric IPs only. Hostnames skip this rule. No DNS requests for matching.")
                    .foregroundStyle(NexusTheme.muted).fixedSize(horizontal: false, vertical: true)
            }.padding(14).frame(maxWidth: .infinity, alignment: .leading).nexusPanel()
            VStack(alignment: .leading, spacing: 6) {
                Text(rule).font(NexusTheme.metric).foregroundStyle(NexusTheme.accent)
                Text("Inserted before FINAL. Earlier matches take priority.").font(.caption)
            }.frame(maxWidth: .infinity, alignment: .leading).padding().background(SignalGrid()).nexusPanel()
            if !form.error.isEmpty {
                ScrollView { Text(uiText(form.error)).textSelection(.enabled).foregroundStyle(NexusTheme.warning) }.frame(maxHeight: 65)
            }
            HStack {
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Spacer()
                if form.busy { ProgressView().controlSize(.small) }
                Button("Add to draft") { request(false) }.buttonStyle(CyberButton(kind: .primary))
                    .disabled(form.groups.isEmpty || (!existingDNS && resolve && form.resolver.isEmpty))
            }
        }.disabled(form.busy).padding(20).frame(width: 540).background(NexusTheme.canvas)
            .onAppear { request(true) }
    }

    private func request(_ listing: Bool) {
        guard let helper = Bundle.main.path(forResource: "configui", ofType: "py") else {
            form.error = "Missing configuration helper"
            return
        }
        let address = form.resolver.trimmingCharacters(in: .whitespacesAndNewlines)
        let args = listing ? ["geo-list"] : ["add-geo", form.group, form.action, form.transport,
                                             form.transport == "off" ? "" : address, form.family]
        form.busy = true
        form.error = ""
        DispatchQueue.global(qos: .userInitiated).async {
            let response = Result {
                try model.invoke("/usr/bin/python3", ["-I","-B",helper] + args, input: listing ? "" : original)
            }
            DispatchQueue.main.async {
                form.busy = false
                switch response {
                case .failure(let error): form.error = error.localizedDescription
                case .success(let value):
                    if listing {
                        form.groups = value.components(separatedBy: .newlines).filter { !$0.isEmpty }
                        if !form.groups.contains(form.group) { form.group = form.groups.first ?? "" }
                        if form.groups.isEmpty { form.error = "No supported groups in geoip.dat" }
                    } else {
                        insert(value + "\n")
                        dismiss()
                    }
                }
            }
        }
    }
}
