import SwiftUI

struct Resolver: Decodable {
    let suffix, ip, scheme, url: String
    var protocolName: String { scheme == "tls" ? "DoT" : scheme == "https" ? "DoH" : "TCP" }
    var color: Color { scheme == "tcp" ? NexusTheme.warning : NexusTheme.accent }
}

private struct ResolverList: Decodable {
    let servers:[Resolver]
    let family:String
}

private final class ResolverDraft: ObservableObject {
    @Published var servers = [Resolver]()
    @Published var selected = ""
    @Published var suffix = ""
    @Published var ip = ""
    @Published var scheme = "https"
    @Published var family = "auto"
    @Published var busy = false
    @Published var error = ""

    func select(_ key:String) {
        selected = key
        let server = servers.first { $0.suffix == key }
        ip = server?.ip ?? ""
        suffix = server?.suffix ?? ""
        scheme = server?.scheme ?? "https"
        error = ""
    }
}

struct DNSManager: View {
    @ObservedObject var model:ControlModel
    let original:String
    let insert:(String)->Void
    @Environment(\.dismiss) private var dismiss
    @StateObject private var form = ResolverDraft()

    var body: some View {
        VStack(alignment:.leading,spacing:14) {
            HStack {
                CyberTitle("Split DNS","network")
                Spacer()
                CyberBadge("Draft only",.selected)
            }
            HStack {
                SignalDial(icon:"globe",active:!form.servers.isEmpty)
                VStack(alignment:.leading,spacing:8) {
                    Picker("Resolver",selection:Binding(get:{form.selected},set:{form.select($0)})) {
                        Text("Primary resolver").tag("")
                        ForEach(form.servers.filter { !$0.suffix.isEmpty },id:\.suffix) { server in
                            Text(server.suffix + " · " + server.protocolName).tag(server.suffix)
                        }
                        if !form.servers.isEmpty { Text("Add suffix…").tag("+") }
                    }
                    if form.selected == "+" { TextField("Domain suffix",text:$form.suffix).nexusInput() }
                    Picker("Family",selection:$form.family) {
                        Text("A + AAAA").tag("auto")
                        Text("A").tag("ipv4")
                        Text("AAAA").tag("ipv6")
                    }.pickerStyle(.segmented)
                }
            }.padding(12).nexusPanel()
            Picker("Transport",selection:$form.scheme) {
                Text("DoH · 443").tag("https")
                Text("DoT · 853").tag("tls")
                Text("TCP · 53").tag("tcp")
            }.pickerStyle(.segmented)
            TextField("Public resolver IP",text:$form.ip).nexusInput()
            Label(uiText(form.scheme == "tcp" ? "Plain DNS between proxy and resolver" : "TLS certificate must cover the resolver IP"),systemImage:form.scheme == "tcp" ? "exclamationmark.triangle" : "lock.shield")
                .foregroundStyle(form.scheme == "tcp" ? NexusTheme.warning : NexusTheme.signal)
            Text("Requires GEOIP or IP-CIDR without no-resolve. Suffixes include subdomains. Family applies to all servers. macOS DNS stays unchanged.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
            if !form.error.isEmpty { Text(uiText(form.error)).foregroundStyle(.orange).fixedSize(horizontal:false,vertical:true) }
            HStack {
                Button("Cancel") { dismiss() }
                if !form.selected.isEmpty && form.selected != "+" {
                    Button("Remove suffix",role:.destructive) { request("remove") }
                }
                Spacer()
                Button("Update draft") { request(form.scheme) }.buttonStyle(CyberButton(kind:.primary))
                    .disabled(form.ip.isEmpty || (form.selected == "+" && form.suffix.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty))
            }
        }.disabled(form.busy).padding(20).frame(width:530).background(NexusTheme.canvas)
            .onAppear { request(nil) }
    }

    private func request(_ scheme:String?) {
        guard let script = Bundle.main.path(forResource:"configui",ofType:"py") else { return }
        let args = scheme.map { ["dns-edit",form.suffix.trimmingCharacters(in:.whitespacesAndNewlines),$0,form.ip.trimmingCharacters(in:.whitespacesAndNewlines),form.family] } ?? ["dns-list"]
        form.busy = true
        Task {
            let client = model, text = original
            do {
                let output = try await Task.detached {
                    try client.invoke("/usr/bin/python3",["-I","-B",script]+args,input:text)
                }.value
                if scheme == nil {
                    let list = try JSONDecoder().decode(ResolverList.self,from:Data(output.utf8))
                    form.servers = list.servers
                    form.family = list.family
                    form.select("")
                } else { insert(output+"\n") }
            } catch { form.error = String(error.localizedDescription.prefix(220)) }
            form.busy = false
        }
    }
}
