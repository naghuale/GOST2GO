import SwiftUI
import Combine

private struct DNSReport: Decodable {
    let transport, family, fallback: String
    let token:String
    let count: Int
    let servers:[Resolver]
    let risks:[String]
}

private final class DNSPanelState: ObservableObject {
    @Published var report: DNSReport?
    @Published var host = ""
    @Published var message = ""
    @Published var checking = false
    var revision = UUID()
}

struct DNSDiagnostics: View {
    @ObservedObject var controls: ControlModel
    @StateObject private var state = DNSPanelState()

    private func field(_ name:String,_ value:String,_ icon:String) -> some View {
        VStack(alignment:.leading,spacing:9) {
            Label(name,systemImage:icon).font(.caption).foregroundStyle(NexusTheme.accent)
            Text(value).font(NexusTheme.metric)
        }.frame(maxWidth:.infinity,alignment:.leading).padding(10).nexusPanel()
    }

    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        VStack(alignment:.leading,spacing:12) {
            HStack {
                Label("DNS routing",systemImage:"globe").font(.headline)
                CyberBadge("Saved rules · offline", .selected)
                Spacer()
                Button("Reload") { Task { await run(false) } }.disabled(state.checking)
            }
            let report = state.report
            HStack {
                    field("Transport",report?.transport ?? "—","lock.shield")
                    field("Records",report?.family ?? "—","list.bullet")
                    field("IP rules",report.map { String($0.count) } ?? "—","point.3.connected.trianglepath.dotted")
                    field("FINAL",report?.fallback ?? "—","signpost.right")
            }
            if let report {
                if !report.servers.isEmpty {
                    VStack(alignment:.leading,spacing:6) {
                        ForEach(report.servers,id:\.suffix) { server in
                            HStack {
                                Image(systemName:server.scheme == "tcp" ? "lock.open" : "lock.shield")
                                Text(server.suffix.isEmpty ? uiText("Primary resolver") : server.suffix)
                                    .lineLimit(1).truncationMode(.middle)
                                Spacer()
                                Text(server.protocolName)
                                Text(server.ip).textSelection(.enabled)
                            }.font(.caption.monospaced()).foregroundStyle(server.color)
                        }
                        Divider()
                        Label("DNS leak risks",systemImage:"shield.lefthalf.filled").font(.headline)
                        if report.risks.isEmpty { Text("No policy warnings. System DNS not tested.").font(.caption) }
                        ForEach(report.risks,id:\.self) { risk in
                            Label(uiText(risk),systemImage:"exclamationmark.triangle").font(.caption).foregroundStyle(NexusTheme.warning)
                        }
                    }.padding(10).nexusPanel()
                }
                HStack {
                    TextField("Domain or IP",text:$state.host).nexusInput()
                        .onChange(of:state.host) { _,_ in state.message = "" }
                    Button("Inspect TCP · 443") { Task { await run(true) } }
                        .disabled(state.checking || state.host.isEmpty)
                }.disabled(state.checking)
            }
            if state.checking { ProgressView().controlSize(.small) }
            else if !state.message.isEmpty {
                Text(uiText(state.message)).font(NexusTheme.metric).textSelection(.enabled)
                    .foregroundStyle(state.message.contains("No DNS answer: DIRECT") ? NexusTheme.warning : NexusTheme.accent)
            }
            if let report, !report.servers.isEmpty {
                DNSStream(model:controls,host:state.host,family:report.family,token:report.token).id(report.token)
            }
            Text("Inspect is offline. If DNS fails, later rules can still match before FINAL.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
        }.padding().frame(maxWidth:.infinity,alignment:.leading).nexusPanel()
            .task(id:controls.busy) { if !controls.busy { await run(false) } }
    }

    @MainActor private func run(_ inspect: Bool) async {
        let id = UUID()
        state.revision = id
        state.checking = true
        state.message = ""
        let host = state.host.trimmingCharacters(in:.whitespacesAndNewlines)
        let model = controls
        let result = await Task.detached(priority:.utility) { () -> (DNSReport?, String) in
            let file = model.home.appendingPathComponent("routing.conf")
            guard FileManager.default.fileExists(atPath:file.path) else {
                return (nil,"No saved routing rules. Add DNS in Configuration → GEOIP & DNS.")
            }
            guard let script = Bundle.main.path(forResource:"configui",ofType:"py"),
                  let text = try? String(contentsOf:file,encoding:.utf8),
                  let raw = try? model.invoke("/usr/bin/python3",["-I","-B",script,"dns-report"],input:text),
                  let report = try? JSONDecoder().decode(DNSReport.self,from:Data(raw.utf8)) else {
                return (nil,"Cannot validate saved rules. Check Configuration and the pinned GEOIP database.")
            }
            guard inspect else { return (report,"") }
            guard !host.isEmpty, host.utf8.count <= 253, !host.utf8.contains(0),
                  let message = try? model.invoke("/usr/bin/python3",["-I","-B",script,"inspect",host,"443","tcp"],input:text) else {
                return (report,"Check the domain or IP address.")
            }
            return (report,message)
        }.value
        guard state.revision == id else { return }
        state.report = result.0
        state.message = result.1
        state.checking = false
    }
}
