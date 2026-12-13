import SwiftUI
import Combine

struct FlowSelection: Encodable {
    let row: [String]
    let session: String
    var sample: SocketSample? = nil
    var client: ClientProcess? = nil
    var site: SiteHit? = nil
    private enum CodingKeys:String,CodingKey { case row,session }
}

private struct FlowReport: Decodable {
    struct Rule: Decodable {
        let line: Int
        let kind, value, action: String
        let ruleSet: String?
        let reference: Int?
    }
    let state: String
    let context: String?
    let rule, fallback: Rule?

    var explanation: String {
        switch state {
        case "listener": return "Rejected at the listener. No outbound route was recorded."
        case "chain": return "Xray selected the chain exit. The entry carries the connection to it."
        case "dot": return "Internal DNS traffic uses the DNS-over-TLS outbound."
        case "temporary": return "The temporary session block selected REJECT."
        case "default": return "Default proxy for this session. No matching custom rule."
        case "missing": return "No saved routing file. The event alone cannot identify a rule."
        case "invalid": return "Check the saved rules and local GEOIP / GEOSITE databases."
        case "dns": return "An IP rule needs a DNS answer. The original addresses are unknown."
        case "matched":
            if rule?.kind == "FINAL" { return "No earlier rule matched. FINAL applies." }
            return "First matching rule in the saved configuration."
        default: return "Insufficient information to determine a rule."
        }
    }
}

private final class FlowLookup: ObservableObject {
    @Published var report: FlowReport?
    @Published var selected = ""
    @Published var busy = false
    @Published var answers = [String:String]()
    private struct Request: Encodable {
        let kind, value, network: String
        let port: Int
    }
    private struct Answer: Decodable { let text, error: String? }

    @MainActor func probe(_ tool:String, row:[String], controls:ControlModel) async {
        guard !busy,let port = Int(row[4]) else { return }
        busy = true
        selected = tool
        let request = Request(kind:tool,value:row[3],network:row[2],port:port)
        let result = await Task.detached(priority:.utility) { () -> Answer? in
            guard let script = Bundle.main.path(forResource:"endpoint_check",ofType:"py"),
                  let payload = try? JSONEncoder().encode(request),
                  let output = try? controls.invoke("/usr/bin/python3",["-I","-B",script],
                                                    input:String(decoding:payload,as:UTF8.self)) else { return nil }
            return try? JSONDecoder().decode(Answer.self,from:Data(output.utf8))
        }.value
        answers[tool] = result?.text ?? result?.error ?? "Check failed"
        busy = false
    }

    @MainActor func run(_ event: FlowSelection, controls: ControlModel) async {
        let result = await Task.detached(priority:.userInitiated) { () -> FlowReport? in
            guard let script = Bundle.main.path(forResource:"route_analysis",ofType:"py"),
                  let payload = try? JSONEncoder().encode(event),
                  let output = try? controls.invoke("/usr/bin/python3",["-I","-B",script],
                                                    input:String(decoding:payload,as:UTF8.self)) else { return nil }
            return try? JSONDecoder().decode(FlowReport.self,from:Data(output.utf8))
        }.value
        if !Task.isCancelled {
            report = result ?? FlowReport(state:"invalid",context:nil,rule:nil,fallback:nil)
        }
    }
}

struct FlowInspector: View {
    let event: FlowSelection
    let controls: ControlModel
    let dismiss: () -> Void
    @StateObject private var lookup = FlowLookup()
    @Environment(\.locale) private var locale
    private let cyan = NexusTheme.accent

    private func tag(_ route:String) -> some View {
        let color = route == "REJECT" ? NexusTheme.warning : route == "DIRECT" ? NexusTheme.signal : cyan
        return Text(uiText(route)).font(NexusTheme.metric.bold()).foregroundStyle(color)
            .padding(.horizontal,10).padding(.vertical,5)
            .background(color.opacity(0.1),in:Capsule())
            .overlay(Capsule().stroke(color.opacity(0.5)))
    }

    private func ruleRow(_ rule:FlowReport.Rule) -> some View {
        VStack(alignment:.leading,spacing:6) {
            HStack {
                Text("#" + String(rule.line)).foregroundStyle(cyan)
                Text(rule.kind).bold()
                Text(rule.value).textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
                Spacer()
                tag(rule.action)
            }.font(NexusTheme.metric)
            if let group = rule.ruleSet, let line = rule.reference {
                Text("RULE-SET  " + group + "   ·   #" + String(line)).font(NexusTheme.metric).foregroundStyle(cyan)
            }
        }.padding(10).background(NexusTheme.canvas,in:RoundedRectangle(cornerRadius:8))
    }

    private func analysis(_ report:FlowReport) -> some View {
        let actual = event.row[5]
        let comparable = report.state == "matched" && actual != "Unknown"
        let same = actual == report.rule?.action
        return VStack(alignment:.leading,spacing:10) {
            HStack {
                Label("Offline rule check",systemImage:"list.number").font(.headline)
                Spacer()
                if comparable { CyberBadge(same ? "Same route" : "Different route",same ? .running : .warning) }
            }
            if report.context == "changed" {
                Label("Saved rules differ from the session. This is a prediction.",systemImage:"exclamationmark.triangle")
                    .foregroundStyle(NexusTheme.warning)
            } else if report.context == "unknown" {
                Text("Session unavailable. Only saved rules were checked.").foregroundStyle(NexusTheme.warning)
            } else if report.context == "same" && event.site == nil {
                Text("Compiled rules match the session. Xray did not log a rule number.").foregroundStyle(.secondary)
            }
            Text(uiText(report.explanation)).fixedSize(horizontal:false,vertical:true)
            if let rule = report.rule { ruleRow(rule) }
            if let fallback = report.fallback {
                Text("If DNS returns no address").foregroundStyle(NexusTheme.warning)
                ruleRow(fallback)
            }
        }
    }

    var body: some View {
        let _ = locale
        let r = event.row
        let rejected = r[1] == "rejected"
        let blocked = rejected || r[5] == "REJECT"
        ZStack {
            Color.black.opacity(0.62).ignoresSafeArea().onTapGesture(perform:dismiss)
            VStack(alignment:.leading,spacing:14) {
                HStack {
                    Label(uiText("Connection analysis"),systemImage:"waveform.path.ecg").font(.title3.bold()).foregroundStyle(cyan)
                    Spacer()
                    Text(r[0]).font(NexusTheme.metric)
                    Button(action:dismiss) { Image(systemName:"xmark") }.keyboardShortcut(.cancelAction).help("Close")
                }
                VStack(alignment:.leading,spacing:10) {
                    HStack {
                        ProcessLabel(client:event.client)
                        Spacer()
                        if let client = event.client {
                            Text("PID " + String(client.pid)).foregroundStyle(cyan)
                        } else { Text("No verified local client").foregroundStyle(.secondary) }
                    }.font(NexusTheme.metric)
                    Text(r[3]+":"+r[4]).font(.title3.monospaced()).textSelection(.enabled)
                        .lineLimit(2).truncationMode(.middle).help(r[3])
                    HStack {
                        Image(systemName:"desktopcomputer")
                        Text(r[2].uppercased())
                        Rectangle().fill(cyan.opacity(0.55)).frame(height:1)
                        Image(systemName:blocked ? "xmark.shield" : "network")
                        Text("Xray log")
                        tag(rejected ? "rejected" : r[5])
                    }.font(NexusTheme.metric).foregroundStyle(blocked ? NexusTheme.warning : cyan)
                }.padding(14).background(SignalGrid()).nexusPanel()
                HStack {
                    Button("Route") { lookup.selected = "" }
                        .buttonStyle(CyberButton(kind:.tab(lookup.selected.isEmpty)))
                    ForEach(["dig","curl","whois"],id:\.self) { tool in
                        Button {
                            if lookup.answers[tool] == nil {
                                Task { await lookup.probe(tool,row:r,controls:controls) }
                            } else { lookup.selected = tool }
                        } label: { Text(verbatim:tool) }
                        .buttonStyle(CyberButton(kind:.tab(lookup.selected == tool)))
                        .disabled(lookup.busy || (tool == "curl" && (r[2] != "tcp" || !["80","443","8443"].contains(r[4]))))
                    }
                    Spacer()
                    if !lookup.selected.isEmpty && !lookup.busy {
                        Button("Refresh") { Task { await lookup.probe(lookup.selected,row:r,controls:controls) } }
                    }
                }
                ScrollView {
                    if !lookup.selected.isEmpty {
                        if lookup.busy { ProgressView().controlSize(.small) }
                        else if let output = lookup.answers[lookup.selected] {
                            Text(uiText(output)).font(NexusTheme.metric).textSelection(.enabled)
                                .frame(maxWidth:.infinity,alignment:.leading).fixedSize(horizontal:false,vertical:true)
                        }
                    } else if let report = lookup.report {
                        VStack(alignment:.leading,spacing:10) {
                            if let site = event.site {
                                HStack {
                                    Image(systemName:"globe").foregroundStyle(cyan)
                                    VStack(alignment:.leading,spacing:5) {
                                        Text("GEOSITE · Xray log").font(.caption).foregroundStyle(cyan)
                                        Text("#\(site.line)  \(site.category)").font(NexusTheme.metric.bold()).textSelection(.enabled)
                                    }
                                    Spacer()
                                    tag(site.action)
                                }.padding(10).background(SignalGrid()).nexusPanel()
                            }
                            if let sample = event.sample {
                                Text("Local TCP snapshot · App ↔ Xray").foregroundStyle(cyan)
                                HStack {
                                    Text("↓ RX  " + String(sample.rx) + " B")
                                    Spacer()
                                    Text("↑ TX  " + String(sample.tx) + " B")
                                    Spacer()
                                    Text("RTT  " + sample.latency)
                                }.font(NexusTheme.metric)
                                Divider()
                            }
                            analysis(report)
                        }.frame(maxWidth:.infinity,alignment:.leading)
                    }
                    else { ProgressView().controlSize(.small) }
                }.frame(height:212)
                Divider()
                Label("Route is offline. dig, whois and curl send direct requests outside Xray and may reveal your IP. curl uses TCP 80, 443 or 8443.",systemImage:"exclamationmark.triangle")
                    .font(.caption).foregroundStyle(NexusTheme.warning).fixedSize(horizontal:false,vertical:true)
            }.padding(20).frame(width:548).background(NexusTheme.panel,in:RoundedRectangle(cornerRadius:16))
                .overlay(RoundedRectangle(cornerRadius:16).stroke(cyan.opacity(0.42)))
                .shadow(color:cyan.opacity(0.12),radius:20)
        }.task { await lookup.run(event,controls:controls) }
    }
}
