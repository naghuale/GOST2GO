import SwiftUI
import Combine

private final class HealthSelection: ObservableObject {
    @Published var detail = 0
}
struct HealthOverview: View {
    @ObservedObject var controls: ControlModel
    @ObservedObject var live: LiveData
    @ObservedObject var trust: TrustModel
    @ObservedObject var diagnostics: Model
    @ObservedObject var meter: Telemetry
    @AppStorage("ui.diagnostics.detail") private var savedDetail = 0
    private var detail:Int { graph.focus?.destination ?? savedDetail }
    @StateObject private var history = ServiceHistory()
    @ObservedObject var graph:GraphState
    private let cyan = NexusTheme.accent
    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading) {
                    Text("CORE TELEMETRY / LOCAL SERVICES").font(.caption.monospaced()).foregroundStyle(cyan)
                }
                Spacer()
                CyberBadge(controls.connection.phase.rawValue,controls.connection.phase.tone).help(uiText(controls.connection.phase.explanation))
                Button("Refresh") { controls.command() }.disabled(controls.busy)
            }
            ServiceMonitor(controls: controls, stats: meter.rates.last != nil,
                           probe: diagnostics.running ? "Checking" : diagnostics.success ? "Passed" : "Not verified", history:history,compact: detail == 6)
                .task(id: history.corePIDs) {
                    let ids = history.corePIDs
                    for (i,key) in ["Xray","sing-box"].enumerated() {
                        graph.track(key,ids[i] == 0 ? "No process sample" : "PID " + String(ids[i]),.info)
                    }
                    await graph.update(controls,pids:ids,measure:false)
                }
                .onChange(of: controls.engines.isEmpty ? nil : controls.tun, initial:true) { _, flag in
                    if let flag { graph.track("TUN",flag ? "Loaded" : "Off",.routing) }
                }
                .onChange(of: meter.rates.last != nil, initial:true) { _, flag in
                    graph.track("Xray stats",flag ? "Sampled" : "No sample",.telemetry)
                }
                .onChange(of: diagnostics.running) { _, running in
                    graph.log("utun · " + (running ? "Checking" : diagnostics.success ? "Passed" : "Failed"),.diagnostic,failed: !running && !diagnostics.success)
                }
                .onChange(of: trust.busy) { _, busy in
                    if busy { graph.log("Certificate inspection started",.probe) }
                    else if let valid = trust.certificateAccepted {
                        graph.log(valid ? "Certificate accepted by macOS" : "Certificate rejected by macOS",.secure,failed: !valid)
                    } else { graph.log("Certificate unavailable",.diagnostic,failed:true) }
                }
                .onChange(of: meter.checking) { _, busy in
                    if busy { graph.log("HTTPS check started via SOCKS",.probe) }
                    else if let ms = meter.tlsMS {
                        graph.log("TLS handshake OK · from start \(ms) ms",.secure)
                        graph.log(meter.result + " · end to end",.connect)
                    } else if let failure = meter.probeFailure {
                        graph.log("HTTPS · " + failure, failure == "TLS error" ? .secure : .diagnostic,failed:true)
                    } else {
                        graph.log(meter.result == "HTTPS —" ? "HTTPS check interrupted" : "HTTPS check failed",.diagnostic,failed:true)
                    }
                }
            HStack {
                ForEach(Array(["Summary", "TLS / HTTP", "utun probe", "Services", "System", "DNS", "Map"].enumerated()), id: \.offset) { index, name in
                    Button(uiText(name)) { graph.focus = nil; savedDetail = index }.buttonStyle(CyberButton(kind: .tab(detail == index)))
                }
            }
            if let issue = graph.focus { IssueDetail(issue:issue) { graph.focus = nil } }
            ScrollView {
                HealthWarnings(graph:graph)
                if detail == 6 { ServiceGraph(graph:graph, history:history, controls:controls, meter:meter) }
                else if detail == 1 {
                    VStack(spacing: 12) {
                        ProxyMilestones(meter: meter, controls: controls)
                        TrustView(model: trust)
                    }
                }
                else if detail == 2 { Diagnostics(model: diagnostics) }
                else if detail == 3 { ProcessBreakdown(history:history,controls:controls) }
                else if detail == 4 { HostDiagnostics(history:history) }
                else if detail == 5 { DNSDiagnostics(controls:controls) }
                else {
                    VStack(alignment: .leading, spacing: 12) {
                        HStack(spacing: 12) {
                            VStack(alignment: .leading, spacing: 14) {
                                Text("Configured path").font(.headline)
                                Label("Mac  /  SOCKS", systemImage: "desktopcomputer")
                                if let entry = controls.engines["xray"]?.entry {
                                    Label(uiText("Entry · ") + entry, systemImage: "bolt.circle")
                                }
                                Label(uiText("Exit · ") + (controls.engines["xray"]?.chainExit ?? (controls.activeHost.isEmpty ? "—" : controls.activeHost)), systemImage: "globe")
                                Label(uiText(meter.checking ? uiText("Checking…") : meter.result), systemImage: "stopwatch")
                            }.fixedSize(horizontal:false,vertical:true).padding().frame(maxWidth: .infinity, minHeight: 205, alignment: .leading).nexusPanel()
                            VStack(alignment: .leading, spacing: 10) {
                                HStack { Text("Xray traffic   ↓ RX  /  ↑ TX").font(.headline); if controls.engines["xray"]?.active == true { FlowBadge(meter:meter) } }
                                SignalScope(samples: meter.rates.history).frame(height: 86)
                                Text(meter.speed).font(NexusTheme.metric).foregroundStyle(cyan)
                                Text(meter.totals).font(NexusTheme.metric)
                            }.padding().frame(maxWidth: .infinity, minHeight: 205, alignment: .leading).nexusPanel()
                        }
                        Text("Last operation").font(.headline)
                        Text(uiText(controls.status)).font(NexusTheme.metric).textSelection(.enabled).padding().frame(maxWidth: .infinity, alignment: .leading).nexusPanel()
                        Text("Process status is not proof of connectivity. Run TLS / HTTP checks to verify the endpoint.").font(.caption).foregroundStyle(.secondary)
                    }.frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }.onDisappear { graph.focus = nil }.padding(.horizontal,24).padding(.vertical,18).onAppear { controls.command() }
    }
}
