import SwiftUI

struct HopPlan: Decodable, Equatable {
    let mode, token:String
    var nested:Bool { mode == "socks" }
}

struct HopConsent: Identifiable {
    let id = UUID()
    let plan:HopPlan
    let pid:Int32
}

struct HopReadings: Decodable {
    let entry, exit:[Double]

    func value(_ first:Bool) -> String {
        let series = first ? entry : exit
        guard !series.isEmpty else { return "No reply" }
        guard series.count == 3 else { return "Partial · \(series.count)/3" }
        return String(format:"%.2f ms",series.sorted()[1])
    }
}

extension GraphState {
    func hopStatus(_ first:Bool) -> String {
        if testingHops { return "Measuring…" }
        if hopFailed { return "Unavailable" }
        return hops?.value(first) ?? "Not tested"
    }

    func hopTone(_ first:Bool) -> CyberState {
        if testingHops { return .pending }
        if hopFailed { return .failed }
        guard let hops else { return .inactive }
        let count = first ? hops.entry.count : hops.exit.count
        return count == 3 ? .running : count == 0 ? .failed : .warning
    }

    @MainActor func runHops(_ consent:HopConsent, _ controls:ControlModel, _ history:ServiceHistory) async {
        let plan = consent.plan
        guard layout.chain == plan, !testingHops, !checking, !controls.busy,
              history.corePIDs.first == consent.pid, consent.pid > 1,
              let helper = Bundle.main.path(forResource:"proxycheck",ofType:"py") else { return }
        let session = generation
        testingHops = true
        hops = nil
        hopFailed = false
        log(plan.nested ? "SOCKS RTT · Exit via Entry" : "Direct TCP RTT · both endpoints",.probe)
        let args = ["-I","-B",helper,"hops",String(consent.pid),plan.mode,plan.token]
        let result = await Task.detached(priority:.utility) {
            guard let raw = try? controls.invoke("/usr/bin/python3",args) else { return nil as HopReadings? }
            return try? JSONDecoder().decode(HopReadings.self,from:Data(raw.utf8))
        }.value
        guard generation == session else { return }
        testingHops = false
        guard let result, history.corePIDs.first == consent.pid, layout.chain == plan else {
            hopFailed = true
            log("RTT unavailable · timeout or session changed",.diagnostic,failed:true)
            return
        }
        hops = result
        for first in [true,false] {
            let name = first ? "Entry" : "Exit"
            let path = plan.nested ? (first ? "SOCKS" : "SOCKS via Entry") : "Direct TCP"
            let count = first ? result.entry.count : result.exit.count
            log("\(name) · \(path) RTT · " + result.value(first) + (count == 3 ? " · 3/3" : ""),
                .telemetry,failed:count != 3)
        }
    }
}

struct HopLatency: View {
    @ObservedObject var graph:GraphState
    @ObservedObject var history:ServiceHistory
    @ObservedObject var controls:ControlModel
    let plan:HopPlan
    private let cyan = NexusTheme.accent

    private func endpoint(_ first:Bool) -> some View {
        let risk = graph.issues.first { $0.source.hasPrefix(first ? "Entry" : "Exit") }
        let tone = risk?.tone ?? graph.hopTone(first)
        let color = tone == .running ? NexusTheme.signal : tone == .inactive ? cyan : tone.tone
        let series = (first ? graph.hops?.entry : graph.hops?.exit) ?? []
        return HStack(spacing:9) {
            Image(systemName:risk?.tone.symbol ?? (first ? "arrow.down.right.circle" : "arrow.up.right.circle"))
                .font(.title2).foregroundStyle(color).shadow(color:color.opacity(0.55),radius:4)
            VStack(alignment:.leading,spacing:4) {
                Text(uiText(first ? "01   ENTRY" : "02   EXIT")).font(.caption.monospaced().bold()).foregroundStyle(cyan)
                Text(uiText(graph.hopStatus(first))).font(.system(size:16,weight:.semibold,design:.monospaced))
                    .foregroundStyle(color)
            }
            Spacer(minLength:0)
            HStack(alignment:.bottom,spacing:3) {
                ForEach(0..<3,id:\.self) { i in
                    Capsule().fill(i < series.count ? color : color.opacity(0.2))
                        .frame(width:4,height:i < series.count ? 6 + 21 * series[i]/max(series.max() ?? 1,0.001) : 6)
                }
            }.accessibilityHidden(true)
        }.padding(10).frame(maxWidth:.infinity).nexusPanel()
            .help(series.isEmpty ? "No samples" : series.map { String(format:"%.2f ms",$0) }.joined(separator:" · "))
    }

    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        VStack(alignment:.leading,spacing:7) {
            HStack {
                endpoint(true)
                endpoint(false)
                Button(uiText(graph.testingHops ? "Measuring…" : plan.nested ? "Measure RTT…" : "Direct TCP RTT…")) {
                    graph.consent = HopConsent(plan:plan,pid:history.corePIDs[0])
                }.disabled(graph.testingHops || graph.checking || controls.busy || history.corePIDs[0] < 2)
            }
            Text(uiText(plan.nested
                 ? "Median of 3 SOCKS replies · Entry from Mac · Exit via Entry, including the first hop."
                 : "Direct TCP · Mac to each endpoint separately, outside the proxy chain. DNS time excluded."))
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
        }.alert(item:$graph.consent) { item in
            Alert(title:Text(item.plan.nested ? "Measure chain RTT?" : "Connect directly to both endpoints?"),
                  message:Text(item.plan.nested
                    ? "Three SOCKS5 greetings per node. Exit is contacted only through Entry. No destination requests."
                    : "This bypasses the proxy chain. Both endpoints may see your IP and macOS may resolve their names. Three TCP connections per endpoint, without sending credentials."),
                  primaryButton:.default(Text(item.plan.nested ? "Measure" : "Connect directly")) {
                      Task { await graph.runHops(item,controls,history) }
                  }, secondaryButton:.cancel())
        }
    }
}
