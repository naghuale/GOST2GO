import SwiftUI
import Combine

struct GraphLayout: Decodable {
    var chain: HopPlan?
    var mixed = false
    var dns: String?
    var samples = [String:[Double]]()
}

final class GraphState: ObservableObject {
    @Published var layout = GraphLayout()
    @Published var selected = 0
    @Published var journal = PulseJournal()
    @Published var filter: PulseCategory?
    @Published var failuresOnly = false
    @Published var exportNote = ""
    @Published var focus:HealthIssue?
    @Published var issues = [HealthIssue]()
    @Published var consent: HopConsent?
    @Published var hops: HopReadings?
    @Published var testingHops = false
    @Published var hopFailed = false
    @Published var gateway = "—"
    @Published var checking = false
    @Published var paused = false
    @Published var notice = ""
    var generation = UUID()
    private var seen = [String:String]()

    func log(_ text: String, _ category: PulseCategory = .info, failed:Bool = false) {
        journal.record(text,category,failed:failed)
    }

    func track(_ key:String, _ value:String, _ category:PulseCategory = .info, failed:Bool = false) {
        guard seen[key] != value else { return }
        seen[key] = value
        log(key + " · " + value,category,failed:failed)
    }

    @MainActor func update(_ model: ControlModel, pids:[Int32], measure:Bool) async {
        if measure && testingHops { return }
        if !measure {
            if testingHops { log("RTT interrupted · session changed",.diagnostic,failed:true) }
            testingHops = false
            hops = nil
            hopFailed = false
            consent = nil
        }
        let token = UUID()
        generation = token
        if !measure {
            layout = GraphLayout()
            if pids[0] == 0 {
                seen.removeValue(forKey:"DNS")
                seen.removeValue(forKey:"Mixed")
                seen.removeValue(forKey:"Layout")
            }
        }
        checking = measure
        if measure { log("Local SOCKS negotiation started",.probe) }
        notice = ""
        guard pids[0] > 1, let helper = Bundle.main.path(forResource:"proxycheck",ofType:"py") else {
            checking = false
            return
        }
        let args = ["-I","-B",helper,measure ? "latency" : "layout",String(pids[0]),String(pids[1])]
        let result = await Task.detached(priority:.utility) {
            guard let raw = try? model.invoke("/usr/bin/python3",args) else { return nil as GraphLayout? }
            return try? JSONDecoder().decode(GraphLayout.self,from:Data(raw.utf8))
        }.value
        guard generation == token else { return }
        checking = false
        guard let result else {
            layout = GraphLayout()
            notice = "Cannot verify the managed session"
            track("Layout",notice,.diagnostic,failed:true)
            return
        }
        if layout.chain != result.chain { hops = nil; hopFailed = false }
        layout = result
        track("Layout","Managed session",.sync)
        track("DNS",result.dns ?? "No managed DNS route",.routing)
        track("Mixed",result.mixed ? "Configured" : "Not confirmed",.routing)
        if measure {
            for name in result.samples.keys.sorted() {
                log(name + " · SOCKS " + median(name),.connect,failed:result.samples[name]?.count != 3)
            }
        }
    }

    func median(_ key:String) -> String {
        guard let samples = layout.samples[key] else { return "—" }
        guard samples.count == 3 else { return "Unavailable" }
        return String(format:"%.3f ms",samples.sorted()[1])
    }
}

struct ServiceGraph: View {
    @ObservedObject var graph: GraphState
    @ObservedObject var history: ServiceHistory
    @ObservedObject var controls: ControlModel
    @ObservedObject var meter: Telemetry
    @Environment(\.accessibilityReduceMotion) private var reduced
    @Environment(\.scenePhase) private var phase
    private let cyan = NexusTheme.accent
    private let green = Color(red:0.18,green:0.94,blue:0.75)
    private let names = ["Xray","sing-box","TUN","DNS"]
    private let icons = ["bolt.fill","network","point.3.connected.trianglepath.dotted","globe"]

    private var states:[Bool] {
        let xr = history.traces[0].last != nil
        return [xr,history.traces[1].last != nil,controls.tun,xr && graph.layout.dns != nil]
    }
    private var links:[Bool] {
        [states[0] && states[1] && graph.layout.mixed,states[0] && states[2],states[3]]
    }
    private var positions:[CGPoint] {
        [CGPoint(x:0.50,y:0.46),CGPoint(x:0.155,y:0.235),CGPoint(x:0.155,y:0.705),CGPoint(x:0.845,y:0.46)]
    }
    private func node(_ i:Int) -> some View {
        let active = states[i]
        let tint = i == 0 ? cyan : green
        let color = active ? tint : NexusTheme.muted
        let radius:CGFloat = i == 0 ? 44 : 30
        let selected = graph.selected == i
        return Button { graph.selected = i } label: {
            ZStack {
                Circle().fill(NexusTheme.canvas)
                Circle().fill(RadialGradient(colors:[color.opacity(active ? 0.39 : 0.1),.clear],center:.center,startRadius:0,endRadius:radius))
                Circle().stroke(color.opacity(0.55),lineWidth:1)
                Circle().inset(by:4).stroke(color,style:StrokeStyle(lineWidth:2,dash:[1,3]))
                Circle().inset(by:9).stroke(color.opacity(0.46))
                if selected { Circle().stroke(cyan,lineWidth:1.6).padding(-5).shadow(color:cyan,radius:5) }
                Image(systemName:icons[i]).font(.system(size:radius*0.68,weight:.medium))
                    .foregroundStyle(color).shadow(color:color.opacity(active ? 0.9 : 0),radius:6)
                VStack(spacing:2) {
                    Text(names[i]).font(.headline)
                    Text(uiText(subtitle(i))).font(.caption.monospaced()).foregroundStyle(color)
                }.fixedSize().offset(y:radius+22)
            }.frame(width:radius*2,height:radius*2).contentShape(Circle())
        }.buttonStyle(.plain).accessibilityLabel(names[i]+" "+subtitle(i))
            .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private func subtitle(_ i:Int) -> String {
        if i == 2 { return controls.engines.isEmpty ? "Unknown" : controls.tun ? "Loaded" : "Off" }
        if i == 3 { return graph.layout.dns ?? "Unconfirmed" }
        let key = i == 0 ? "xray" : "sing-box"
        guard states[i] else { return controls.engines[key]?.active == false ? "Stopped" : "Unavailable" }
        return graph.layout.samples[key] == nil ? "Running" : graph.median(key)
    }

    private var showRouteFirst:Bool {
        guard let source = graph.focus?.source else { return false }
        return source.hasPrefix("Entry") || source.hasPrefix("Exit") || source == "HTTPS" || source == "SOCKS"
    }

    private var caption:String {
        switch graph.selected {
        case 1: return graph.layout.mixed ? "Mixed · 19080 → Xray SOCKS · 19081" : "No verified mixed configuration for this session."
        case 2: return "System TUN uses a separate sing-box process. Routing may bypass Xray. No TUN RTT."
        case 3: return "Managed DNS via Xray · session configuration only. No resolver queries or RTT."
        default: return "Xray SOCKS · 19081. Median of three local TCP + SOCKS greetings. No CONNECT."
        }
    }

    private var sampleRange:String? {
        guard graph.selected < 2 else { return nil }
        let key = graph.selected == 0 ? "xray" : "sing-box"
        guard let values = graph.layout.samples[key] else { return nil }
        guard let low = values.min(), let high = values.max() else {
            return "Could not verify listener or complete negotiation. Refresh and retry."
        }
        return String(format:"MIN  %.3f ms     MED  %@     MAX  %.3f ms",low,graph.median(key),high)
    }

    private var surface:some View {
        let enabled = links
        let moving = !reduced && !graph.paused && phase == .active && enabled.contains(true)
        let points = positions
        return GeometryReader { geo in
            ZStack {
                SignalGrid()
                TimelineView(.animation(minimumInterval:1/24,paused:!moving)) { frame in
                    let t = frame.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy:4)/4
                    PhotonField(points:points,enabled:enabled,phase:moving ? t : 0,
                                traffic:moving ? meter.motion.frame(at:frame.date.timeIntervalSinceReferenceDate).power : meter.intensity,focus:graph.selected)
                }.allowsHitTesting(false)
                ForEach(0..<4,id:\.self) { i in
                    node(i).position(x:geo.size.width*points[i].x,y:geo.size.height*points[i].y)
                }
            }
        }.frame(height:260).background(NexusTheme.canvas,in:RoundedRectangle(cornerRadius:10))
    }

    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        VStack(alignment:.leading,spacing:10) {
            HStack {
                Label("Service map",systemImage:"point.3.connected.trianglepath.dotted").font(.headline)
                Spacer()
                if reduced || graph.paused || phase != .active || !links.contains(true) {
                    CyberBadge(reduced ? "Motion reduced" : graph.paused ? "Paused" : phase != .active ? "Window inactive" : "No active links",.paused)
                } else { Text(meter.speed).font(NexusTheme.metric).foregroundStyle(cyan) }
                Button(uiText(graph.paused ? "Resume" : "Pause")) { graph.paused.toggle() }.disabled(reduced)
                Button(uiText(graph.checking ? "Measuring…" : "Measure SOCKS")) {
                    let pids = history.corePIDs
                    Task { await graph.update(controls,pids:pids,measure:true) }
                }.disabled(!states[0] || graph.testingHops || graph.checking || controls.busy || phase != .active)
            }
            if showRouteFirst { RoutePulse(graph:graph,controls:controls,meter:meter) }
            surface
            if let plan = graph.layout.chain {
                HopLatency(graph:graph,history:history,controls:controls,plan:plan)
            }
            HStack {
                Text(names[graph.selected]).bold().foregroundStyle(cyan)
                Text(uiText(caption)).font(.callout).fixedSize(horizontal:false,vertical:true)
            }
            if let range = sampleRange { Text(range).font(NexusTheme.metric).foregroundStyle(green) }
            if !graph.notice.isEmpty { Text(uiText(graph.notice)).foregroundStyle(NexusTheme.warning) }
            Text("Photons show configured paths. Brightness follows aggregate Xray traffic. Dashed paths are unconfirmed.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
            Divider()
            if !showRouteFirst { RoutePulse(graph:graph,controls:controls,meter:meter) }
            Divider()
            PulseLog(graph:graph)
        }.padding(14).nexusPanel()
    }
}

private struct PhotonField: View {
    let points:[CGPoint]
    let enabled:[Bool]
    let phase, traffic:Double
    let focus:Int
    var body: some View {
        Canvas { context,size in
            let anchors = points.map { CGPoint(x:$0.x*size.width,y:$0.y*size.height) }
            for i in 1...3 {
                let from = anchors[i], to = anchors[0]
                let on = enabled[i-1]
                let strong = focus == 0 || focus == i
                let color = i == 3 ? NexusTheme.accent : Color(red:0.14,green:0.94,blue:0.77)
                func position(_ p:Double, _ y:Double) -> CGPoint {
                    let blend = p*p*(3-2*p)
                    return CGPoint(x:from.x+(to.x-from.x)*p,y:from.y+(to.y-from.y)*blend+y*sin(.pi*p))
                }
                for lane in -1...1 where on || lane == 0 {
                    let offset = Double(lane)*10
                    var line = Path()
                    line.move(to:from)
                    for n in 1...40 { line.addLine(to:position(Double(n)/40,offset)) }
                    if !on {
                        context.stroke(line,with:.color(NexusTheme.muted.opacity(0.4)),style:StrokeStyle(lineWidth:1,dash:[3,6]))
                        continue
                    }
                    let alpha = (strong ? 1.0 : 0.45)*(0.55+0.45*traffic)
                    context.stroke(line,with:.color(color.opacity(alpha*(lane == 0 ? 0.94 : 0.34))),lineWidth:1)
                    for j in 0..<3 {
                        let head = (phase + Double(j)/3 + Double(lane+1)*0.084).truncatingRemainder(dividingBy:1)
                        for k in 0...8 {
                            let p = head-Double(k)*0.008
                            if p < 0 { continue }
                            let center = position(p,offset)
                            let r:CGFloat = k == 0 ? 2.2 : 1.4
                            let dot = CGRect(x:center.x-r,y:center.y-r,width:2*r,height:2*r)
                            context.fill(Path(ellipseIn:dot),with:.color((k == 0 ? Color.white : color).opacity(alpha*(1-Double(k)/9))))
                        }
                    }
                }
            }
        }.shadow(color:NexusTheme.accent.opacity(0.6),radius:4)
    }
}
