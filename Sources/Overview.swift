import SwiftUI
import Combine
import AppKit

struct OverviewView: View {
    @ObservedObject var model: ControlModel
    @ObservedObject var meter: Telemetry
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var phase
    var alerts: AnyView? = nil
    var navigate: (StationDestination) -> Void = { _ in }
    private let cyan = NexusTheme.accent
    private var active: Bool { model.engines["xray"]?.active == true }
    @StateObject private var chain = ChainChoice()

    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        VStack(spacing: 12) {
            HStack {
                CyberBadge(model.connection.phase.rawValue,model.connection.phase.tone)
                    .fixedSize().help(uiText(model.connection.phase.explanation))
                Spacer()
                if let alerts { alerts } else { CyberBadge("Network Nexus", .selected) }
            }
            ZStack(alignment: .top) {
                SignalGrid().clipShape(RoundedRectangle(cornerRadius: 12))
                TimelineView(.animation(minimumInterval: (meter.fading || meter.intensity > 0) ? 1.0/24 : 1.0/10, paused: reduceMotion || phase != .active || chain.open)) { timeline in
                    let frame = meter.motion.frame(at:timeline.date.timeIntervalSinceReferenceDate)
                    let power = active ? (reduceMotion ? meter.intensity : frame.power) : 0
                    let time = reduceMotion ? 0 : timeline.date.timeIntervalSinceReferenceDate
                    if let entry = model.engines["xray"]?.entry {
                        ChainNexus(entry: entry, exit: model.engines["xray"]?.chainExit ?? model.activeHost, power: meter.rates.last?.viaChain == true ? power : 0, time: time, status:model.connection.phase)
                    } else {
                        NexusCanvas(intensity: power, time: time, progress: reduceMotion ? 0 : frame.phase, status:model.connection.phase).accessibilityLabel("Xray traffic activity")
                    }
                }
                HStack {
                    Menu { Text("Local SOCKS: 127.0.0.1:19081"); Button("Refresh network services") { model.systemProxy.refresh() } } label: { Label("macOS", systemImage: "desktopcomputer") }
                    Spacer()
                    Menu {
                        Button(uiText(meter.rates.last?.viaChain == true ? "Check chain IP · HTTPS api.ipify.org" : "Check IP · HTTPS api.ipify.org via SOCKS")) {
                            Task { await meter.check(model) }
                        }.disabled(meter.checking || meter.rates.last?.canProbe != true || model.busy)
                        if meter.rates.last?.canProbe != true {
                            Text("Requires StatsService and a supported profile or chain without routing rules")
                        }
                        Button("Refresh engine status") { model.command() }
                    } label: { Label("Internet", systemImage: "cloud") }
                }.foregroundStyle(cyan).padding(16)
            }.frame(maxWidth: .infinity, maxHeight: .infinity)
                .nexusPanel()
            StationBar(model:model,proxy:model.systemProxy,state:model.station,chain:chain,navigate:navigate)
            VStack(spacing: 5) {
                HStack {
                    Label("Traffic", systemImage: "arrow.up.arrow.down").foregroundStyle(cyan)
                    if active { FlowBadge(meter:meter) }
                    Spacer()
                    RateValue(meter:meter,rx:true)
                    RateValue(meter:meter,rx:false)
                    Spacer()
                    Text(meter.checking ? "HTTPS…" : meter.result).monospaced()
                }
                SignalScope(samples: meter.rates.history).frame(height: 52)
                HStack {
                    Text(active ? uiText(meter.totals) : "Xray SOCKS · —").lineLimit(1)
                    Spacer()
                    if let ip = meter.externalIP, !meter.checking {
                        Text((meter.rates.last?.viaChain == true ? "Chain exit IP · " : "External IP · ") + ip)
                            .textSelection(.enabled).lineLimit(1).truncationMode(.middle).help(ip)
                    }
                }.font(.caption.monospaced()).foregroundStyle(NexusTheme.muted).frame(height: 15)
            }.padding(12).nexusPanel()
        }.padding(20).onAppear { model.command() }
    }
}

private struct NexusCanvas: View {
    let intensity: Double
    private var active: Bool { intensity > 0 }
    let time: Double
    let progress: Double
    let status: ConnectionManager.Phase
    var body: some View {
        Canvas { ctx, size in
            let x = size.width/2, y = size.height/2
            let r = min(size.height*0.39, size.width*0.23)
            let c = status == .stopped || status == .unknown ? NexusTheme.accent.opacity(0.42) : status.tone.tone
            let t = time.truncatingRemainder(dividingBy: 120)
            let halo = Path(ellipseIn: CGRect(x:x-r*1.6,y:y-r*1.6,width:r*3.2,height:r*3.2))
            ctx.fill(halo, with: .radialGradient(Gradient(colors: [c.opacity(0.30), c.opacity(0.08), .clear]), center: CGPoint(x:x,y:y), startRadius: 0, endRadius: r*1.6))
            let globe = Path(ellipseIn: CGRect(x:x-r,y:y-r,width:r*2,height:r*2))
            ctx.fill(globe, with: .radialGradient(Gradient(colors: [c.opacity(0.85), c.opacity(0.32), NexusTheme.canvas, .black]), center: CGPoint(x:x-r*0.35,y:y-r*0.4), startRadius: 0, endRadius: r*1.5))
            for i in 0..<6 {
                let a = r * (1 + Double(i)*0.13)
                if i == 2 || i == 4 {
                    let angle = t * Double.pi * (i == 2 ? 1/15.0 : -1/20.0)
                    let px = x + a*cos(angle), py = y + a*0.75*sin(angle)
                    for d in [6.0, 2.0] {
                        ctx.fill(Path(ellipseIn: CGRect(x: px-d, y: py-d, width: 2*d, height: 2*d)), with: .color(c.opacity(d == 6 ? 0.22 : 1)))
                    }
                }
                ctx.stroke(Path(ellipseIn: CGRect(x:x-a,y:y-a*0.75,width:a*2,height:a*1.5)), with:.color(c.opacity(0.25)), lineWidth:1)
            }
            for i in 0..<9 {
                let f = Double(i-4)/5
                let w = r*sqrt(1-f*f)
                ctx.stroke(Path(ellipseIn:CGRect(x:x-w,y:y-r,width:w*2,height:r*2)),with:.color(c.opacity(0.25)),lineWidth:0.7)
                let yy = y+r*f
                var p = Path(); p.move(to:CGPoint(x:x-w,y:yy)); p.addLine(to:CGPoint(x:x+w,y:yy))
                ctx.stroke(p,with:.color(c.opacity(0.30)),lineWidth:0.7)
            }
            ctx.stroke(Path(ellipseIn:CGRect(x:x-r,y:y-r,width:r*2,height:r*2)),with:.color(c.opacity(0.75)),lineWidth:1.5)
            let ring = CGRect(x:x-r*1.08,y:y-r*1.08,width:r*2.16,height:r*2.16)
            if status.tone == .pending {
                var arc = Path()
                arc.addArc(center:CGPoint(x:x,y:y),radius:r*1.08,startAngle:.degrees(t*180),endAngle:.degrees(t*180+112),clockwise:false)
                ctx.stroke(arc,with:.color(c),lineWidth:3)
            } else if status == .connected || status == .degraded || status == .failed {
                ctx.stroke(Path(ellipseIn:ring),with:.color(c.opacity(0.6+0.3*sin(t*3))),lineWidth:2)
            }
            for i in 0..<96 {
                let a = Double(i)*Double.pi/48
                let base = r*0.78
                let length = active ? 3+16*intensity*abs(sin(a*7+t*2)*cos(a*3-t)) : 3
                var p=Path(); p.move(to:CGPoint(x:x+cos(a)*base,y:y+sin(a)*base)); p.addLine(to:CGPoint(x:x+cos(a)*(base+length),y:y+sin(a)*(base+length)))
                ctx.stroke(p,with:.color(i<48 ? c : Color.mint.opacity(0.2 + 0.6*min(1,intensity*4))),lineWidth:1.6)
            }
            for side in [-1.0,1.0] { for i in 0..<7 {
                let end=x+side*size.width*0.47, yy=y+Double(i-3)*r*0.22
                let start=x+side*r*0.35
                var p=Path(); p.move(to:CGPoint(x:start,y:y)); p.addQuadCurve(to:CGPoint(x:end,y:yy),control:CGPoint(x:x+side*r*1.5,y:y))
                ctx.stroke(p,with:.color(c.opacity(0.04 + 0.09*min(1,intensity*4))),lineWidth:5)
                ctx.stroke(p,with:.color(c.opacity(0.12 + 0.63 * intensity)),lineWidth:1.2)
                if active { let u=(progress+Double(i)*0.17).truncatingRemainder(dividingBy:1), v=1-u
                    let px=v*v*start+2*v*u*(x+side*r*1.5)+u*u*end, py=v*v*y+2*v*u*y+u*u*yy
                    ctx.fill(Path(ellipseIn:CGRect(x:px-2,y:py-2,width:4,height:4)),with:.color(.mint.opacity(min(1,intensity*4))))
                }
            }}
            let core=Path(ellipseIn:CGRect(x:x-r*0.34,y:y-r*0.34,width:r*0.68,height:r*0.68))
            ctx.fill(core,with:.color(Color(red:0.035,green:0.09,blue:0.13))); ctx.stroke(core,with:.color(c),lineWidth:2)
            ctx.draw(Text("G").font(.system(size:r*0.43,weight:.heavy,design:.monospaced)).foregroundColor(c),at:CGPoint(x:x,y:y))
        }
    }
}

struct SystemProxyControl: View {
    @ObservedObject var proxy: SystemProxyModel
    let active: Bool
    let mixed: Bool
    var station = false
    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        if station {
            HStack(spacing: 7) {
                Menu("Options") { options }.fixedSize()
                activation
                Button("Check") { proxy.checkListeners() }.disabled(proxy.listenerMode == nil)
                Menu("Terminal") { exports }.fixedSize()
            }
        } else {
            VStack(alignment: .trailing, spacing: 5) {
                Menu {
                    options
                    Button("Check local listeners only") { proxy.checkListeners() }.disabled(proxy.listenerMode == nil)
                    activation
                    Divider()
                    Menu("Terminal exports · bash / zsh") { exports }
                } label: { Label("System Proxy", systemImage: "network") }.disabled(proxy.checking)
                Text(uiText(proxy.snapshot.label)).font(NexusTheme.metric)
                Text(uiText(proxy.message)).font(.caption2).foregroundStyle(.secondary)
                    .lineLimit(2).frame(maxWidth: 180, alignment: .trailing).help(proxy.message)
            }.onAppear { proxy.refresh() }
            .onChange(of: proxy.mode) { _, _ in proxy.refresh() }
            .onDisappear { proxy.cancelCheck() }
        }
    }

    @ViewBuilder private var options: some View {
        Text(uiText(proxy.message))
        Button("Refresh network settings") { proxy.refresh() }
        Divider()
        if proxy.hasJournal {
            Text(proxy.recordedService + " · " + proxy.snapshot.label)
        } else {
            Picker("Protocol", selection: $proxy.mode) {
                ForEach(ProxyMode.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            Picker("Service", selection: $proxy.selected) {
                Text("Select").tag("")
                ForEach(proxy.services, id: \.self) { Text($0).tag($0) }
            }
        }
    }

    @ViewBuilder private var activation: some View {
        if proxy.hasJournal {
            Button(proxy.snapshot == .original ? "Finish recovery" : "Restore macOS settings") {
                proxy.change(false, active: active)
            }.disabled(!proxy.snapshot.canRestore)
        } else {
            Button(proxy.selected.isEmpty ? "Enable" : "Enable on " + proxy.selected) { proxy.change(true, active: active) }
                .lineLimit(1).disabled(!active || proxy.selected.isEmpty || (proxy.mode.usesMixed && !mixed) || proxy.snapshot != .unmanaged)
                .help("Select a service in Options. HTTP/HTTPS needs Xray and sing-box.")
        }
    }

    @ViewBuilder private var exports: some View {
        Text("Copy, then paste into a terminal. Applies to that shell session only.")
        Divider()
        Button("Copy HTTP + HTTPS exports · :19080") {
            copyExports(ShellProxyExports.httpAndHTTPS, message: "HTTP/HTTPS exports copied")
        }.disabled(!active || !mixed)
        Text("Requires Xray and sing-box running.")
        Divider()
        Button("Copy SOCKS5 ALL_PROXY · :19081") {
            copyExports(ShellProxyExports.socks, message: "SOCKS5 exports copied")
        }.disabled(!active)
        Text("For terminal apps that support SOCKS proxy variables.")
    }
    private func copyExports(_ value: String, message: String) {
        let item = NSPasteboardItem()
        guard item.setString(value, forType: .string) else {
            proxy.feedback("Could not prepare terminal exports", failed: true)
            return
        }
        let board = NSPasteboard.general
        board.prepareForNewContents(with: .currentHostOnly)
        let copied = board.writeObjects([item])
        proxy.feedback(copied ? message : "Could not copy terminal exports", failed: !copied)
    }
}
