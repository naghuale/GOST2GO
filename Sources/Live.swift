import SwiftUI
import Foundation
import Combine
import AppKit
import UniformTypeIdentifiers

struct SocketSample: Decodable, Equatable {
    let rx, tx: UInt64
    let rtt: Double?

    static func bytes(_ n:UInt64) -> String {
        if n < 1024 { return "\(n) B" }
        let value = Double(n)
        if n < 1048576 { return String(format:"%.1f KiB",value/1024) }
        if n < 1073741824 { return String(format:"%.1f MiB",value/1048576) }
        return String(format:"%.1f GiB",value/1073741824)
    }
    var latency:String { rtt.map { String(format:"%.2f ms",$0) } ?? "—" }
}

struct ClientProcess: Decodable, Equatable {
    let pid: Int32
    var name: String
    var icon: NSImage? = nil
    var executable:String? = nil
    private enum CodingKeys: String, CodingKey { case pid, name, executable }

    @MainActor func resolved() -> ClientProcess {
        guard let app = NSRunningApplication(processIdentifier:pid),
              app.executableURL?.lastPathComponent == name else { return self }
        var copy = self
        copy.name = app.localizedName ?? name
        copy.icon = app.icon
        return copy
    }
}

struct ProcessLabel: View {
    let client: ClientProcess?
    var body: some View {
        HStack(spacing:5) {
            if let client {
                if let icon = client.icon {
                    Image(nsImage:icon).resizable().frame(width:15,height:15).accessibilityHidden(true)
                } else {
                    Image(systemName:"terminal").foregroundStyle(NexusTheme.accent).frame(width:15)
                }
                Text(client.name).lineLimit(1).truncationMode(.tail)
            } else {
                Text("—").foregroundStyle(.secondary)
            }
        }.help(client?.name ?? uiText("No verified local client"))
    }
}

struct TrafficRow {
    let key:String
    let site: SiteHit?
    let client: ClientProcess?
    let fields:[String]
    let sample:SocketSample?
    subscript(index:Int) -> String { fields[index] }
    var csv:[String] {
        guard let sample else { return fields + ["","",""] }
        return fields + [String(sample.rx),String(sample.tx),sample.rtt.map { String($0) } ?? ""]
    }
}

struct Snapshot: Decodable, Equatable {
    var sites: [String:SiteHit]? = nil
    var owners = [String:ClientProcess]()
    var samples = [String:SocketSample]()
    var proto="",host="",port=0
    var rows=[[String]]()
    var ids=[String]()
    var session = ""
}
final class LiveData:ObservableObject {
    @Published var snapshot=Snapshot()
    @Published var chosen=[String]()
    @Published var specific=true
    @Published var detail=false
    @Published var query=""
    @Published var route = "All routes"
    @Published var paused=false
    @Published var error=""
    @Published var transport = "All"
    @Published var hidden = Set<String>()
    @Published var exportNote = ""
    @Published var selectedFlow: FlowSelection?
    @Published var socketMode = false
    @Published var expandedLog = false
    var loading=false
    @MainActor func accept(_ snap:Snapshot) {
        var next = snap
        var resolved = [Int32:ClientProcess]()
        let sameSession = !snap.session.isEmpty && snap.session == snapshot.session
        for key in snap.ids {
            if sameSession, let known = snapshot.owners[key] {
                next.owners[key] = known
            } else if let raw = snap.owners[key] {
                if resolved[raw.pid] == nil { resolved[raw.pid] = raw.resolved() }
                next.owners[key] = resolved[raw.pid]
            }
        }
        if !hidden.isEmpty { hidden.formIntersection(snap.ids) }
        if snapshot != next { snapshot = next }
    }

    var logRows:[TrafficRow] {
        let s=snapshot
        let visible = s.rows.indices.filter { index in
            s.rows[index].count == 6 && (!s.ids.indices.contains(index) || !hidden.contains(s.ids[index]))
        }
        return visible.map { i -> TrafficRow in
            let sample = socketMode && s.ids.indices.contains(i) ? s.samples[s.ids[i]] : nil
            let client = s.ids.indices.contains(i) ? s.owners[s.ids[i]] : nil
            let site = s.ids.indices.contains(i) ? s.sites?[s.ids[i]] : nil
            return TrafficRow(key:s.ids.indices.contains(i) ? s.ids[i] : String(i),site:site,client:client,fields:s.rows[i],sample:sample)
        }
    }

    func refresh(_ controls:ControlModel,force:Bool=false) {
        guard !loading && (!paused || force),
              let script = Bundle.main.path(forResource:"flows",ofType:"py") else { return }
        let running = controls.engines["xray"]?.active == true
        let flags = running ? (socketMode ? ["--owners","--tcp"] : ["--owners"]) : []
        loading = true
        DispatchQueue.global(qos:.utility).async { [self] in
            do {
                let output = try controls.invoke("/usr/bin/python3",["-I","-B",script] + flags)
                let snap = try JSONDecoder().decode(Snapshot.self,from:Data(output.utf8))
                DispatchQueue.main.async {
                    self.loading = false
                    guard !self.paused || force else { return }
                    self.accept(snap)
                    self.error = ""
                }
            } catch {
                DispatchQueue.main.async { self.loading=false; self.error=error.localizedDescription }
            }
        }
    }
}
struct LiveView: View {
    @ObservedObject var data:LiveData
    @ObservedObject var controls:ControlModel
    let meter: Telemetry
    let cyan=NexusTheme.accent
    @Environment(\.locale) private var locale
    @Environment(\.scenePhase) private var activity
    private let routes = ["All routes","PROXY","CHAIN","DIRECT","REJECT","DoT","Unknown"]
    private func exportCSV(_ rows:[[String]]) {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.commaSeparatedText]
        panel.nameFieldStringValue = "GOST2GO-traffic.csv"
        panel.message = uiText("Includes visible destinations and ports.")
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let csv = rows.map { row in
            row.map { value -> String in
                let prefix = value.first.map { "=+-@".contains($0) } == true ? "'" : ""
                return "\"" + prefix + value.replacingOccurrences(of:"\"",with:"\"\"") + "\""
            }.joined(separator:",")
        }.joined(separator:"\r\n")
        do {
            try ("time,status,network,destination,port,route,local_rx_bytes,local_tx_bytes,local_rtt_ms\r\n" + csv).write(to:url,atomically:true,encoding:.utf8)
            data.exportNote = "CSV saved"
        } catch { data.exportNote = "CSV export failed" }
    }
    private func tone(_ route:String) -> Color {
        switch route {
        case "DIRECT": return NexusTheme.signal
        case "REJECT": return NexusTheme.warning
        case "Unknown": return NexusTheme.muted
        default: return cyan
        }
    }

    private func routePanel(_ events:[TrafficRow]) -> some View {
        VStack(alignment:.leading,spacing:10) {
            ScrollView(.horizontal,showsIndicators:false) {
                HStack(spacing:6) {
                    ForEach(routes,id:\.self) { route in
                        let count = route == "All routes" ? events.count : events.filter { $0[5] == route }.count
                        Button {
                            data.route = route
                        } label: {
                            HStack(spacing:4) {
                                Circle().fill(tone(route)).frame(width:6,height:6)
                                Text(uiText(route))
                                Text(String(count)).monospacedDigit()
                            }
                        }.buttonStyle(CyberButton(kind:.tab(data.route == route)))
                    }
                }
            }
        }
    }
    @ViewBuilder private func ruleControl(_ r:TrafficRow,session:String,canBlock:Bool) -> some View {
        if let site = r.site {
            Button {
                data.selectedFlow = FlowSelection(row:r.fields,session:session,sample:r.sample,client:r.client,site:site)
            } label: {
                Label("#"+String(site.line),systemImage:"globe")
                    .foregroundStyle(tone(site.action)).frame(width:68,height:22)
                    .background(tone(site.action).opacity(0.10))
            }.buttonStyle(.plain).help(site.description).accessibilityLabel(site.description)
        } else {
            Button {
                data.chosen=Array(r.fields.prefix(5))
                data.detail=true
            } label: {
                Image(systemName:"slider.horizontal.3").frame(width:68,height:22).contentShape(Rectangle())
            }.buttonStyle(.plain).foregroundStyle(cyan)
                .accessibilityLabel("Rule…").disabled(r[2]=="—" || !canBlock)
                .help(uiText(canBlock ? "Temporary block" : "Requires a running single Xray profile without TUN or saved routing rules."))
        }
    }

    private func journal(_ rows:[TrafficRow],session:String,canBlock:Bool) -> some View {
        VStack(spacing:0) {
            HStack(spacing:0) {
                if !data.socketMode { Text("Time").trafficCell(76) }
                Text("Application").trafficCell(130)
                if !data.socketMode { Text("Protocol").trafficCell(78) }
                Text("Destination").trafficCell(nil)
                Text("Route").trafficCell(84)
                if data.socketMode {
                    Text("↓ RX").trafficCell(84)
                    Text("↑ TX").trafficCell(84)
                    Text("Local RTT").trafficCell(94)
                } else { Text("Status").trafficCell(84) }
                Text("Rule").frame(width:68)
            }.font(.system(size:11,weight:.semibold,design:.monospaced))
                .foregroundStyle(cyan).frame(height:26).background(cyan.opacity(0.09))
            ScrollView {
                LazyVStack(spacing:0) {
                    ForEach(rows.indices,id:\.self) { index in
                        let r = rows[index]
                        let blocked = r[5] == "REJECT"
                        let endpoint = r[3] + ":" + r[4]
                        HStack(spacing:0) {
                            if !data.socketMode { Text(r[0]).foregroundStyle(.secondary).trafficCell(76) }
                            ProcessLabel(client:r.client).trafficCell(130)
                            if !data.socketMode { Text(r[2].uppercased()).trafficCell(78) }
                            Button {
                                data.selectedFlow = FlowSelection(row:r.fields, session:session, sample:r.sample, client:r.client, site:r.site)
                            } label: {
                                Text(endpoint).foregroundStyle(cyan).truncationMode(.middle)
                                    .trafficCell(nil).contentShape(Rectangle())
                            }.buttonStyle(.plain)
                                .help(endpoint + " · " + uiText("Connection analysis") + " · dig / curl / whois")
                                .accessibilityHint("Connection analysis")
                            Text(uiText(r[5])).foregroundStyle(tone(r[5])).trafficCell(84)
                            if data.socketMode {
                                Text(r.sample.map { SocketSample.bytes($0.rx) } ?? "—")
                                    .foregroundStyle(cyan).trafficCell(84)
                                Text(r.sample.map { SocketSample.bytes($0.tx) } ?? "—")
                                    .foregroundStyle(NexusTheme.signal).trafficCell(84)
                                Text(r.sample?.latency ?? "—").trafficCell(94)
                            } else {
                                Text(uiText(blocked ? "Blocked" : r[1]))
                                    .foregroundStyle(r[1]=="accepted" && !blocked ? NexusTheme.signal : NexusTheme.warning)
                                    .trafficCell(84)
                            }
                            ruleControl(r,session:session,canBlock:canBlock)
                        }.font(.system(size:11.5,design:.monospaced)).frame(height:22)
                            .background(index.isMultiple(of:2) ? Color.clear : cyan.opacity(0.036))
                            .overlay(alignment:.bottom) { Rectangle().fill(cyan.opacity(0.09)).frame(height:0.5) }
                    }
                }
            }.overlay {
                if rows.isEmpty {
                    Label(uiText(data.query.isEmpty ? "No log events" : "No matches"),
                          systemImage:data.query.isEmpty ? "tray" : "magnifyingglass")
                        .foregroundStyle(NexusTheme.muted)
                }
            }
        }.lineLimit(1).clipShape(RoundedRectangle(cornerRadius:10)).nexusPanel()
    }

    var body:some View {
        let _ = locale
        let s=data.snapshot
        let rulesSaved = FileManager.default.fileExists(atPath:controls.home.appendingPathComponent("routing.conf").path)
        let canBlock = controls.engines["xray"]?.active == true && controls.engines["xray"]?.entry == nil &&
            !rulesSaved && !controls.tun && !controls.busy
        let events = data.logRows.filter { data.transport == "All" || $0[2] == data.transport }
        let rows = events.filter { (data.route == "All routes" || $0[5] == data.route) &&
            (data.query.isEmpty || $0.site?.description.localizedCaseInsensitiveContains(data.query) == true || $0.client?.name.localizedCaseInsensitiveContains(data.query) == true || $0.fields.joined(separator:" ").localizedCaseInsensitiveContains(data.query) ||
             uiText($0[5] == "REJECT" ? "Blocked" : $0[1]).localizedCaseInsensitiveContains(data.query) || uiText($0[5]).localizedCaseInsensitiveContains(data.query)) }
        let core=controls.engines["xray"]
        let running=core?.active == true
        VStack(spacing:12) {
            HStack {
                CyberBadge(running ? "Running" : "Stopped", running ? .running : .inactive)
                if running { FlowBadge(meter:meter) }
                Spacer()
                Toggle("TCP",isOn:$data.socketMode).toggleStyle(.switch)
                Button(data.paused ? "Resume" : "Pause log") { data.paused.toggle() }
                Button("Refresh"){ data.refresh(controls,force:true); controls.command() }.disabled(controls.busy)
            }
            if !data.expandedLog {
                TrafficPulse(meter:meter,exit:core?.chainExit ?? s.host,active:running,routed:rulesSaved)
            }
            routePanel(events)
            HStack {
                Picker("Protocol",selection:$data.transport) {
                    Text("All").tag("All")
                    Text("TCP").tag("tcp")
                    Text("UDP").tag("udp")
                }.pickerStyle(.segmented).frame(width:210)
                TextField("Filter",text:$data.query).nexusInput()
                Button(data.expandedLog ? "Collapse" : "Expand log"){data.expandedLog.toggle()}
                Button("Clear view"){data.hidden.formUnion(s.ids)}
                Button("Export CSV"){exportCSV(rows.map(\.csv))}
            }
            journal(rows,session:s.session,canBlock:canBlock)
            if !data.error.isEmpty { Text(data.error).foregroundStyle(.orange) }
        }.padding(18)
        .onAppear { data.refresh(controls); controls.command() }
        .onReceive(Timer.publish(every:2,on:.main,in:.common).autoconnect()) { _ in
            if activity == .active { data.refresh(controls) }
        }
        .onChange(of:data.socketMode) { _,_ in data.refresh(controls) }
        .onDisappear { data.selectedFlow=nil; data.detail=false }
        .sheet(isPresented:$data.detail) {
            if data.chosen.count==5 {
                VStack(alignment:.leading,spacing:14) {
                    Label("Temporary rule",systemImage:"shield").font(.title2.bold()).foregroundStyle(cyan)
                    Text(verbatim:data.chosen[3]+":"+data.chosen[4]).textSelection(.enabled)
                    Toggle("Only this port",isOn:$data.specific)
                    Text("Changing a temporary rule restarts Xray.")
                    HStack {
                        Button("Cancel"){data.detail=false}.keyboardShortcut(.cancelAction)
                        Spacer()
                        Button("Remove block"){
                            data.detail=false
                            controls.command("xray","allow")
                        }.disabled(!canBlock)
                        Button("Block") {
                            let fields=data.chosen
                            data.detail=false
                            controls.command("xray","deny",[fields[3],fields[2],data.specific ? fields[4] : "0"].joined(separator:"|"))
                        }.disabled(!canBlock)
                    }
                }.padding(24).frame(width:450).background(NexusTheme.canvas)
            }
        }
        .sheet(isPresented:Binding(get:{data.selectedFlow != nil},set:{if !$0 {data.selectedFlow=nil}})) {
            if let event=data.selectedFlow { FlowInspector(event:event,controls:controls){data.selectedFlow=nil} }
        }
    }
}

private struct TrafficPulse: View {
    @ObservedObject var meter: Telemetry
    let exit: String
    let active: Bool
    let routed: Bool
    @Environment(\.accessibilityReduceMotion) private var reduced
    @Environment(\.scenePhase) private var scene

    private func ring(_ symbol:String, _ color:Color, _ phase:Double) -> some View {
        ZStack {
            Circle().fill(RadialGradient(colors:[color.opacity(0.23),NexusTheme.canvas],center:.center,startRadius:0,endRadius:34))
            Circle().stroke(color.opacity(0.36),style:StrokeStyle(lineWidth:3,dash:[1,4]))
            Circle().trim(from:0.04,to:0.38).stroke(color,lineWidth:2).rotationEffect(.degrees(phase*360))
            Circle().stroke(color.opacity(0.9),lineWidth:1.6).padding(7)
            Image(systemName:symbol).font(.system(size:25,weight:.medium))
        }.foregroundStyle(color).frame(width:68,height:68).shadow(color:color.opacity(0.48),radius:6)
    }

    var body: some View {
        let moving = active && !reduced && scene == .active && (meter.fading || meter.intensity > 0)
        VStack(spacing:8) {
            TimelineView(.animation(minimumInterval:1.0/24,paused:!moving)) { timeline in
                let frame = meter.motion.frame(at:timeline.date.timeIntervalSinceReferenceDate)
                let power = active ? (moving ? frame.power : meter.intensity) : 0
                let phase = reduced ? 0 : frame.phase
                let light = min(1,power*4)
                HStack(spacing:0) {
                    VStack(alignment:.trailing,spacing:6) {
                        Text("01 · INBOUND").foregroundStyle(NexusTheme.accent)
                        Text("127.0.0.1:19081")
                    }.frame(width:132,alignment:.trailing).padding(.trailing,12)
                    ring("waveform.path.ecg",NexusTheme.accent,phase).opacity(0.58 + 0.42*light)
                    Canvas { ctx,size in
                        PhotonStream.draw(&ctx,start:0,end:size.width,y:size.height/2,radius:103,phase:phase,power:power,particles:light)
                    }.frame(height:72).opacity(0.32 + 0.68*light)
                    ring(routed ? "point.3.connected.trianglepath.dotted" : "globe",NexusTheme.signal,1-phase).opacity(0.58 + 0.42*light)
                    VStack(alignment:.leading,spacing:6) {
                        Text(LocalizedStringKey(routed ? "02 · ROUTING" : "02 · EXIT")).foregroundStyle(NexusTheme.signal)
                        Text(routed ? uiText("Policy engine") : exit).lineLimit(1).truncationMode(.middle).help(exit)
                    }.frame(width:132,alignment:.leading).padding(.leading,12)
                }.font(NexusTheme.metric)
            }
            HStack(spacing:14) {
                RateValue(meter:meter,rx:true)
                SignalScope(samples:meter.rates.history).frame(height:40)
                RateValue(meter:meter,rx:false)
            }.font(NexusTheme.metric)
        }.padding(14).background(SignalGrid().opacity(0.6)).nexusPanel()
    }
}

private extension View {
    func trafficCell(_ width:CGFloat?) -> some View {
        padding(.horizontal,8)
            .frame(width:width,alignment:.leading)
            .frame(maxWidth:width == nil ? .infinity : nil,maxHeight:.infinity,alignment:.leading)
            .overlay(alignment:.trailing) {
                Rectangle().fill(NexusTheme.accent.opacity(0.15)).frame(width:0.5)
            }
    }
}
