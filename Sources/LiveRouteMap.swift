import SwiftUI
import Combine

struct RoutingWorkspace: View {
    @StateObject private var previewPolicy=PolicySheet()
    @EnvironmentObject private var gate:FirstRequest
    @ObservedObject var data: LiveData
    @ObservedObject var controls: ControlModel
    @ObservedObject var meter:Telemetry
    let traffic: () -> Void
    @AppStorage("routing.simulation") private var simulation = false
    @AppStorage("ui.language") private var language = "en"
    var body: some View {
        VStack(spacing:12) {
            HStack {
                Label("Route Map",systemImage:"point.3.connected.trianglepath.dotted").font(.title2.bold())
                Spacer()
                if !simulation {
                    Button { gate.settings=true } label:{
                        Label("ASK",systemImage:gate.ready ? "shield.fill" : "shield")
                    }.buttonStyle(CyberButton(kind:.tab(gate.ready)))
                    Button { controls.appDraft=AppRuleDraft("",controls.applicationRules) } label:{
                        Label("Application rules",systemImage:"slider.horizontal.3")
                        Text(String(controls.applicationRules.count))
                    }
                }
                Button { previewPolicy.shown=true } label: { Label("Policy Simulator",systemImage:"scope") }
                    .help("Policy Simulator")
                    .sheet(isPresented:$previewPolicy.shown) { PolicySimulator(model:controls) }
                Button("LIVE"){ simulation=false }.buttonStyle(CyberButton(kind:.tab(!simulation)))
                Button("SIMULATION"){ simulation=true }.buttonStyle(CyberButton(kind:.tab(simulation)))
            }
            if simulation {
                RouteMap().id(language).clipShape(RoundedRectangle(cornerRadius:NexusTheme.panelRadius)).nexusPanel()
            } else {
                LiveRouteMap(data:data,controls:controls,meter:meter,traffic:traffic)
            }
        }.padding(20)
            .sheet(isPresented:$gate.settings) { FirstRequestSettings(gate:gate,controls:controls) }
            .sheet(item:$controls.appDraft) { draft in
                ApplicationRules(model:controls,draft:draft)
            }
    }
}

private extension TrafficRow {
    var applicationKey:String {
        client.map { $0.pid>0 ? "pid-\($0.pid)-\($0.name)" : "path-"+($0.executable ?? key) } ?? "event-\(key)"
    }
}

private final class MapCursor: ObservableObject {
    @Published var selected:String?
    @Published var topApp:String?
    @Published var pulse=Date.distantPast
}

private struct RouteBeam: View {
    let count,index:Int
    let appCount,appIndex:Int
    let offset:CGFloat
    let row:TrafficRow
    let color:Color
    let pulse:Date
    @Environment(\.accessibilityReduceMotion) private var reduced
    private var action:String { row[1]=="rejected" ? "REJECT" : row[5] }
    private var halted:Bool { ["ASK","REJECT","Unknown"].contains(action) }
    private var exitTitle:String {
        switch action {
        case "DIRECT": return uiText("Direct exit")
        case "PROXY": return uiText("Proxy exit")
        case "CHAIN": return uiText("Chain exit")
        case "DoT": return "DNS · TLS"
        case "ASK": return uiText("Pending")
        case "REJECT": return uiText("Blocked")
        default: return uiText("Unknown")
        }
    }

    private func wire(_ a:CGPoint,_ b:CGPoint) -> Path {
        let x=(a.x+b.x)/2
        var path=Path()
        path.move(to:a)
        path.addCurve(to:b,control1:CGPoint(x:x,y:a.y),control2:CGPoint(x:x,y:b.y))
        return path
    }

    private func draw(_ ctx:inout GraphicsContext,_ size:CGSize,_ tick:Date) {
        let w=size.width, mid=size.height/2
        let a=CGPoint(x:w*0.19,y:mid-56), b=CGPoint(x:w/2,y:mid+4), c=CGPoint(x:w*0.81,y:mid+4)
        let dim=NexusTheme.accent.opacity(0.26)
        let origin=offset+26
        let first=max(0,Int(floor(-origin/62)))
        for i in first..<max(first,min(first+7,appCount)) where i != appIndex {
            let y=origin+CGFloat(i)*62
            if (0...size.height).contains(y) {
                ctx.stroke(wire(CGPoint(x:0,y:y),a),with:.color(dim),lineWidth:1)
            }
        }
        for i in 0..<count where i != index {
            let y=mid + (CGFloat(i)-CGFloat(count-1)/2)*62
            ctx.stroke(wire(c,CGPoint(x:w,y:y)),with:.color(dim),lineWidth:1)
        }
        let y=mid + (CGFloat(index)-CGFloat(count-1)/2)*62
        let sourceY=origin+CGFloat(appIndex)*62
        let points=[CGPoint(x:0,y:sourceY),a,b,c,CGPoint(x:w,y:y)]
        let phase = CGFloat(tick.timeIntervalSince(pulse).truncatingRemainder(dividingBy:1))
        for i in 0..<4 {
            if i==0 && !(0...size.height).contains(sourceY) { continue }
            let from=points[i],to=points[i+1]
            let line=wire(from,to)
            if halted && i>0 {
                ctx.stroke(line,with:.color(dim),lineWidth:1)
                continue
            }
            ctx.stroke(line,with:.color(color.opacity(0.10)),lineWidth:5)
            ctx.stroke(line,with:.color(color),lineWidth:2.1)
            guard !halted,!reduced,pulse != .distantPast else { continue }
            // Sample the same cubic as wire(), without allocating trimmed paths per dot.
            let dots=max(2,Int(hypot(to.x-from.x,to.y-from.y)/43))
            for n in 0..<dots {
                let t=(CGFloat(n)+phase)/CGFloat(dots)
                let ease=t*t*(3-2*t)
                let x=from.x+(to.x-from.x)*(t*t*t+1.5*t*(1-t))
                let y=from.y+(to.y-from.y)*ease
                ctx.fill(Path(ellipseIn:CGRect(x:x-3.8,y:y-3.8,width:7.6,height:7.6)),with:.color(color))
            }
        }
    }

    private func hub(_ title:String,_ detail:String,_ icon:String,_ width:CGFloat) -> some View {
        let color=NexusTheme.accent
        return VStack(spacing:4) {
            ZStack {
                Canvas { ctx,size in
                    var hex=Path()
                    for i in 0..<6 {
                        let angle=Double(i)*Double.pi/3
                        let p=CGPoint(x:32+sin(angle)*29,y:32-cos(angle)*29)
                        if i==0 { hex.move(to:p) } else { hex.addLine(to:p) }
                    }
                    hex.closeSubpath()
                    ctx.fill(hex,with:.color(NexusTheme.canvas))
                    ctx.fill(hex,with:.linearGradient(Gradient(colors:[color.opacity(0.06),color.opacity(0.03)]),startPoint:.zero,endPoint:CGPoint(x:40,y:60)))
                    ctx.stroke(hex,with:.color(color),lineWidth:1.8)
                }
                Image(systemName:icon).font(.system(size:24,weight:.medium))
            }.frame(width:64,height:64).shadow(color:color.opacity(0.12),radius:4)
            Text(title).font(.system(size:12,weight:.medium,design:.monospaced))
            Text(detail).font(.system(size:11,design:.monospaced)).foregroundStyle(NexusTheme.muted)
        }.foregroundStyle(color).lineLimit(1).minimumScaleFactor(0.76).frame(width:width,height:102,alignment:.top)
    }
    var body: some View {
        GeometryReader { geo in
            let w=geo.size.width,mid=geo.size.height/2
            TimelineView(.animation(minimumInterval:1/24,paused:reduced || halted || pulse == .distantPast)) { tick in
                Canvas { ctx,size in draw(&ctx,size,tick.date) }
            }
            hub("Xray",row.client?.name ?? row[2].uppercased(),"cube",w*0.34).position(x:w*0.19,y:mid-37)
            hub(uiText(action),row.site.map { "GEOSITE #\($0.line)" } ?? row[0],"cube",w*0.34).position(x:w/2,y:mid+23)
            hub(exitTitle,halted ? "" : row[2].uppercased()+" · "+row[4],"cube",w*0.34).position(x:w*0.81,y:mid+23)
            if !halted {
                Text(verbatim:action).font(.system(size:11,design:.monospaced))
                    .foregroundStyle(color).position(x:w*0.655,y:mid-17)
            }
        }
    }
}

private struct MapRates: View {
    let values:[Double]
    let name:String
    let color:Color
    var body: some View {
        VStack(alignment:.leading,spacing:9) {
            HStack {
                Text(name).bold()
                Spacer()
                Text(values.last.map { SocketSample.bytes(UInt64($0))+"/s" } ?? "—").foregroundStyle(color)
            }.font(.caption.monospaced())
            Canvas { ctx,size in
                guard values.count>1 else { return }
                let peak=max(1,values.max() ?? 1)
                var path=Path()
                for (i,v) in values.enumerated() {
                    let p=CGPoint(x:Double(i)*size.width/Double(values.count-1),y:(1-v/peak)*size.height)
                    if i==0 { path.move(to:p) } else { path.addLine(to:p) }
                }
                ctx.stroke(path,with:.color(color),lineWidth:1.6)
                path.addLine(to:CGPoint(x:size.width,y:size.height))
                path.addLine(to:CGPoint(x:0,y:size.height))
                ctx.fill(path,with:.linearGradient(Gradient(colors:[color.opacity(0.34),.clear]),startPoint:.zero,endPoint:CGPoint(x:0,y:size.height)))
            }.frame(height:78).background(SignalGrid())
        }.padding(12).nexusPanel()
    }
}

private struct LiveRouteMap: View {
    @EnvironmentObject private var gate:FirstRequest
    @ObservedObject var data:LiveData
    @ObservedObject var controls:ControlModel
    @ObservedObject var meter:Telemetry
    let traffic: () -> Void
    @StateObject private var cursor=MapCursor()
    @Environment(\.scenePhase) private var activity
    private var running:Bool { controls.engines["xray"]?.active == true }
    private func tone(_ r:TrafficRow) -> Color {
        if r[1]=="rejected" || ["ASK","REJECT"].contains(r[5]) { return Color(red:1,green:0.08,blue:0.28) }
        if r[5]=="DIRECT" { return NexusTheme.signal }
        return r[5]=="Unknown" ? NexusTheme.muted : NexusTheme.accent
    }
    private func node(_ r:TrafficRow,source:Bool,selected:Bool) -> some View {
        let color=NexusTheme.accent
        let route=uiText(r[1]=="rejected" ? "Blocked" : r[5])
        let subtitle=source ? (r.client.map { $0.pid>0 ? "PID \($0.pid)" : "Full TUN" } ?? r[0]) : ":\(r[4]) · "+route
        let title=source ? r.client?.name ?? uiText("Unidentified app") : r[3]
        return Button {
            cursor.selected=r.key
        } label: {
            HStack(spacing:8) {
                if source,let icon=r.client?.icon {
                    Image(nsImage:icon).resizable().frame(width:30,height:30)
                } else {
                    Image(systemName:source ? (r.client == nil ? "app.dashed" : "terminal") : (r[5]=="REJECT" ? "nosign" : "globe"))
                        .foregroundStyle(color).frame(width:30,height:30).background(color.opacity(0.14),in:Circle())
                }
                VStack(alignment:.leading,spacing:4) {
                    Text(verbatim:title).font(.system(size:13,weight:.regular,design:.monospaced)).truncationMode(.middle)
                    Text(verbatim:subtitle).font(.system(size:11,design:.monospaced)).foregroundStyle(NexusTheme.muted)
                }
            }.lineLimit(1).padding(.horizontal,9).frame(maxWidth:.infinity,minHeight:52,maxHeight:52,alignment:.leading)
                .background(NexusTheme.canvas.opacity(0.68),in:RoundedRectangle(cornerRadius:6))
                .overlay(RoundedRectangle(cornerRadius:6).stroke(selected ? color : color.opacity(0.12)))

        }.buttonStyle(.plain).help(title+" · "+subtitle)
            .contextMenu {
                Button("Application rules") {
                    controls.appDraft=AppRuleDraft(r.client?.executable ?? "",controls.applicationRules)
                }
            }
    }

    private func dashboard(_ rows:[TrafficRow]) -> some View {
        HStack(spacing:10) {
            VStack(alignment:.leading,spacing:6) {
                Label("Event log",systemImage:"waveform").foregroundStyle(NexusTheme.accent)
                ForEach(rows.indices,id:\.self) { i in
                    let r=rows[i]
                    Button { cursor.selected=r.key } label: {
                        HStack(spacing:8) {
                            Text(verbatim:r[0]).foregroundStyle(NexusTheme.muted)
                            Text(uiText(r[1]=="rejected" ? "Blocked" : r[5])).foregroundStyle(tone(r)).frame(width:68,alignment:.leading)
                            Text(verbatim:r[3]+":"+r[4]).truncationMode(.middle)
                        }.lineLimit(1).frame(maxWidth:.infinity,alignment:.leading).contentShape(Rectangle())
                    }.buttonStyle(.plain)
                }
            }.font(.system(size:11,design:.monospaced)).padding(12)
                .frame(maxWidth:.infinity,minHeight:130,alignment:.topLeading).nexusPanel()
            HStack(spacing:10) {
                MapRates(values:meter.rates.history.map(\.rx),name:"↓ RX",color:NexusTheme.accent)
                MapRates(values:meter.rates.history.map(\.tx),name:"↑ TX",color:NexusTheme.signal)
            }.frame(maxWidth:.infinity).help(meter.totals)
        }
    }
    private func diagram(_ rows:[TrafficRow],_ index:Int,_ mapWidth:CGFloat,_ events:[TrafficRow]) -> some View {
        let r=rows[index]
        var seen=Set<String>()
        let apps=events.filter { seen.insert($0.applicationKey).inserted }
        let top=apps.firstIndex { $0.applicationKey==cursor.topApp } ?? 0
        let appIndex=apps.firstIndex { $0.applicationKey==r.applicationKey } ?? 0
        return VStack(spacing:12) {
            HStack {
                Text("Applications")
                Text(verbatim:String(apps.count))
                Spacer()
                Text("Connection path")
                Spacer()
                Text("Destinations")
            }.font(.caption.monospaced()).foregroundStyle(NexusTheme.muted)
            HStack(spacing:0) {
                ScrollView(.vertical) {
                    LazyVStack(spacing:10) {
                        ForEach(apps,id:\.applicationKey) { app in
                            node(app,source:true,selected:app.applicationKey==r.applicationKey)
                        }
                    }.scrollTargetLayout()
                }.scrollTargetBehavior(.viewAligned)
                .scrollPosition(id:$cursor.topApp,anchor:.top)
                .onChange(of:apps.first?.applicationKey) { old,latest in
                    if cursor.topApp == nil || cursor.topApp == old { cursor.topApp=latest }
                }
                .frame(maxWidth:.infinity)
                ZStack {
                    RouteBeam(count:rows.count,index:index,appCount:apps.count,appIndex:appIndex,offset:-CGFloat(top)*62,row:r,color:tone(r),pulse:data.paused || !running || activity != .active || !data.error.isEmpty ? .distantPast : cursor.pulse)
                }.frame(width:min(mapWidth*0.69,max(mapWidth*0.57,mapWidth-408)))
                VStack(spacing:10) {
                    ForEach(rows.indices,id:\.self) { i in node(rows[i],source:false,selected:i==index) }
                }.frame(maxWidth:.infinity)
            }.frame(height:300)
            Divider()
            HStack {
                VStack(alignment:.leading,spacing:6) {
                    Text(verbatim:"\(r[0])   ·   \(r[2].uppercased())   ·   \(r[3]):\(r[4])")
                        .lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                    Text(verbatim:r.site?.description ?? (uiText(r[5])+"   ·   "+uiText(r[1])))
                        .foregroundStyle(tone(r)).textSelection(.enabled)
                }.font(NexusTheme.metric)
                Spacer()
                if r[5]=="ASK" {
                    Button("ASK · LIVE"){ gate.present() }
                } else {
                Button("Rule…") {
                    controls.appDraft=AppRuleDraft(r.client?.executable ?? "",controls.applicationRules)
                }
                Button("Analyze in Traffic") {
                    data.selectedFlow=FlowSelection(row:r.fields,session:data.snapshot.session,sample:r.sample,client:r.client,site:r.site)
                    traffic()
                }
                }
            }
        }.padding(16).background(NexusTheme.canvas,in:RoundedRectangle(cornerRadius:12))
    }
    var body: some View {
        let events=gate.waiting.map(\.row)+data.logRows
        let selected=events.firstIndex { $0.key == cursor.selected } ?? 0
        let start=min((selected/5)*5,max(0,events.count-5))
        VStack(spacing:12) {
            HStack {
                CyberBadge(data.error.isEmpty ? (data.paused ? "Paused" : running ? "Xray log" : "History") : "Refresh failed",data.error.isEmpty && running && !data.paused ? .selected : .paused)
                Text(verbatim:"\(events.isEmpty ? 0 : selected+1) / \(events.count)").font(NexusTheme.metric)
                Spacer()
                Button { cursor.selected=events[selected+1].key } label:{ Image(systemName:"chevron.left") }.disabled(selected+1>=events.count).help("Older event")
                Button { cursor.selected=events[selected-1].key } label:{ Image(systemName:"chevron.right") }.disabled(selected==0).help("Newer event")
                Button("Latest"){ cursor.selected=nil; cursor.topApp=events.first?.applicationKey }.disabled(cursor.selected==nil && (cursor.topApp==nil || cursor.topApp==events.first?.applicationKey))
                Button(uiText(data.paused ? "Resume log":"Pause log")){
                    data.paused.toggle()
                    if !data.paused { data.refresh(controls) }
                }
                Button("Refresh"){ data.refresh(controls,force:true); controls.command() }.disabled(controls.busy)
            }
            GeometryReader { geo in
            ScrollView {
                if events.isEmpty {
                    Label("No log events",systemImage:"tray").foregroundStyle(.secondary)
                        .frame(maxWidth:.infinity,minHeight:300).background(SignalGrid()).nexusPanel()
                } else {
                    let group=Array(events.dropFirst(start).prefix(5))
                    diagram(group,selected-start,geo.size.width-32,events)
                    dashboard(group)
                }
                Text("Xray log events, not active sockets. A route tag does not confirm delivery or TLS.")
                    .font(.caption).foregroundStyle(NexusTheme.muted).padding(.top,6)
            }
        }
        }
        .onAppear { data.refresh(controls); controls.command() }
        .onReceive(Timer.publish(every:2,on:.main,in:.common).autoconnect()) { _ in
            if activity == .active { data.refresh(controls) }
        }
        .onChange(of:data.snapshot.ids.first) { old,new in
            if let key=cursor.selected,!data.snapshot.ids.contains(key) { cursor.selected=nil }
            if old != nil,new != nil,running,!data.paused,cursor.selected==nil { cursor.pulse=Date() }
        }
        .onChange(of:cursor.selected) { _,_ in
            if running && !data.paused { cursor.pulse=Date() }
        }
        .task(id:cursor.pulse) {
            guard cursor.pulse != .distantPast else { return }
            do { try await Task.sleep(for:.milliseconds(1250)); cursor.pulse = .distantPast } catch {}
        }
    }
}
