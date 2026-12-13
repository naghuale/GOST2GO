import SwiftUI

struct DNSReading: Decodable {
    let ms:Double?
    let status:String
    let answers:Int
    let server:String
}

struct DNSPoint: Identifiable {
    let id = UUID()
    let time = Date()
    let name, family:String
    let result:DNSReading
    var tone:Color { result.status == "OK" ? NexusTheme.signal : NexusTheme.warning }
}

final class DNSHistory: ObservableObject {
    @Published var family = "A"
    @Published var running = false
    @Published var points = [DNSPoint]()
    @Published var confirm = false
}

struct DNSStream: View {
    @ObservedObject var model:ControlModel
    let host:String
    let family:String
    let token:String
    @StateObject private var history = DNSHistory()
    private var name:String { host.trimmingCharacters(in:.whitespacesAndNewlines) }
    private var selected:String { family == "A + AAAA" ? history.family : family }

    var body: some View {
        VStack(alignment:.leading,spacing:9) {
            HStack {
                Label("DNS probes",systemImage:"waveform.path.ecg").foregroundStyle(NexusTheme.accent)
                Spacer()
                if family == "A + AAAA" {
                    Picker("Records",selection:$history.family) { Text("A").tag("A"); Text("AAAA").tag("AAAA") }
                        .pickerStyle(.segmented).frame(width:108)
                } else { Text(family).font(NexusTheme.metric) }
                if history.running { ProgressView().controlSize(.small) }
                Button("Query") { history.confirm = true }
                    .disabled(name.isEmpty || name.utf8.count > 253 || model.busy || history.running || model.tun || model.engines["xray"]?.entry != nil)
                Button("Clear") { history.points.removeAll() }.disabled(history.running || history.points.isEmpty)
            }
            HStack(spacing:12) {
                SignalDial(icon:"waveform",active:history.running)
                ZStack {
                    SignalGrid()
                    spectrum
                    if history.points.isEmpty { Text("No manual samples").foregroundStyle(.secondary) }
                }.frame(height:70).clipped()
                if let last = history.points.last {
                    VStack(alignment:.trailing) {
                        Text(last.result.ms.map { String(format:"%.1f ms",$0) } ?? "—").font(NexusTheme.metric)
                        Text(uiText(last.result.status)).foregroundStyle(last.tone)
                    }
                }
            }
            if !history.points.isEmpty {
                ScrollView {
                    LazyVStack(spacing:2) {
                        ForEach(history.points.reversed()) { point in
                            HStack {
                                Text(point.time,style:.time).frame(width:84,alignment:.leading)
                                Text(point.family).frame(width:38)
                                Text(point.name).frame(maxWidth:.infinity,alignment:.leading).help(point.name)
                                Text(point.result.server).frame(maxWidth:.infinity,alignment:.leading).help(point.result.server)
                                Text(point.result.ms.map { String(format:"%.1f ms",$0) } ?? "—").frame(width:82,alignment:.trailing)
                                Text(uiText(point.result.status)).foregroundStyle(point.tone).frame(width:90)
                            }.font(.caption.monospaced()).lineLimit(1).truncationMode(.middle).padding(5).background(NexusTheme.canvas)
                        }
                    }
                }.frame(height:min(130,CGFloat(history.points.count)*28))
            }
            Text("Manual queries use a temporary Xray and the saved profile. Timing covers the DNS exchange. No system traffic capture.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
        }.padding(12).nexusPanel()
        .alert("DNS probes",isPresented:$history.confirm) {
            Button("Cancel",role:.cancel) {}
            Button("Query") { probe() }
        } message: { Text(name + " · " + selected + " · " + model.activeHost) }
    }

    private var spectrum:some View {
        Canvas { context,size in
            let rows = history.points.suffix(48)
            let peak = max(1,rows.compactMap { $0.result.ms }.max() ?? 1)
            let step = size.width / 48
            for (index,row) in rows.enumerated() {
                let height = max(4,(size.height-8)*CGFloat((row.result.ms ?? 0)/peak))
                let bar = CGRect(x:CGFloat(48-rows.count+index)*step,y:size.height-height-3,width:step*0.68,height:height)
                context.fill(Path(roundedRect:bar,cornerRadius:2),with:.linearGradient(Gradient(colors:[row.tone,row.tone.opacity(0.25)]),startPoint:CGPoint(x:0,y:bar.minY),endPoint:CGPoint(x:0,y:bar.maxY)))
            }
        }
    }

    private func probe() {
        guard !history.running, !model.busy, !model.tun, model.engines["xray"]?.entry == nil,
              let path = Bundle.main.path(forResource:"dns_engine",ofType:"py"),
              let data = try? JSONEncoder().encode(["name":name,"family":selected,"token":token]) else { return }
        let client = model, domain = name, record = selected
        history.running = true
        Task {
            let reading = await Task.detached(priority:.utility) { () -> DNSReading? in
                guard let output = try? client.invoke("/usr/bin/python3",["-I","-B",path],input:String(decoding:data,as:UTF8.self)) else { return nil }
                return try? JSONDecoder().decode(DNSReading.self,from:Data(output.utf8))
            }.value
            history.running = false
            history.points.append(DNSPoint(name:domain,family:record,result:reading ?? DNSReading(ms:nil,status:"Failed",answers:0,server:"—")))
            if history.points.count > 64 { history.points.removeFirst() }
        }
    }
}
