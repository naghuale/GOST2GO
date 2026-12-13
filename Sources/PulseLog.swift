import SwiftUI
import AppKit
import UniformTypeIdentifiers

struct PulseLog: View {
    @ObservedObject var graph: GraphState
    @Environment(\.accessibilityReduceMotion) private var reduced
    private let cyan = NexusTheme.accent

    private func tone(_ event:GraphEvent) -> Color {
        if event.failed { return NexusTheme.warning }
        switch event.category {
        case .secure,.routing,.probe: return Color(red:0.18,green:0.92,blue:0.74)
        case .info,.sync: return Color(red:0.42,green:0.71,blue:1)
        default: return cyan
        }
    }

    private func row(_ event:GraphEvent, first:Bool) -> some View {
        let color = tone(event)
        return HStack(alignment:.firstTextBaseline,spacing:10) {
            Text(event.time,format:.dateTime.hour(.twoDigits(amPM:.omitted)).minute().second())
                .foregroundStyle(NexusTheme.muted)
            Text(event.category.rawValue).font(.system(size:10,weight:.semibold,design:.monospaced))
                .foregroundStyle(color).frame(width:82).padding(.vertical,3)
                .background(color.opacity(0.09),in:RoundedRectangle(cornerRadius:4))
                .overlay(RoundedRectangle(cornerRadius:4).stroke(color.opacity(0.32)))
            if event.failed { Image(systemName:"exclamationmark.triangle.fill").foregroundStyle(color) }
            Text(event.text.components(separatedBy:" · ").map(uiText).joined(separator:" · ")).foregroundStyle(event.failed ? color : NexusTheme.ink)
                .textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
            Spacer(minLength:0)
        }.font(NexusTheme.metric).padding(.horizontal,9).padding(.vertical,4)
            .background(first ? color.opacity(0.075) : Color.clear)
            .overlay(alignment:.leading) {
                if first { Capsule().fill(color).frame(width:2).shadow(color:color,radius:4) }
            }
    }

    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        let rows = graph.journal.visible(graph.filter,failuresOnly:graph.failuresOnly)
        let used = graph.journal.events.count
        VStack(alignment:.leading,spacing:10) {
            HStack {
                Label("Telemetry event log",systemImage:"waveform.path.ecg").font(.headline)
                Spacer()
                Image(systemName:"circle.fill").font(.system(size:8)).foregroundStyle(cyan).shadow(color:cyan,radius:4)
                    .symbolEffect(.bounce,value:reduced ? nil : graph.journal.events.first?.id)
                Text("\(uiText("BUFFER"))  \(used)/\(PulseJournal.capacity)   ·   \(uiText("SHOWING"))  \(rows.count)")
                    .font(NexusTheme.metric).foregroundStyle(cyan)
            }
            HStack {
                Menu(graph.filter?.rawValue ?? uiText("All events")) {
                    Button("All events") { graph.filter = nil }
                    ForEach(PulseCategory.allCases,id:\.rawValue) { item in
                        Button(item.rawValue) { graph.filter = item }
                    }
                }.frame(width:145)
                Button("Errors only") { graph.failuresOnly.toggle() }
                    .buttonStyle(CyberButton(kind:.tab(graph.failuresOnly)))
                Spacer()
                Button("Export log") { save(rows) }.disabled(rows.isEmpty)
                    .help("Save visible entries as UTF-8 text, oldest first")
                Button("Clear buffer") {
                    graph.journal = PulseJournal()
                    graph.exportNote = ""
                }.disabled(used == 0).help("Remove all entries, including hidden categories")
            }
            if !graph.exportNote.isEmpty { Text(graph.exportNote).font(.caption) }
            LazyVStack(alignment:.leading,spacing:1) {
                if rows.isEmpty { Text("No matching events").foregroundStyle(.secondary).padding(10) }
                ForEach(rows) { event in
                    row(event,first:event.id == rows.first?.id)
                        .transition(reduced ? .identity : .opacity.combined(with:.move(edge:.top)))
                }
            }.padding(6).background(NexusTheme.canvas,in:RoundedRectangle(cornerRadius:9))
                .animation(reduced ? nil : .easeOut(duration:0.26),value:rows.first?.id)
        }
    }

    @MainActor private func save(_ rows:[GraphEvent]) {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.plainText]
        panel.nameFieldStringValue = "GOST2GO-events.txt"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try PulseJournal.export(rows).write(to:url,atomically:true,encoding:.utf8)
            graph.exportNote = "Saved \(rows.count) events"
        } catch { graph.exportNote = "Could not save event log" }
    }
}

struct RoutePulse: View {
    @ObservedObject var graph: GraphState
    @ObservedObject var controls: ControlModel
    @ObservedObject var meter: Telemetry
    private let cyan = NexusTheme.accent

    private func hop(_ title:String,_ symbol:String,_ value:String,_ status:String,_ state:CyberState) -> some View {
        let focused = graph.focus?.source.hasPrefix(title) == true || (title == "Local SOCKS" && graph.focus?.source == "SOCKS")
        let color = focused ? graph.focus?.tone.tone ?? cyan : state.tone
        return HStack(spacing:10) {
            Image(systemName:symbol).foregroundStyle(color).frame(width:26,height:26)
                .background(NexusTheme.canvas,in:Circle()).overlay(Circle().stroke(state.tone.opacity(0.5)))
            Text(uiText(title)).frame(width:100,alignment:.leading)
            Text(value).font(NexusTheme.metric).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            Spacer(minLength:2)
            CyberBadge(status,state)
        }.background(color.opacity(focused ? 0.16 : 0),in:RoundedRectangle(cornerRadius:6))
    }

    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        let core = controls.engines["xray"]
        let local = graph.layout.samples["xray"]
        let exit = core?.chainExit ?? controls.activeHost
        let tlsFailed = meter.probeFailure == "TLS error"
        let isFailed = meter.result == "HTTPS unavailable"
        VStack(alignment:.leading,spacing:8) {
            HStack {
                Label("Route checks",systemImage:"point.3.connected.trianglepath.dotted").font(.headline)
                Spacer()
                Button(uiText(meter.checking ? uiText("Checking…") : "Check HTTPS · api.ipify.org")) {
                    Task { await meter.check(controls) }
                }.disabled(meter.checking || controls.busy || meter.rates.last?.canProbe != true)
            }
            VStack(spacing:5) {
                hop("Gateway","desktopcomputer",graph.gateway,"Default IPv4",.inactive)
                hop("Local SOCKS","bolt.fill","127.0.0.1 · 19081",graph.median("xray"),
                    local == nil ? .inactive : local?.count == 3 ? .running : .failed)
                if let entry = core?.entry {
                    hop("Entry","arrow.down.right",entry,graph.layout.chain == nil ? "Configured" : graph.hopStatus(true),graph.layout.chain == nil ? .selected : graph.hopTone(true))
                }
                hop("Exit","arrow.up.right",exit.isEmpty ? "—" : exit,graph.layout.chain != nil ? graph.hopStatus(false) : exit.isEmpty ? "Unknown" : "Configured",graph.layout.chain != nil ? graph.hopTone(false) : exit.isEmpty ? .inactive : .selected)
                hop("Target TLS","lock.shield",meter.tlsMS.map { "From start · \($0) ms" } ?? "—",
                    tlsFailed ? "TLS error" : meter.tlsMS != nil ? "TLS Handshake OK" : "Unverified",tlsFailed ? .failed : meter.tlsMS != nil ? .running : .inactive)
                hop("HTTPS","globe","api.ipify.org",meter.checking ? "Checking" : (meter.probeFailure ?? meter.result),
                    meter.checking ? .pending : isFailed ? .failed : meter.externalIP == nil ? .inactive : .running)
            }.background(alignment:.leading) {
                Rectangle().fill(cyan.opacity(0.35)).frame(width:1).padding(.leading,13).padding(.vertical,13)
            }
            Text(uiText(meter.rates.last?.canProbe == true
                ? "Manual HTTPS check shares the exit IP with api.ipify.org. TLS and HTTPS times are cumulative. RTT is measured separately."
                : "HTTPS requires a supported Xray session with stats and no custom routing. Gateway and profiles show configuration only."))
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
        }.task(id:controls.busy) {
            guard !controls.busy else { return }
            let model = controls
            let gateway = await Task.detached(priority:.utility) {
                let output = try? model.invoke("/sbin/route",["-n","get","-inet","default"])
                for line in (output ?? "").split(separator:"\n") {
                    let fields = line.split(whereSeparator:{ $0.isWhitespace })
                    if fields.count == 2 && fields[0] == "gateway:" { return String(fields[1]) }
                }
                return "—"
            }.value
            if !Task.isCancelled { graph.gateway = gateway }
        }
    }
}
