import SwiftUI
import Darwin

struct HostTicks {
    let user, system, idle, nice: UInt32

    static func read() -> HostTicks? {
        var info = host_cpu_load_info()
        var count = mach_msg_type_number_t(MemoryLayout<host_cpu_load_info>.size / 4)
        let host = mach_host_self()
        defer { mach_port_deallocate(mach_task_self_, host) }
        let length = Int(count)
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: length) {
                host_statistics(host, HOST_CPU_LOAD_INFO, $0, &count)
            }
        }
        guard result == KERN_SUCCESS else { return nil }
        let t = info.cpu_ticks
        return HostTicks(user: t.0, system: t.1, idle: t.2, nice: t.3)
    }

    func busy(since old: HostTicks) -> Double? {
        let used = Double(user &- old.user) + Double(system &- old.system) + Double(nice &- old.nice)
        let total = used + Double(idle &- old.idle)
        return total > 0 ? 100 * used / total : nil
    }
}

struct CoreOrbit: View {
    let icon: String
    let tint: Color
    let live: Bool
    let cpu: Double?
    @Environment(\.scenePhase) private var scene
    @Environment(\.accessibilityReduceMotion) private var reduced

    var body: some View {
        let light = live ? tint : NexusTheme.muted
        ZStack {
            Circle().fill(RadialGradient(colors: [light.opacity(live ? 0.26 : 0.05), .clear], center: .center, startRadius: 3, endRadius: 43))
            Circle().stroke(light.opacity(0.45), style: StrokeStyle(lineWidth: 3, dash: [1, 3])).padding(3)
            Circle().stroke(light.opacity(0.24), lineWidth: 5).padding(10)
            Circle().trim(from: 0, to: min(1,(cpu ?? 0)/100))
                .stroke(light, style: StrokeStyle(lineWidth: 5, lineCap: .round))
                .rotationEffect(.degrees(-90)).padding(10)
                .animation(reduced ? nil : .easeOut(duration: 0.55), value: cpu)
            if live {
                TimelineView(.animation(minimumInterval: 1/15, paused: reduced || scene != .active)) { frame in
                    let phase = reduced ? 0 : frame.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy: 8) / 8
                    ZStack {
                        Circle().trim(from: 0.38, to: 1)
                            .stroke(AngularGradient(colors: [.clear, light.opacity(0.08), light], center: .center),
                                    style: StrokeStyle(lineWidth: 2.5, lineCap: .round)).padding(6)
                        Circle().fill(.white).frame(width: 5, height: 5).offset(x: 35)
                            .shadow(color: light, radius: 4)
                    }.rotationEffect(.degrees(360 * phase))
                }
            }
            Image(systemName: icon).font(.system(size: 26, weight: .medium))
                .foregroundStyle(light).shadow(color: light.opacity(live ? 0.8 : 0), radius: 5)
        }.frame(width: 82, height: 82).accessibilityHidden(true)
    }
}

struct MetricWave: View {
    let points: [Double]
    let tint: Color
    var ceiling: Double? = nil
    var body: some View {
        ZStack {
            SignalGrid()
            Canvas { ctx, size in
                guard points.count > 1 else { return }
                let peak = ceiling ?? max(0.1, points.max() ?? 1)
                let step = (size.width-8)/29
                let start = 4 + step * CGFloat(30-points.count)
                var path = Path()
                for (i,v) in points.enumerated() {
                    let p = CGPoint(x: start + CGFloat(i)*step, y: 4 + (size.height-8)*(1-v/peak))
                    if i == 0 { path.move(to:p) } else { path.addLine(to:p) }
                }
                guard let tip = path.currentPoint else { return }
                var area = path
                area.addLine(to: CGPoint(x: tip.x,y:size.height))
                area.addLine(to: CGPoint(x:start,y:size.height))
                area.closeSubpath()
                ctx.fill(area,with:.linearGradient(Gradient(colors:[tint.opacity(0.38),.clear]),startPoint:.zero,endPoint:CGPoint(x:0,y:size.height)))
                ctx.stroke(path,with:.color(tint),style:StrokeStyle(lineWidth:1.6,lineJoin:.round))
                ctx.fill(Path(ellipseIn:CGRect(x:tip.x-2.5,y:tip.y-2.5,width:5,height:5)),with:.color(.white))
            }.shadow(color:tint.opacity(0.75),radius:3)
        }.accessibilityHidden(true)
    }
}

struct ProcessBreakdown: View {
    @ObservedObject var history: ServiceHistory
    let controls: ControlModel
    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        VStack(alignment: .leading, spacing: 12) {
            PerformanceBoard(history: history)
            HStack {
                Label("Process history", systemImage:"chart.xyaxis.line").font(.headline)
                Spacer()
                Text("2 s / UP TO 60 s").font(NexusTheme.metric).foregroundStyle(NexusTheme.accent)
            }
            Grid(alignment:.leading, horizontalSpacing: 30, verticalSpacing: 9) {
                GridRow {
                    Text("Process"); Text("Samples"); Text("Mean CPU"); Text("Peak CPU"); Text("RSS")
                }.foregroundStyle(NexusTheme.muted)
                ForEach(0..<3, id: \.self) { i in
                    let series = history.traces[i]
                    let values = series.points
                    GridRow {
                        Text(["Xray","sing-box","GOST2GO"][i]).foregroundStyle(NexusTheme.accent)
                        Text(String(values.count))
                        Text(values.isEmpty ? "—" : String(format:"%.2f%%",values.reduce(0,+)/Double(values.count)))
                        Text(values.max().map { String(format:"%.2f%%",$0) } ?? "—")
                        Text(series.last.map { String(format:"%.1f MiB",Double($0.rss)/1048576) } ?? "—")
                    }
                }
            }.font(NexusTheme.metric)
            Divider()
            HStack {
                CyberBadge(controls.busy ? "Controller busy" : "Controller idle", controls.busy ? .pending : .inactive)
                Text(uiText(controls.status)).lineLimit(2).textSelection(.enabled)
            }
            Text("100% CPU = one core. Each graph scales independently. TUN runs separately from the user sing-box process.").font(.caption).foregroundStyle(.secondary)
        }.padding().frame(maxWidth:.infinity,alignment:.leading).nexusPanel()
    }
}

struct HostDiagnostics: View {
    @ObservedObject var history: ServiceHistory
    private var thermal: String {
        switch ProcessInfo.processInfo.thermalState {
        case .nominal: return "Nominal"
        case .fair: return "Fair"
        case .serious: return "Serious"
        case .critical: return "Critical"
        @unknown default: return "Unknown"
        }
    }
    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        let host = ProcessInfo.processInfo
        let busy = history.host.last
        VStack(alignment:.leading,spacing:14) {
            HStack(spacing:18) {
                CoreOrbit(icon:"cpu",tint:NexusTheme.accent,live:busy != nil,cpu:busy)
                VStack(alignment:.leading,spacing:6) {
                    Text("macOS CPU").font(.headline)
                    Text(busy.map { String(format:"%.1f%%",$0) } ?? "—").font(.title.monospacedDigit())
                    Text("\(host.activeProcessorCount) \(uiText("logical cores"))").font(.caption)
                }
                MetricWave(points:history.host,tint:NexusTheme.accent,ceiling:100).frame(height:82)
            }
            Divider()
            HStack {
                Label(String(format:"%.0f GiB installed",Double(host.physicalMemory)/1073741824),systemImage:"memorychip")
                Spacer()
                Label("Uptime \(Int(host.systemUptime)/3600) h \(Int(host.systemUptime)/60%60) m",systemImage:"clock")
                Spacer()
                CyberBadge("Thermal · " + thermal, thermal == "Nominal" ? .running : .warning)
            }.font(NexusTheme.metric)
            Text("CPU across all cores · 0–100%. Load 1m is the system load average, not a percentage.").font(.caption).foregroundStyle(.secondary)
        }.padding().nexusPanel()
    }
}

private struct PerformanceBoard: View {
    @ObservedObject var history: ServiceHistory
    @Environment(\.locale) private var locale
    private var ru: Bool { locale.language.languageCode?.identifier == "ru" }
    private let colors: [Color] = [NexusTheme.accent, .mint, .orange]

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label(ru ? "Производительность" : "Performance", systemImage: "gauge.with.dots.needle.67percent")
                    .font(.headline).foregroundStyle(NexusTheme.accent)
                Spacer()
                Button(ru ? "Запомнить простой" : "Capture idle") {
                    var traces = history.traces
                    for i in traces.indices { traces[i].capture() }
                    history.traces = traces
                }.disabled(!history.traces.contains { $0.points.count >= 5 })
                Button(ru ? "Сбросить" : "Reset") {
                    for i in history.traces.indices { history.traces[i].reference = nil }
                }.disabled(!history.traces.contains { $0.reference?.first.flatMap { $0 } != nil })
            }
            HStack(spacing: 10) {
                ForEach(0..<3, id: \.self) { i in
                    column(i, history.traces[i])
                }
            }
            Text(ru ? "Сохраните простой до запуска нагрузки. Δ — разница со средним за 5 замеров. Мощность оценена по энергии процесса в macOS. Прочерк означает отсутствие данных." : "Capture idle before applying load. Δ compares with the mean of five samples. Power is estimated from macOS process energy. A dash means no data.")
                .font(.caption).foregroundStyle(NexusTheme.muted).fixedSize(horizontal: false, vertical: true)
        }
    }

    private func column(_ i: Int, _ series: ServiceTrend) -> some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack {
                Text(["Xray","sing-box","GOST2GO"][i]).bold()
                Spacer()
                Text(series.last.map { "PID \($0.pid)" } ?? "—").font(.caption.monospaced())
            }
            ForEach(0..<3, id: \.self) { k in
                let samples = series.metrics[k]
                let base = series.reference?[k]
                Divider()
                HStack {
                    Label(["CPU", "RSS", ru ? "Оценка" : "Estimate"][k],
                          systemImage: ["cpu","memorychip","bolt.fill"][k])
                        .foregroundStyle(colors[k])
                    Spacer()
                    Text(samples.last.map { String(format:"%.1f", $0) + ["%", " MiB", ru ? " мВт" : " mW"][k] } ?? "—")
                        .bold()
                }.font(NexusTheme.metric)
                MetricWave(points: samples, tint: colors[k]).frame(height: 32)
                HStack {
                    Text(ru ? "Простой" : "Idle")
                    Text(base.map { String(format:"%.1f", $0) } ?? "—")
                    Spacer()
                    if let base, let now = samples.last {
                        Text(String(format:"Δ %+.1f", now - base))
                    }
                }.font(.caption.monospacedDigit()).foregroundStyle(NexusTheme.muted)
            }
        }.padding(12).frame(maxWidth:.infinity).nexusPanel()
    }
}
