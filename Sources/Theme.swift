import SwiftUI
import Combine
import Foundation

enum NexusTheme {
    static let canvas = Color(red: 5/255, green: 9/255, blue: 17/255)
    static let sidebar = Color(red: 0.045, green: 0.083, blue: 0.127)
    static let panel = Color(red: 0.067, green: 0.125, blue: 0.18)
    static let accent = Color(red: 0, green: 229/255, blue: 1)
    static let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "Development"
}

extension View {
    func nexusPanel() -> some View {
        modifier(CyberPanel())
    }
}

final class WorkspaceNavigation: ObservableObject {
    @Published var selection = 0
}
struct WorkspaceShell: View {
    @ObservedObject var controls: ControlModel
    @ObservedObject var live: LiveData
    @ObservedObject var trust: TrustModel
    @ObservedObject var diagnostics: Model
    @AppStorage("ui.language") private var language = "en"
    @StateObject private var graph = GraphState()
    @StateObject private var firstRequest = FirstRequest()
    @StateObject private var meter = Telemetry()
    @StateObject private var navigation = WorkspaceNavigation()
    private func diagnose(_ issue:HealthIssue) {
        var target = issue
        if issue.source.hasPrefix("mTLS · ") {
            let profile = String(issue.source.dropFirst("mTLS · ".count))
            let core = controls.engines["xray"]
            let role = core?.entry == profile ? "Entry" : (core?.chainExit ?? controls.activeHost) == profile ? "Exit" : nil
            if let role { target = HealthIssue(source:role + " mTLS",message:issue.certificateWindow == nil ? issue.message : "",critical:issue.critical,certificateWindow:issue.certificateWindow) }
        }
        graph.selected = target.node
        graph.focus = target
        withAnimation(reduced ? nil : NexusTheme.page) { navigation.selection = 5 }
    }
    private let names = ["Overview", "Profiles", "Configuration", "Routing", "Traffic", "Diagnostics", "Settings"]
    private let icons = ["power", "square.stack", "doc.text", "point.3.connected.trianglepath.dotted", "waveform.path", "waveform.path.ecg", "gearshape"]
    private let cyan = NexusTheme.accent
    @Environment(\.accessibilityReduceMotion) private var reduced
    var body: some View {
        HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 8) {
                    CyberMark().frame(width: 28, height: 28).accessibilityHidden(true)
                    Text("GOST2GO").font(.title2.bold())
                }.foregroundStyle(cyan)
                Text("macOS Proxy Client").font(.caption).foregroundStyle(.secondary)
                ForEach(names.indices, id: \.self) { index in
                    Button { withAnimation(reduced ? nil : NexusTheme.page) { navigation.selection = index } } label: {
                        Label(uiText(names[index]), systemImage: icons[index])
                            .symbolVariant(navigation.selection == index ? .fill : .none)
                            .font(NexusTheme.body.weight(navigation.selection == index ? .semibold : .regular))
                            .frame(maxWidth: .infinity, alignment: .leading).padding(10)
                            .background(navigation.selection == index ? cyan.opacity(0.15) : Color.clear, in: RoundedRectangle(cornerRadius: 8))
                            .foregroundStyle(navigation.selection == index ? cyan : NexusTheme.muted)
                            .overlay(alignment: .leading) { if navigation.selection == index { RoundedRectangle(cornerRadius: 2).fill(cyan).frame(width: 3, height: 24) } }
                    }.buttonStyle(.plain).neonEdge(selected: navigation.selection == index)
                        .accessibilityAddTraits(navigation.selection == index ? .isSelected : [])
                }
                Spacer()
                LanguagePicker()
                Text(NexusTheme.version).font(.caption.monospaced()).foregroundStyle(.secondary)
            }.padding(18).frame(width: 210).background(NexusTheme.sidebar)
            Divider()
            GeometryReader { bounds in
                ZStack {
                ConfigurationView(model: controls).opacity(navigation.selection == 2 ? 1 : 0).allowsHitTesting(navigation.selection == 2).accessibilityHidden(navigation.selection != 2)
                switch navigation.selection {
                case 0: OverviewView(model: controls, meter: meter, alerts:AnyView(OverviewAlerts(issues:graph.issues) { issue in
                    diagnose(issue)
                })) { destination in
                    controls.station.destination = destination
                    withAnimation(reduced ? nil : NexusTheme.page) {
                        switch destination {
                        case .edit, .templates, .validate:
                            navigation.selection = 2
                            controls.ruleRequest = destination
                        default: navigation.selection = 1
                        }
                    }
                }
                case 1: ProfilesView(model: controls)
                case 2: EmptyView()
                case 3: RoutingWorkspace(data:live,controls:controls,meter:meter) { navigation.selection = 4 }.environmentObject(firstRequest)
                case 4: LiveView(data: live, controls: controls, meter: meter)
                case 5: HealthOverview(controls: controls, live: live, trust: trust, diagnostics: diagnostics, meter: meter, graph:graph)
                default: OrbitalSettings(model: controls).environmentObject(firstRequest)

                }
                }.frame(width:bounds.size.width,height:bounds.size.height)
            }
        }.font(NexusTheme.body).buttonStyle(CyberButton()).background(NexusTheme.canvas).foregroundColor(NexusTheme.ink).tint(cyan).preferredColorScheme(.dark)
        .background(ConnectionWatch(model:controls,meter:meter,graph:graph))
        .background(HealthMonitor(controls:controls,graph:graph,trust:trust,meter:meter,station:controls.station))
        .environment(\.diagnose, diagnose)
        .environment(\.locale,Locale(identifier:language))
        .onChange(of:controls.openDesktop,initial:true) { _,requested in
            if requested {
                UserDefaults.standard.set(3,forKey:"ui.settings.page")
                navigation.selection=6
                controls.openDesktop=false
            }
        }
        .onChange(of:controls.tun) { old,loaded in
            if old && !loaded && firstRequest.transparent { firstRequest.stop() }
        }
        .onDisappear { meter.stop() }
        .task(id: controls.connection.generation) {
            await meter.poll(controls, enabled: controls.engines["xray"]?.active == true)
        }
    }
}

struct NexusInputStyle: ViewModifier {
    @FocusState private var focused: Bool
    @Environment(\.isEnabled) private var enabled
    @Environment(\.accessibilityReduceMotion) private var reduce
    func body(content: Content) -> some View {
        content.textFieldStyle(.plain).focused($focused).padding(10)
            .background(NexusTheme.canvas, in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(focused ? NexusTheme.accent : NexusTheme.edge, lineWidth: focused ? 2 : 1).allowsHitTesting(false))
            .opacity(enabled ? 1 : 0.64)
            .animation(reduce ? nil : NexusTheme.quick, value: focused)
    }
}
extension View { func nexusInput() -> some View { modifier(NexusInputStyle()) } }
extension NexusTheme {
    static let signal = Color(red: 20/255, green: 184/255, blue: 166/255)
    static let body = NSFont(name: "Inter-Regular", size: 13).map { Font($0) } ?? .body
    static let metric = ["JetBrainsMono-Regular", "JetBrainsMonoNFM-Regular", "JetBrainsMonoNF-Regular"]
        .compactMap { NSFont(name: $0, size: 12) }.first.map { Font($0) } ?? .system(size: 12, design: .monospaced)
}

struct SignalGrid: View {
    var body: some View {
        Canvas { ctx, size in
            var lines = Path()
            for x in stride(from: 0.0, to: size.width, by: 32) {
                lines.move(to: CGPoint(x: x, y: 0))
                lines.addLine(to: CGPoint(x: x, y: size.height))
            }
            for y in stride(from: 0.0, to: size.height, by: 32) {
                lines.move(to: CGPoint(x: 0, y: y))
                lines.addLine(to: CGPoint(x: size.width, y: y))
            }
            ctx.stroke(lines, with: .color(NexusTheme.accent.opacity(0.095)), lineWidth: 0.6)
        }.background(NexusTheme.canvas.opacity(0.52)).allowsHitTesting(false).accessibilityHidden(true)
    }
}

struct SignalDial: View {
    let icon: String
    let active: Bool
    var body: some View {
        let color = active ? NexusTheme.signal : Color.secondary
        ZStack {
            Circle().stroke(color.opacity(0.3), lineWidth: 1)
            Circle().stroke(color, style: StrokeStyle(lineWidth: 3, dash: [1, 3])).padding(3)
            Circle().trim(from: 0.05, to: 0.95).stroke(color, style: StrokeStyle(lineWidth: 2, lineCap: .round)).rotationEffect(.degrees(-90)).padding(7)
            Image(systemName: icon).foregroundStyle(active ? NexusTheme.accent : .secondary)
        }.frame(width: 50, height: 50).shadow(color: color.opacity(active ? 0.6 : 0), radius: 5).accessibilityHidden(true)
    }
}

private final class ScopeMotion: ObservableObject { @Published var sliding = false }

struct SignalScope: View {
    let samples: [Speed]
    var lane: Bool? = nil  // nil shares the scale, true is RX, false is TX
    @Environment(\.accessibilityReduceMotion) private var reduced
    @Environment(\.scenePhase) private var scene
    @StateObject private var motion = ScopeMotion()

    var body: some View {
        let animate = !reduced && scene == .active && samples.count > 1
        let stamp = samples.last?.recorded
        ZStack {
            SignalGrid()
            TimelineView(.animation(minimumInterval:1/24,paused:!animate || !motion.sliding)) { tick in
                let t = animate ? min(1,max(0,tick.date.timeIntervalSince(stamp ?? tick.date)/0.55)) : 1
                let shift = 1-t*t*(3-2*t)
                Canvas { ctx, size in
                    let peak = samples.reduce(1.0) { max($0,lane == false ? 0 : $1.rx,lane == true ? 0 : $1.tx) }
                    let step = size.width / Double(lane == nil ? 59 : max(1,samples.count-1))
                    for rx in [true,false] where lane == nil || lane == rx {
                        let color = rx ? NexusTheme.accent : NexusTheme.signal
                        var path = Path()
                        var last = CGPoint.zero
                        for (i,sample) in samples.enumerated() {
                            let end = i == samples.count-1
                            let x = end ? size.width : size.width - step*(Double(samples.count-1-i)-shift)
                            let y = (size.height-8)*(1-(rx ? sample.rx : sample.tx)/peak)+4
                            let point = CGPoint(x:x,y:end && i>0 ? y+(last.y-y)*shift : y)
                            if i == 0 { path.move(to:point) }
                            else {
                                let dx = (point.x-last.x)*0.4
                                path.addCurve(to:point,control1:CGPoint(x:last.x+dx,y:last.y),
                                              control2:CGPoint(x:point.x-dx,y:point.y))
                            }
                            last = point
                            if end {
                                ctx.fill(Path(ellipseIn:CGRect(x:x-3,y:point.y-3,width:6,height:6)),with:.color(color))
                            }
                        }
                        ctx.stroke(path,with:.color(color.opacity(0.13)),lineWidth:6)
                        ctx.stroke(path,with:.color(color),lineWidth:1.6)
                        if lane != nil && samples.count > 1 {
                            path.addLine(to:CGPoint(x:size.width,y:size.height))
                            path.addLine(to:CGPoint(x:0,y:size.height))
                            ctx.fill(path,with:.linearGradient(Gradient(colors:[color.opacity(0.34),.clear]),startPoint:.zero,endPoint:CGPoint(x:0,y:size.height)))
                        }
                    }
                }
            }.padding(.horizontal,6)
            if samples.isEmpty { Text("Waiting for Xray samples").font(.caption).foregroundStyle(.secondary) }
        }.clipShape(RoundedRectangle(cornerRadius:6))
        .task(id:stamp) {
            motion.sliding = false
            guard animate, let stamp, Date().timeIntervalSince(stamp)<0.55 else { return }
            motion.sliding = true
            do { try await Task.sleep(for:.milliseconds(600)) } catch { return }
            motion.sliding = false
        }
    }
}

// @cyber_telemetry_ui · shared tokens and control states
extension NexusTheme {
    static let ink = Color(red: 0.91, green: 0.96, blue: 1)
    static let muted = Color(red: 0.67, green: 0.75, blue: 0.81)
    static let edge = Color(red: 0.18, green: 0.29, blue: 0.36)
    static let warning = Color(red: 1, green: 0.79, blue: 0.46)
    static let failure = Color(red: 1, green: 0.52, blue: 0.58)
    static let controlRadius: CGFloat = 7
    static let panelRadius: CGFloat = 12
    static let title = NSFont(name: "Inter-Bold", size: 23).map { Font($0) } ?? .system(size: 23, weight: .bold)
    static let quick = Animation.easeOut(duration: 0.14)
    static let page = Animation.easeInOut(duration: 0.20)
}

enum CyberState {
    case inactive, selected, running, pending, paused, warning, failed
    var tone: Color {
        switch self {
        case .inactive, .paused: return NexusTheme.muted
        case .selected, .pending: return NexusTheme.accent
        case .running: return NexusTheme.signal
        case .warning: return NexusTheme.warning
        case .failed: return NexusTheme.failure
        }
    }
    var symbol: String {
        switch self {
        case .inactive: return "circle"
        case .paused: return "pause.circle"
        case .selected: return "circle.inset.filled"
        case .running: return "checkmark.circle.fill"
        case .pending: return "clock"
        case .warning: return "exclamationmark.triangle"
        case .failed: return "xmark.octagon.fill"
        }
    }
}

struct CyberBadge: View {
    let title: String
    let state: CyberState
    init(_ title: String, _ state: CyberState) { self.title = title; self.state = state }
    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        Label(uiText(title), systemImage: state.symbol).font(.caption.weight(.medium))
            .foregroundStyle(state == .running ? NexusTheme.ink : state.tone)
            .padding(.horizontal, 8).padding(.vertical, 4)
            .background(state.tone.opacity(0.11), in: Capsule())
            .overlay(Capsule().strokeBorder(state.tone.opacity(0.48)))
    }
}

struct CyberTitle: View {
    let title: String
    let symbol: String
    init(_ title: String, _ symbol: String) { self.title = title; self.symbol = symbol }
    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        HStack(spacing: 10) {
            Image(systemName: symbol).font(.system(size: 17, weight: .medium))
                .foregroundStyle(NexusTheme.accent).frame(width: 32, height: 32)
                .background(NexusTheme.accent.opacity(0.09), in: RoundedRectangle(cornerRadius: 9))
                .accessibilityHidden(true)
            Text(uiText(title)).font(NexusTheme.title).foregroundStyle(NexusTheme.ink)
        }.accessibilityAddTraits(.isHeader)
    }
}

struct CyberButton: ButtonStyle {
    enum Kind { case standard, primary, tab(Bool) }
    var kind: Kind = .standard
    func makeBody(configuration: Configuration) -> some View {
        Face(configuration: configuration, kind: kind)
    }
    private struct Face: View {
        let configuration: ButtonStyleConfiguration
        let kind: Kind
        @Environment(\.isEnabled) private var enabled
        @Environment(\.isFocused) private var focus
        @Environment(\.accessibilityReduceMotion) private var reduce
        @Environment(\.colorSchemeContrast) private var contrast
        @StateObject private var pointer = CyberPointer()
        private var primary: Bool { if case .primary = kind { return true }; return false }
        private var selected: Bool { if case .tab(true) = kind { return true }; return false }
        var body: some View {
            let hot = enabled && (pointer.inside || focus || selected)
            let tone = configuration.role == .destructive ? NexusTheme.failure : NexusTheme.accent
            let shape = RoundedRectangle(cornerRadius: NexusTheme.controlRadius, style: .continuous)
            let solid = primary && enabled
            let line = focus ? NexusTheme.ink : (hot || solid ? tone : NexusTheme.edge)
            configuration.label
                .font(NexusTheme.body.weight(selected || solid ? .semibold : .regular))
                .foregroundStyle(!enabled ? NexusTheme.muted : solid ? NexusTheme.canvas : hot || configuration.role == .destructive ? tone : NexusTheme.ink)
                .padding(.horizontal, 9).padding(.vertical, 5)
                .background(shape.fill(solid ? tone : NexusTheme.panel)
                    .overlay(shape.fill(tone.opacity(hot && !solid ? 0.12 : 0)))
                    .shadow(color: tone.opacity(hot || solid ? 0.18 : 0), radius: 6))
                .overlay(shape.strokeBorder(line, lineWidth: focus || contrast == .increased ? 2 : 1).allowsHitTesting(false))
                .contentShape(shape)
                .opacity(!enabled ? 0.68 : configuration.isPressed ? 0.74 : 1)
                .onHover { pointer.inside = $0 }
                .animation(reduce ? nil : NexusTheme.quick, value: hot)
                .accessibilityAddTraits(selected ? .isSelected : [])
        }
    }
}

final class CyberPointer: ObservableObject {
    @Published var inside = false
}

struct CyberPanel: ViewModifier {
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceTransparency) private var opaque
    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: NexusTheme.panelRadius, style: .continuous)
        content.background(shape.fill(LinearGradient(colors: [NexusTheme.panel, opaque ? NexusTheme.panel : NexusTheme.sidebar],
                                                     startPoint: .topLeading, endPoint: .bottomTrailing))
            .shadow(color: .black.opacity(0.26), radius: 8, y: 3))
            .overlay(shape.strokeBorder(contrast == .increased ? NexusTheme.muted : NexusTheme.edge).allowsHitTesting(false))
    }
}

// Same 40 × 40 geometry as the Routing simulator's SVG.
struct CyberMark: View {
    var body: some View {
        Canvas { context, size in
            let scale = min(size.width, size.height) / 40
            context.translateBy(x: size.width / 2 - 20 * scale, y: size.height / 2 - 20 * scale)
            context.scaleBy(x: scale, y: scale)
            let ring = Path(ellipseIn: CGRect(x: 5, y: 5, width: 30, height: 30))
            context.stroke(ring, with: .foreground, style: StrokeStyle(lineWidth: 3, dash: [36, 11]))
            var bolt = Path()
            bolt.move(to: CGPoint(x: 37, y: 1))
            bolt.addLine(to: CGPoint(x: 11, y: 21))
            bolt.addLine(to: CGPoint(x: 20, y: 21))
            bolt.addLine(to: CGPoint(x: 4, y: 39))
            bolt.addLine(to: CGPoint(x: 30, y: 17))
            bolt.addLine(to: CGPoint(x: 21, y: 17))
            bolt.closeSubpath()
            context.fill(bolt, with: .foreground)
        }
    }
}
