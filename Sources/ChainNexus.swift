import SwiftUI

final class ChainChoice: ObservableObject {
    @Published var open = false
    @Published var entry = ""
    @Published var exit = ""
    @Published var dual = true
    @Published var focusExit = false
}

struct ChainEditor: View {
    @ObservedObject var model: ControlModel
    @ObservedObject var choice: ChainChoice
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var scene
    private var profiles: [String] {
        model.profiles.filter { !model.protectedProfiles.contains($0) }
    }
    private var locked: Bool { model.busy || model.tun || model.engines["xray"]?.active != false }
    private var valid: Bool {
        profiles.contains(choice.entry) && profiles.contains(choice.exit) &&
        choice.entry.lowercased() != choice.exit.lowercased()
    }

    private func field(_ exit: Bool) -> some View {
        let value = exit ? choice.exit : choice.entry
        let color = exit ? NexusTheme.signal : NexusTheme.accent
        return VStack(alignment: .leading, spacing: 6) {
            Label(uiText(exit ? "02   EXIT" : "01   ENTRY"), systemImage: exit ? "globe" : "bolt.fill")
                .font(NexusTheme.metric).foregroundStyle(color)
            Picker(exit ? "Exit" : "Entry", selection: Binding(get: { value }, set: { name in
                choice.focusExit = exit
                if exit { choice.exit = name } else { choice.entry = name }
            })) {
                Text("Choose profile…").tag("")
                ForEach(profiles, id: \.self) { Text($0).tag($0) }
                if !value.isEmpty && !profiles.contains(value) {
                    Text(uiText("Unavailable · ") + value).tag(value)
                }
            }.labelsHidden().disabled(locked)
        }.padding(12).frame(maxWidth: .infinity).nexusPanel()
            .overlay(RoundedRectangle(cornerRadius: 12).stroke(color.opacity(choice.focusExit == exit ? 0.9 : 0.1)))
    }

    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label("Proxy Chain", systemImage: "link").font(.title2.bold()).foregroundStyle(NexusTheme.accent)
                Spacer()
                Picker("Route", selection: $choice.dual) {
                    Text("Single profile").tag(false)
                    Text("Two profiles").tag(true)
                }.labelsHidden().pickerStyle(.segmented).frame(width: 245)
            }
            if choice.dual {
                Text("Mac → Entry → Exit → Internet. Websites see the exit IP.").foregroundStyle(.secondary)
                ZStack {
                    SignalGrid()
                    TimelineView(.animation(minimumInterval: 1.0/15, paused: reduceMotion || scene != .active)) { tick in
                        ChainNexus(entry: choice.entry, exit: choice.exit, power: 0,
                                   time: reduceMotion ? 0 : tick.date.timeIntervalSinceReferenceDate,
                                   focusExit: choice.focusExit, motion: !reduceMotion)
                    }
                    HStack(spacing: 0) {
                        ForEach([false,true], id: \.self) { exit in
                            Button { choice.focusExit = exit } label: {
                                Color.clear.contentShape(Rectangle())
                            }.buttonStyle(.plain).accessibilityLabel(exit ? "Highlight exit" : "Highlight entry")
                        }
                    }
                }.frame(height: 228).clipShape(RoundedRectangle(cornerRadius: 12)).nexusPanel()
                HStack(spacing: 12) {
                    field(false)
                    Button { (choice.entry, choice.exit) = (choice.exit, choice.entry) } label: {
                        Image(systemName: "arrow.left.arrow.right")
                    }.help("Swap entry and exit").disabled(locked)
                    field(true)
                }
                Text(profiles.count < 2 ? "Add or restore two profiles in Profiles." :
                     valid ? "TCP only · Xray 26.11.9 · No custom routing rules" : "Choose two different profiles.")
                    .font(.caption).foregroundStyle(valid ? Color.secondary : Color.orange)
            } else {
                Label(uiText("Mac → ") + (model.activeHost.isEmpty ? uiText("No active profile") : model.activeHost) + uiText(" → Internet"), systemImage: "network")
                    .padding().frame(maxWidth: .infinity).nexusPanel()
            }
            if locked { Text("Stop Xray and TUN to edit this route.").foregroundStyle(.orange) }
            HStack {
                Button("Close") { choice.open = false }.keyboardShortcut(.cancelAction)
                Spacer()
                Button("Apply for next start") {
                    guard let data = try? JSONEncoder().encode([choice.entry, choice.exit]) else { return }
                    model.command("xray", "chain", choice.dual ? String(decoding: data, as: UTF8.self) : "")
                    choice.open = false
                }.buttonStyle(CyberButton(kind: .primary)).disabled(locked || (choice.dual && !valid))
            }
        }.padding(22).frame(width: 620).background(NexusTheme.canvas)
    }
}

// Keep particle positions continuous when a fresh speed sample arrives.
final class PhotonClock: ObservableObject {
    private var anchor = 0.0
    private var offset = 0.0
    private var speed = 0.105

    func position(_ time: Double) -> Double {
        time == 0 ? 0 : (offset + (time - anchor) * speed).truncatingRemainder(dividingBy: 1)
    }

    func update(_ power: Double, at time: Double) {
        offset = position(time)
        anchor = time
        speed = 0.105 + 0.69 * power
    }
}

enum PhotonStream {
    static func draw(_ ctx: inout GraphicsContext, start: CGFloat, end: CGFloat, y: CGFloat,
                     radius: CGFloat, phase: Double, power: Double, particles: Double = 1) {
        let span = end - start
        let strength = 0.32 + power * 0.68
        for lane in 0..<3 {
            let tint = lane == 1 ? NexusTheme.signal : NexusTheme.accent
            func point(_ u: Double) -> CGPoint {
                let angle = (u * 1.65 - phase) * 2 * Double.pi + Double(lane) * 2.094
                let height = radius * (0.075 + 0.19 * power) * sin(.pi * u)
                return CGPoint(x: start + span * u, y: y + height * sin(angle))
            }
            var path = Path()
            path.move(to: point(0))
            for j in 1...64 { path.addLine(to: point(Double(j) / 64)) }
            ctx.stroke(path, with: .color(tint.opacity(strength * 0.09)), lineWidth: 7)
            ctx.stroke(path, with: .color(tint.opacity(strength * 0.55)), lineWidth: 0.9)
            guard particles > 0 else { continue }
            for i in 0..<4 {
                let u = (phase + Double(i) * 0.25 + Double(lane) * 0.083).truncatingRemainder(dividingBy: 1)
                let head = point(u)
                let brightness = particles * strength * min(1, u * 18, (1 - u) * 18)
                let tail = max(0, u - (0.045 + 0.065 * power))
                var trail = Path()
                trail.move(to: point(tail))
                for j in 1...6 { trail.addLine(to: point(tail + (u - tail) * Double(j) / 6)) }
                ctx.stroke(trail, with: .linearGradient(Gradient(colors: [.clear, tint.opacity(brightness)]),
                                                       startPoint: point(tail), endPoint: head), lineWidth: 2)
                let r = 1.55 + power
                let glow = CGRect(x: head.x - 4*r, y: head.y - 4*r, width: 8*r, height: 8*r)
                ctx.fill(Path(ellipseIn: glow), with: .radialGradient(Gradient(colors: [tint.opacity(brightness), .clear]),
                                                                    center: head, startRadius: 0, endRadius: 4*r))
                ctx.fill(Path(ellipseIn: glow.insetBy(dx: 3*r, dy: 3*r)), with: .color(.white.opacity(brightness)))
            }
        }
    }
}

struct ChainNexus: View {
    @StateObject private var clock = PhotonClock()
    let entry, exit: String
    let power, time: Double
    var focusExit: Bool? = nil
    var motion = true
    var status: ConnectionManager.Phase? = nil

    var body: some View {
        GeometryReader { geo in
            let w = geo.size.width, h = geo.size.height
            let radius = min(w * 0.095, h * 0.17)
            let y = h * 0.49
            let progress = clock.position(time)
            ZStack {
                Canvas { ctx, _ in
                    let a = w * 0.24, b = w * 0.76
                    var wire = Path()
                    wire.move(to: CGPoint(x: 0, y: y))
                    wire.addLine(to: CGPoint(x: w, y: y))
                    ctx.stroke(wire, with: .color(.cyan.opacity(0.23)), lineWidth: 1)
                    for center in [a, b] {
                        var dial = ctx
                        dial.translateBy(x: center, y: y)
                        let tint = center == a ? NexusTheme.accent : NexusTheme.signal
                        if let status, status != .local {
                            let ring = Path(ellipseIn:CGRect(x:-radius*1.52,y:-radius*1.52,width:radius*3.04,height:radius*3.04))
                            let alpha = status == .stopped ? 0.25 : 0.65 + 0.25*sin(time*3)
                            dial.stroke(ring,with:.color(status.tone.tone.opacity(alpha)),lineWidth:2)
                        }
                        if focusExit == (center == b) {
                            let pulse = motion ? (1 + sin(time * .pi)) / 2 : 0.65
                            let r = radius * (1.51 + 0.16 * pulse)
                            let ring = Path(ellipseIn: CGRect(x: -r, y: -r, width: 2*r, height: 2*r))
                            dial.stroke(ring, with: .color(tint.opacity(0.10 + pulse*0.14)), lineWidth: 9)
                            dial.stroke(ring, with: .color(tint.opacity(0.52 + pulse*0.48)), lineWidth: 1.8)
                        }
                        for scale in [1.32, 1.48, 1.92] {
                            let r = radius * scale
                            dial.stroke(Path(ellipseIn: CGRect(x: -r, y: -r, width: r*2, height: r*2)),
                                        with: .color(tint.opacity(0.22)), lineWidth: 0.7)
                        }
                        dial.rotate(by: .degrees(center == a ? 27 : -27))
                        dial.stroke(Path(ellipseIn: CGRect(x: -1.7*radius, y: -radius*0.43, width: 3.4*radius, height: radius*0.86)),
                                    with: .color(tint.opacity(0.5)), lineWidth: 1)
                        let angle = time.truncatingRemainder(dividingBy: 120) * Double.pi / (center == a ? 15 : -20)
                        let x = cos(angle)*radius*1.7, orbitY = sin(angle)*radius*0.43
                        for d in [7.0, 2.5] {
                            dial.fill(Path(ellipseIn: CGRect(x: x-d, y: orbitY-d, width: 2*d, height: 2*d)), with: .color(tint.opacity(d == 7 ? 0.23 : 1)))
                        }
                        dial.rotate(by: .radians(angle))
                        for tick in 0..<120 {
                            let long = tick % 10 == 0
                            dial.fill(Path(CGRect(x: -0.5, y: -1.43*radius, width: 1, height: long ? 7 : 2)),
                                      with: .color(tint.opacity(long ? 0.8 : 0.38)))
                            dial.rotate(by: .degrees(3))
                        }
                    }
                    PhotonStream.draw(&ctx, start: a + radius, end: b - radius, y: y,
                                      radius: radius, phase: progress, power: power)
                }
                node("01   ENTRY", entry, "bolt.fill", NexusTheme.accent, radius, w).position(x: w * 0.24, y: y)
                node("02   EXIT", exit, "globe", NexusTheme.signal, radius, w).position(x: w * 0.76, y: y)
            }
        }
        .onChange(of: power, initial: true) { _, value in clock.update(value, at: time) }
    }

    private func node(_ role: String, _ host: String, _ icon: String, _ color: Color, _ r: CGFloat, _ w: CGFloat) -> some View {
        ZStack {
            Circle().fill(RadialGradient(colors: [color.opacity(0.85), color.opacity(0.24), NexusTheme.canvas], center: .topLeading, startRadius: 0, endRadius: r*1.9))
                .overlay(Circle().stroke(color, lineWidth: 1.5)).shadow(color: color.opacity(0.48 + 0.4*power), radius: 16)
            Canvas { ctx, size in
                for i in 1...4 {
                    let d = size.width * Double(i)/10
                    let ring = CGRect(x: r-d, y: 0, width: 2*d, height: 2*r)
                    ctx.stroke(Path(ellipseIn: ring), with: .color(color.opacity(0.24)), lineWidth: 0.7)
                    ctx.stroke(Path(ellipseIn: CGRect(x: 0, y: r-d, width: 2*r, height: 2*d)),
                               with: .color(color.opacity(0.18)), lineWidth: 0.7)
                }
            }
            Circle().stroke(color.opacity(0.45), style: StrokeStyle(lineWidth: 2, dash: [1,4])).padding(-6)
            Circle().trim(from: 0.12, to: 0.46).stroke(color, lineWidth: 2).padding(-10)
            Circle().trim(from: 0.62, to: 0.96).stroke(color, lineWidth: 2).padding(-10)
            Image(systemName: icon).font(.system(size: r*0.85)).foregroundStyle(.white).shadow(color: color, radius: 7)
        }.frame(width: 2*r, height: 2*r)
        .overlay {
            if focusExit == nil {
            VStack(spacing: 3) {
                Text(LocalizedStringKey(role)).font(.caption2.monospaced().bold()).tracking(1.6).foregroundStyle(color)
                Text(host).font(.callout.weight(.medium)).lineLimit(1).truncationMode(.middle).help(host)
            }.padding(.horizontal, 4).background(NexusTheme.canvas.opacity(0.85), in: RoundedRectangle(cornerRadius: 5)).frame(width: w*0.42).offset(y: r+34)
            }
        }
    }
}
