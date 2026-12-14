import SwiftUI
import AppKit
import Combine

final class NeonState: ObservableObject {
    @Published var hover = false
}
struct NeonEdge: ViewModifier {
    let selected: Bool
    @StateObject private var state = NeonState()
    @Environment(\.accessibilityReduceMotion) private var reduced
    @Environment(\.scenePhase) private var phase
    func body(content: Content) -> some View {
        content.background(state.hover && !selected ? Color.white.opacity(0.055) : Color.clear, in: RoundedRectangle(cornerRadius: 8))
            .overlay {
                RoundedRectangle(cornerRadius: 8).strokeBorder(selected ? NexusTheme.accent.opacity(0.62) : state.hover ? Color.white.opacity(0.16) : Color.clear, lineWidth: 1).allowsHitTesting(false)
            }.onHover { state.hover = $0 }
            .animation(reduced ? nil : NexusTheme.quick, value: state.hover)

    }
}
extension View {
    func neonEdge(selected: Bool = false) -> some View { modifier(NeonEdge(selected: selected)) }
}
final class OrbitState: ObservableObject {
    @Published var selected = ""
    @Published var hovered = ""
    @Published var switchedFrom = ""
    @Published var activeDetails: ProfileDetails?
    @Published var details: ProfileDetails?
    @Published var inspector: ProfileDetails?
    @Published var editing = false
    @Published var editingHost = ""
    @Published var replacement = ""
    @Published var port = ""
    @Published var confirmingArchive = false
    @Published var confirmingSwitch = false
    @Published var confirmingTransfer = false
    @Published var restoring = false
    @Published var speedProfile = ""
    @Published var inspectingVault = false
}
private final class OrbitTime: ObservableObject {
    var clock = OrbitClock(now:ProcessInfo.processInfo.systemUptime,paused:true)
    @Published var frozen = true
}

private struct OrbitMotion<Content: View>: View {
    let paused: Bool
    let immediate: Bool
    let content: (Double) -> Content
    @StateObject private var motion = OrbitTime()

    var body: some View {
        TimelineView(.animation(minimumInterval: 1.0/30, paused: motion.frozen)) { _ in
            let seconds = motion.clock.seconds(at:ProcessInfo.processInfo.systemUptime)
            content((seconds * 0.16).truncatingRemainder(dividingBy: 2 * .pi))
        }
        .task(id: paused ? (immediate ? 2 : 1) : 0) {
            guard !Task.isCancelled else { return }
            motion.clock.setPaused(paused,at:ProcessInfo.processInfo.systemUptime,immediate:immediate)
            motion.frozen = paused && immediate
            if paused && !immediate {
                do { try await Task.sleep(for:.milliseconds(300)) } catch { return }
                if !Task.isCancelled { motion.frozen = true }
            }
        }
    }
}

private struct SmartOrbitBridge: View {
    let source: CGPoint
    let target: CGPoint
    let state: String
    let incoming: Bool
    let switching: Bool
    let still: Bool

    var body: some View {
        let color = switching ? Color.orange : incoming ? Color.mint : Color.cyan
        let dx = target.x - source.x
        let dy = target.y - source.y
        let mid = CGPoint(x:source.x + dx*0.5 - dy*0.16, y:source.y + dy*0.5 + dx*0.16)
        return ZStack {
            TimelineView(.animation(minimumInterval:1.0/24,paused:still || state.isEmpty)) { tick in
                Canvas { ctx,_ in
                    var arc = Path()
                    arc.move(to:source)
                    arc.addQuadCurve(to:target,control:mid)
                    ctx.stroke(arc,with:.color(color.opacity(state.isEmpty ? 0.13 : 0.32)),lineWidth:5)
                    ctx.stroke(arc,with:.color(color.opacity(state.isEmpty ? 0.45 : 0.95)),
                               style:StrokeStyle(lineWidth:1.2,dash:state.isEmpty ? [4,5] : []))
                    guard !state.isEmpty else { return }
                    let duration = switching ? 0.85 : 1.8
                    let phase = still ? 0.12 : tick.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy:duration)/duration
                    for i in 0..<4 {
                        let t = CGFloat((phase + Double(i)/4).truncatingRemainder(dividingBy:1))
                        let u = incoming ? 1-t : t
                        let x = source.x + dx*u - dy*0.32*u*(1-u)
                        let y = source.y + dy*u + dx*0.32*u*(1-u)
                        let dot = CGRect(x:x-2,y:y-2,width:4,height:4)
                        ctx.fill(Path(ellipseIn:dot.insetBy(dx:-4,dy:-4)),with:.color(color.opacity(0.25)))
                        ctx.fill(Path(ellipseIn:dot),with:.color(.white))
                    }
                }
            }
            if !state.isEmpty {
                Text(state).font(.caption2.monospaced().bold()).foregroundStyle(color)
                    .padding(.horizontal,9).padding(.vertical,4)
                    .background(NexusTheme.canvas,in:Capsule())
                    .overlay(Capsule().stroke(color.opacity(0.6)))
                    .padding(8).frame(maxWidth:.infinity,maxHeight:.infinity,alignment:.bottomTrailing)
            }
        }.allowsHitTesting(false)
    }
}

private struct SmartOrbitDecision: View {
    let label: (String) -> String
    let decision: SmartDecision
    let active: String
    let ru: Bool

    private var title: String {
        switch decision.state {
        case .failure: return ru ? "Сбой HTTPS × 2" : "HTTPS failed twice"
        case .insufficient: return ru ? "Мало данных" : "Missing data"
        case .hold:
            return decision.factor == nil ? (ru ? "Малая разница" : "Small difference") :
                (ru ? "Текущий лучше" : "Current leads")
        case .cooldown: return ru ? "Пауза 10 мин" : "10 min hold"
        case .confirming: return ru ? "Проверка 1/2" : "Confirming 1/2"
        case .switchNow: return ru ? "Выбор 2/2" : "Preferred 2/2"
        }
    }

    private var color: Color {
        switch decision.state {
        case .failure, .insufficient, .cooldown: return .orange
        case .confirming: return .cyan
        default: return .mint
        }
    }

    private func node(_ index:Int) -> some View {
        let host = decision.hosts[index]
        let current = host == active
        let stats = decision.summaries.indices.contains(index) ? decision.summaries[index] : nil
        let score = stats?.score
        let tint: Color = current ? .mint : .cyan
        let sample = stats?.latest
        let delay = sample?.ms.map { String($0) } ?? "—"
        let loss = sample?.loss.map { String(format:"%.1f%%",$0) } ?? "—"
        let stable = stats.flatMap { $0.successes > 1 ? String(format:"%.0f%%",$0.stability*100) : nil } ?? "—"
        let detail = host+" · TTFB "+delay+" ms · "+(ru ? "Потери UDP " : "UDP loss ")+loss
        return HStack(spacing:9) {
            ZStack {
                Circle().stroke(tint.opacity(0.16),lineWidth:3)
                Circle().trim(from:0,to:CGFloat((score ?? 0)/100))
                    .stroke(tint,style:StrokeStyle(lineWidth:3,lineCap:.round))
                    .rotationEffect(.degrees(-90)).shadow(color:tint.opacity(0.6),radius:3)
                Text(score.map { String(format:"%.0f",$0) } ?? "—").font(.caption.monospaced().bold())
            }.frame(width:36,height:36).foregroundStyle(tint)
            VStack(alignment:.leading,spacing:4) {
                HStack(spacing:4) {
                    if current { Image(systemName:"bolt.fill").foregroundStyle(tint) }
                    Text(label(host)).lineLimit(1).truncationMode(.middle).font(.caption.bold())
                }
                HStack(spacing:6) {
                    Label(delay+" ms",systemImage:"timer")
                    Label(loss,systemImage:"arrow.down.circle")
                    Label(stable,systemImage:"waveform.path.ecg")
                }.font(.caption2.monospacedDigit()).foregroundStyle(tint).fixedSize()
            }
        }.frame(maxWidth:.infinity,alignment:.leading)
        .help(detail+" · "+(ru ? "Стабильность " : "Stability ")+stable)
    }

    var body: some View {
        let caption = decision.factor?.label(ru) ?? (ru ? "Оценка Smart" : "Smart score")
        return HStack(spacing:12) {
            node(0)
            VStack(spacing:4) {
                Label(title,systemImage:decision.state == .cooldown ? "clock" : "point.3.connected.trianglepath.dotted")
                    .font(.caption.bold()).foregroundStyle(color)
                Text(caption).font(.caption2).foregroundStyle(.secondary)
            }.fixedSize()
            node(1)
        }
        .padding(.horizontal,14).padding(.vertical,9)
        .background(LinearGradient(colors:[.cyan.opacity(0.04),color.opacity(0.11),.cyan.opacity(0.04)],
                                   startPoint:.leading,endPoint:.trailing),in:RoundedRectangle(cornerRadius:12))
        .overlay(RoundedRectangle(cornerRadius:12).stroke(color.opacity(0.32)))
    }
}

struct ProfilesView: View {

    @Environment(\.diagnose) private var diagnose
    @ObservedObject var model: ControlModel
    @StateObject private var groups = ProfileGroups()
    @StateObject private var orbit = OrbitState()
    @StateObject private var checks = ProfileChecks()
    @AppStorage("ui.profiles.list") private var list = false
    @Environment(\.accessibilityReduceMotion) private var reduced
    @Environment(\.scenePhase) private var phase
    private var orbitPause: String? {
        if reduced { return "Motion reduced" }
        if phase != .active { return "Window inactive" }
        if checks.running { return "Testing…" }
        if orbit.inspector != nil || checks.showSpeed { return "Paused" }
        return orbit.hovered.isEmpty ? nil : "Paused on hover"
    }
    private var locked: Bool { checks.running || model.busy || model.tun || model.engines["xray"]?.active != false }
    private var protected: Bool { model.protectedProfiles.contains(chosen) }
    private var visible: [String] { groups.visible(model.profiles) }
    private var chosen: String {
        if groups.includes(orbit.selected), !orbit.selected.isEmpty { return orbit.selected }
        if groups.includes(model.activeHost), !model.activeHost.isEmpty { return model.activeHost }
        return visible.first ?? ""
    }
    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                profileHeaderTitle
                if let plan = model.fallback {
                    Button { model.fallback = nil } label: {
                        Label((plan.smart ? (model.smartProgress.isEmpty ? "Smart · " : model.smartProgress + " · ") : "") + uiText(plan.guarded && !model.tun ? "Waiting for TUN" : model.activeHost == plan.primary ? "Primary" : "Backup"),systemImage:"stop.circle.fill")
                    }.foregroundStyle(NexusTheme.signal).help(uiText("Stop monitoring") + " · " + plan.group)
                }
                Spacer()
                GroupMenu(groups: groups, host: chosen, profiles: model.profiles)
                    .disabled(model.busy || checks.running || orbit.inspectingVault)
                Button { orbit.speedProfile = visible.contains(chosen) ? chosen : visible.first ?? ""; checks.showSpeed = true } label: {
                    Label(uiText("Speed Test"),systemImage:"speedometer")
                }.disabled(visible.isEmpty || checks.running || model.busy || orbit.inspectingVault)
                profileBatchControl
                archiveMenu
                viewToggle
            }
            if !groups.current.isEmpty {
                ServerGroupBar(model:model,groups:groups,checks:checks).id(groups.current)
            }
            if let decision=model.smartDecision, decision.hosts.allSatisfy(visible.contains),
               model.fallback == nil || (model.tun && model.guardPending) {
                SmartOrbitDecision(label:model.displayName,decision:decision,active:model.activeHost,
                    ru:interfaceLocale.language.languageCode?.identifier == "ru")
            }
            if visible.isEmpty && !groups.current.isEmpty {
                ContentUnavailableView("Empty group", systemImage: "folder", description: Text("Choose All profiles to add members."))
            } else if list || visible.count > 8 {
                ScrollView {
                    LazyVStack(spacing: 8) {
                        ForEach(visible, id: \.self) { host in profileRow(host) }
                    }
                }.frame(maxHeight: .infinity)
            } else {
                GeometryReader { geo in
                    OrbitMotion(paused:orbitPause != nil, immediate:reduced || phase != .active || checks.running || orbit.inspector != nil) { rotation in
                        orbitStage(size:geo.size,rotation:rotation)
                            .task(id:orbit.switchedFrom) {
                                guard orbit.switchedFrom != "" else { return }
                                do { try await Task.sleep(for:.seconds(4)) } catch { return }
                                orbit.switchedFrom = ""
                            }
                    }
                    .overlay(alignment:.topTrailing) {
                        if let reason = orbitPause {
                            CyberBadge(reason,.paused).padding(6).allowsHitTesting(false)
                        }
                    }
                }
            }
            selectedProfileCard
            Text(uiText(model.status)).font(.caption).textSelection(.enabled)
        }.padding(24).onAppear {
            let request = model.station.destination
            model.station.destination = nil
            let host = model.activeHost
            switch request {
            case .paste:
                if !locked && !model.systemProxy.checking { model.pasteProfile(from: .general) }
            case .test, .details:
                guard model.profiles.contains(host) else { return }
                groups.current = ""
                orbit.selected = host
                if request == .test { checks.prepare([host], protected: model.protectedProfiles) }
                else if model.protectedProfiles.contains(host) { inspectVault() }
                else { orbit.inspector = ProfileDetails.load(home: model.home, host: host) }
            default: model.command()
            }
        }
        .task(id: model.busy ? "" : model.activeHost) {
            let name = model.activeHost, home = model.home
            guard !model.busy, !name.isEmpty else { return }
            let details = await Task.detached {
                ProfileDetails.load(home: home, host: name)
            }.value
            if !Task.isCancelled { orbit.activeDetails = details }
        }
        .task(id: model.busy ? "" : chosen) {
            orbit.details = nil
            let host = chosen, home = model.home
            guard !model.busy, !protected, model.profiles.contains(host) else { return }
            let item = await Task.detached(priority: .userInitiated) {
                ProfileDetails.load(home: home, host: host)
            }.value
            if !Task.isCancelled { orbit.details = item }
        }
        .onChange(of:model.smartRevision) { _,_ in checks.history = SpeedHistory() }
        .sheet(isPresented:$checks.showSpeed) {
            SpeedPanel(model:model,checks:checks,names:visible,selected:$orbit.speedProfile)
        }
        .sheet(isPresented:$groups.subscribing) {
            SubscriptionSheet(model:model,groups:groups)
        }
        .sheet(item: $orbit.inspector) { item in
            ProfileInspector(profile: item, reveal: protected ? nil : { reveal(item.id) }, close: { orbit.inspector = nil }, export: MultiSession.Node.labels.values.contains(item.kind) ? nil : { await model.exportProfile(item, protected: protected) },
                manageIdentity: item.security == "TLS" && !protected ? AnyView(
                    IdentityButton(model: model, host: item.id, replace: item.clientCertificate, currentID: item.certificateID,
                                   onSaved: { orbit.inspector = nil }).disabled(locked || model.systemProxy.checking)) : nil)
        }
        .onDisappear { checks.reset(); model.dismissImport(); clearEditor() }
        .onChange(of: model.busy) { _, busy in if busy { checks.reset() } }
        .alert(checks.title, isPresented: $checks.prompt) {
            Button("Cancel", role: .cancel) {}
            Button("Test") { checks.start(home: model.home) }.disabled(model.busy)
        } message: { Text(checks.notice) }
        .onChange(of: groups.current) { _, _ in orbit.selected = ""; orbit.hovered = ""; checks.reset() }
        .onChange(of: model.profiles) { _, names in profilesChanged(names) }
        .alert(orbit.restoring ? "Restore profile to disk?" : "Move saved profile to Keychain?", isPresented: $orbit.confirmingTransfer) {
            Button("Cancel", role: .cancel) {}
            Button(orbit.restoring ? "Restore JSON" : "Move to Keychain") {
                model.command("vault", orbit.restoring ? "restore" : "protect", orbit.editingHost)
            }.disabled(locked)
        } message: {
            Text(orbit.editingHost + (orbit.restoring
                ? " will be saved as a local JSON file with credentials. The Keychain backup will remain."
                : " will be verified in this Mac’s Keychain before removing its saved JSON. You need access to this Keychain to restore it. Existing archives and runtime copies are unchanged."))
        }
        .alert(uiText("Archive ") + orbit.editingHost + "?", isPresented: $orbit.confirmingArchive) {
            Button("Cancel", role: .cancel) {}
            Button("Archive", role: .destructive) {
                model.command("xray", "archive-profile", orbit.editingHost)
            }.disabled(locked)
        } message: { Text("The file will be removed from Profiles. Restore it from Archive.") }
        .sheet(item: $model.preview, onDismiss: model.dismissImport) { item in
            let inVault = model.protectedProfiles.contains { $0.caseInsensitiveCompare(item.host) == .orderedSame }
            let exists = model.profiles.contains { $0.caseInsensitiveCompare(item.host) == .orderedSame }
                || model.activeHost.caseInsensitiveCompare(item.host) == .orderedSame
            VStack(alignment: .leading, spacing: 14) {
                Text("Import profile").font(.title2.bold())
                Text(item.host).font(.headline).textSelection(.enabled)
                Label(item.kind.uppercased() + " · " + item.transport.uppercased(),systemImage:item.hasCredentials ? "key.fill" : "network").foregroundStyle(NexusTheme.accent)
                Text(uiText("Port ") + String(item.port)).monospaced()
                Text("Only the proxy outbound is imported. Local listeners and routing are preserved. Credentials are stored in local JSON.").foregroundStyle(.secondary)
                if inVault {
                    Text("Create copy saves a separate local JSON. Restore from Keychain before replacing the original.").foregroundStyle(.orange)
                } else if exists {
                    Text("This host already exists. Replacing it archives the saved profile and changes the active configuration.").foregroundStyle(.orange)
                }
                HStack {
                    Button("Cancel") { model.dismissImport() }.keyboardShortcut(.cancelAction)
                    Spacer()
                    if exists {
                        Button("Create copy") { model.saveReviewedProfile(activate: false, copy: true) }
                            .buttonStyle(CyberButton(kind: .primary)).disabled(locked)
                    } else {
                        Button("Create") { model.saveReviewedProfile(activate: false) }
                            .buttonStyle(CyberButton(kind: .primary)).disabled(locked)
                    }
                    Button(exists ? "Replace & activate" : "Import & activate") {
                        orbit.selected = ""
                        model.saveReviewedProfile(activate: true, replace: exists)
                    }.disabled(locked || inVault)
                }
            }.padding(24).frame(width: 490).background(NexusTheme.canvas)
        }
        .sheet(isPresented: $orbit.editing, onDismiss: clearEditor) {
            VStack(alignment: .leading, spacing: 14) {
                Text(uiText("Edit ") + orbit.editingHost).font(.headline)
                Text("Change the port or replace the connection URI for this host. The previous version will be archived.").foregroundStyle(.secondary)
                TextField("New port (1–65535)", text: $orbit.port).nexusInput().disabled(!orbit.replacement.isEmpty)
                SecureField("Replacement URI", text: $orbit.replacement).nexusInput().disabled(!orbit.port.isEmpty)
                HStack {
                    Spacer()
                    Button("Cancel") { orbit.editing = false }.keyboardShortcut(.cancelAction)
                    Button("Validate & save") {
                        let input = orbit.port.isEmpty ? orbit.replacement : orbit.port
                        model.command("xray", "edit-profile", orbit.editingHost, edit: input)
                        orbit.editing = false
                    }.keyboardShortcut(.defaultAction)
                        .disabled(locked || orbit.editingHost == model.activeHost ||
                                  (orbit.replacement.isEmpty ? (UInt16(orbit.port) ?? 0) == 0 : !orbit.replacement.contains("://")))
                }
            }.padding(24).frame(width: 440).background(NexusTheme.canvas)
        }
    }
    private func orbitStage(size: CGSize, rotation: Double) -> some View {
        let width = size.width
        let height = size.height
        let compact = height < 350
        let rx = max(0, width / 2 - 85)
        let ry = max(0, height / 2 - (compact ? 39 : 53))
        return ZStack {
            RoundedRectangle(cornerRadius: 16).fill(
                RadialGradient(colors: [Color(red: 0.12, green: 0.25, blue: 0.34), NexusTheme.canvas],
                               center: .center, startRadius: 10, endRadius: max(width, height) * 0.65))
            ForEach(0..<3) { index in orbitRing(index: index, rx: rx, ry: ry) }
            ForEach(Array(visible.enumerated()), id: \.element) { index, host in
                orbitLink(rotation: rotation, index: index, host: host, width: width, height: height, rx: rx, ry: ry)
            }
            ForEach(Array(visible.enumerated()), id: \.element) { index, host in
                orbitPlanet(rotation: rotation, index: index, host: host, width: width, height: height, rx: rx, ry: ry, compact: compact)
            }
            if visible.contains(model.activeHost) {
                activeBadge
                if let data = orbit.activeDetails, data.id == model.activeHost {
                    PropertyOrbit(profile: data, angle: rotation, compact: compact, radius: min(rx * 0.51, compact ? 106 : 140))
                }
            }
            if model.activeHost.isEmpty { Text("No active profile").foregroundStyle(.secondary) }
        }.clipShape(RoundedRectangle(cornerRadius: 16))
        .onChange(of:model.activeHost) { old,new in
            guard let plan=model.fallback, plan.smart, plan.hosts.contains(old), plan.hosts.contains(new) else {
                orbit.switchedFrom = ""
                return
            }
            orbit.switchedFrom = old
        }
    }

    private var activeBadge: some View {
        HStack(spacing: 5) {
            Image(systemName: "bolt.fill")
            Text(model.displayName(model.activeHost)).lineLimit(1).truncationMode(.middle)
            if let result = checks.results[model.activeHost] {
                Text(uiText(result.label)).foregroundStyle(checks.tint(model.activeHost))
            }
        }.font(.caption.bold()).foregroundStyle(.mint)
            .padding(.horizontal, 9).padding(.vertical, 5).background(NexusTheme.canvas, in: Capsule())
            .frame(maxWidth: 180).padding(6)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .allowsHitTesting(false)
    }

    private func orbitRing(index: Int, rx: CGFloat, ry: CGFloat) -> some View {
        let scale = 1.0 - Double(index) * 0.12
        return Ellipse()
            .stroke(Color.cyan.opacity(0.18), lineWidth: 1)
            .frame(width: rx * 2 * CGFloat(scale), height: ry * 2 * CGFloat(scale))
            .rotationEffect(.degrees(Double(index - 1) * 8))
    }

    private func orbitPoint(rotation: Double, index: Int, host: String, width: CGFloat, height: CGFloat,
                            rx: CGFloat, ry: CGFloat) -> (Bool, CGPoint) {
        let central = host == model.activeHost
        let count = max(1, visible.count)
        let phase = Double(index) * Double.pi * 2.0 / Double(count)
        let angle = rotation + phase
        let x = central ? width / 2 : width / 2 + rx * CGFloat(cos(angle))
        let y = central ? height / 2 : height / 2 + ry * CGFloat(sin(angle))
        return (central, CGPoint(x: x, y: y))
    }

    private func orbitLink(rotation: Double, index: Int, host: String, width: CGFloat, height: CGFloat,
                           rx: CGFloat, ry: CGFloat) -> some View {
        let (central, point) = orbitPoint(rotation: rotation, index: index, host: host, width: width, height: height, rx: rx, ry: ry)
        var path = Path()
        path.move(to: CGPoint(x: width / 2, y: height / 2))
        path.addLine(to: point)
        let selected = chosen == host
        let opacity = selected ? 0.85 : (orbit.hovered == host ? 0.45 : 0.12)
        let weight: CGFloat = selected ? 2 : 1
        return Group {
            if central { EmptyView() }
            else if let plan=model.fallback, plan.smart, model.tun, model.guardPending,
                    plan.hosts.contains(model.activeHost), plan.hosts.contains(host), visible.contains(model.activeHost) {
                let ru = interfaceLocale.language.languageCode?.identifier == "ru"
                let changing = model.connection.phase == .reconnecting
                let arrived = orbit.switchedFrom == host && !changing
                let label = changing ? (ru ? "Смена выхода" : "Switching") :
                    arrived ? (ru ? "Выход изменён" : "Exit changed") : model.smartProgress
                SmartOrbitBridge(source:CGPoint(x:width/2,y:height/2),target:point,
                                  state:label,incoming:arrived,switching:changing,still:reduced || phase != .active)
            } else {
                path.stroke(Color.cyan.opacity(opacity), lineWidth: weight)
                    .shadow(color: selected ? Color.cyan : Color.clear, radius: 5)
            }
        }.allowsHitTesting(false)
    }

    private func orbitPlanet(rotation: Double, index: Int, host: String, width: CGFloat, height: CGFloat,
                             rx: CGFloat, ry: CGFloat, compact: Bool) -> some View {
        let (central, point) = orbitPoint(rotation: rotation, index: index, host: host, width: width, height: height, rx: rx, ry: ry)
        let upper = !central && point.y < height * 0.35
        return planet(host, central: central, compact: compact, upper: upper)
            .position(point)
            .animation(reduced ? nil : .easeInOut(duration: 0.65), value: model.activeHost)
    }

    private func profileRow(_ host: String) -> some View {
        HStack {
            Button { orbit.selected = host } label: {
                HStack {
                    Image(systemName: model.protectedProfiles.contains(host) ? "lock.fill" : "server.rack")
                    Text(model.displayName(host)).lineLimit(1)
                    Spacer()
                    if checks.winner == host { Image(systemName:"crown.fill").foregroundStyle(NexusTheme.signal) }
                    if checks.current == host {
                        Text("Testing…").foregroundStyle(.orange)
                    } else if let result = checks.results[host] {
                        Text(uiText(result.label)).monospacedDigit().foregroundStyle(checks.tint(host))
                    }
                    if host == model.activeHost {
                        if let data = orbit.activeDetails, data.id == host {
                            Text(data.kind).foregroundStyle(.cyan)
                            if data.clientCertificate { Label("mTLS", systemImage: data.validity?.tone == .running ? "lock.shield" : "exclamationmark.triangle").foregroundStyle((data.validity?.tone ?? .warning).tone).help(data.validity?.label ?? "Check certificate dates") }
                        }
                        Label("Active", systemImage: "bolt.fill").foregroundStyle(.mint)
                    }
                }.contentShape(Rectangle())
            }.buttonStyle(.plain)
            if let data = orbit.activeDetails, data.id == host, data.clientCertificate,
               let issue = HealthIssue.certificate("mTLS · " + host,data.validity) {
                Button(uiText("Diagnostics")) { diagnose(issue) }.foregroundStyle(issue.tone.tone)
            }
            if let details = orbit.details, details.id == host, chosen == host {
                infoButton(details)
            }
        }.padding(12).nexusPanel()
            .overlay(alignment: .leading) {
                if host == model.activeHost {
                    Capsule().fill(NexusTheme.signal).frame(width: 4, height: 26).padding(.leading, 3)
                }
            }.neonEdge(selected: chosen == host)
    }

    private func reveal(_ host: String) {
        NSWorkspace.shared.activateFileViewerSelecting([model.home.appendingPathComponent("profiles").appendingPathComponent(host + ".json")])
    }
    private func profilesChanged(_ names: [String]) {
        if !names.contains(orbit.selected) { orbit.selected = "" }
    }

    private var profileHeaderTitle: some View {
        VStack(alignment: .leading) {
            Text("ORBITAL NETWORK").font(.caption.monospaced()).foregroundStyle(.cyan)
        }
    }

    @ViewBuilder private var profileBatchControl: some View {
        if checks.running {
            ProgressView().controlSize(.small)
            Text(checks.progress.replacingOccurrences(of:" passed",with:" " + uiText("passed"))).font(.caption.monospaced())
            Button(checks.stopping ? "Stopping…" : uiText("Cancel"), action: checks.cancel)
                .disabled(checks.stopping)
        } else if model.engines["xray"]?.pin.isEmpty != false {
            Text("Pin Xray to test").font(.caption).foregroundStyle(.secondary)
        } else {
            if !checks.progress.isEmpty { Text(checks.progress.replacingOccurrences(of:" passed",with:" " + uiText("passed"))).font(.caption.monospaced()) }
            Button(groups.current.isEmpty ? "Test all" : "Test group") { checks.prepare(visible, protected: model.protectedProfiles) }
                .disabled(model.busy || visible.isEmpty || orbit.inspectingVault)
        }
    }

    private var archiveMenu: some View {
        Menu("Archive") {
            ForEach(model.archives.keys.sorted(by: >), id: \.self) { id in
                archiveButton(id)
            }
        }.disabled(model.archives.isEmpty)
    }

    private func archiveButton(_ id: String) -> some View {
        let host = model.archives[id] ?? ""
        let title = "Restore " + host + " · " + String(id.prefix(15))
        return Button(title) { model.command("xray", "restore-profile", id) }
            .disabled(locked || model.profiles.contains(host) || host == model.activeHost)
    }

    private var viewToggle: some View {
        Button { list.toggle() } label: {
            Label(list ? "Orbit view" : "List view", systemImage: list ? "circle.hexagongrid" : "list.bullet")
        }.buttonStyle(CyberButton())
    }

    private var selectedProfileCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(chosen == model.activeHost && !chosen.isEmpty ? "ACTIVE PROFILE" : "SELECTED PROFILE")
                .font(.caption.monospaced()).foregroundStyle(.cyan)
            profileTitle
            profileTestResult
            profileActions
            importControls
            Text(uiText(profileHint)).font(.caption).foregroundStyle(.secondary)
        }.padding(16).nexusPanel()
    }

    private var profileTitle: some View {
        HStack {
            Text(chosen.isEmpty ? "Select a server" : model.displayName(chosen)).font(.title2.bold()).lineLimit(1)
            Spacer()
            if let details = orbit.details, details.id.lowercased() == chosen.lowercased() {
                Text(details.summary).font(.caption.monospaced()).foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder private var profileTestResult: some View {
        if checks.current == chosen {
            Text("Testing HTTPS via selected profile…").font(.caption).foregroundStyle(.orange)
        } else if let result = checks.results[chosen] {
            HStack {
                Text(uiText("HTTPS · ") + uiText(result.label)).foregroundStyle(checks.tint(chosen))
                if let ip = result.ip { Text(uiText("Exit IP · ") + ip).textSelection(.enabled) }
            }.font(.caption.monospaced())
        }
    }

    private var profileHint: String {
        if checks.running { return "Testing · " + (checks.current ?? "") }
        if model.engines["xray"]?.active == true && !model.tun && !protected && chosen != model.activeHost {
            return "Probe & switch checks HTTPS before restarting Xray."
        }
        if locked { return "Stop Xray and TUN to edit profiles." }
        if protected { return "Restore JSON before activation or editing." }
        return "Keychain protects an inactive profile. Runtime files remain local JSON."
    }

    private var importControls: some View {
        HStack {
            ProtocolGuide()
            MultiProtocolButton(model:model, session:model.multi)
            SecureField("URI or Xray JSON", text: $model.link).nexusInput()
            Button("Paste from Clipboard") { model.pasteProfile(from: .general) }
                .keyboardShortcut("v", modifiers: [.command, .shift])
                .help("Paste URI, JSON or QR image")
                .disabled(locked || model.systemProxy.checking).neonEdge()
            Button { model.openProfileImage() } label: {
                Label("File…", systemImage: "qrcode.viewfinder")
            }.disabled(locked || model.systemProxy.checking)
                .help("Import QR, JSON or TXT")
            Button("Review", action: reviewInput)
                .disabled(locked || model.link.isEmpty || model.systemProxy.checking).neonEdge()
        }
    }

    private func reviewInput() { model.reviewProfile(model.link) }

    private var profileActions: some View {
        HStack {
            if protected {
                Label("Keychain", systemImage: "lock.fill").foregroundStyle(.cyan)
            } else {
                if model.engines["xray"]?.active == true {
                    Button("Probe & switch") { orbit.confirmingSwitch = true }
                        .alert(uiText("Switch to ") + chosen + "?", isPresented: $orbit.confirmingSwitch) {
                            Button("Cancel", role: .cancel) {}
                            Button("Probe & switch") { model.command("xray", "switch-profile", chosen) }
                        } message: {
                            Text("One HTTPS request to api.ipify.org reveals the new exit IP. On success Xray restarts, interrupting current connections. System Proxy settings stay in place.")
                        }
                        .help("Sends one HTTPS request through this profile to api.ipify.org. Switches only after it succeeds.")
                        .disabled(model.busy || checks.running || chosen.isEmpty || chosen == model.activeHost
                                  || !model.profiles.contains(chosen) || model.tun)
                } else {
                    Button("Activate") { model.command("xray", "choose", chosen) }
                    .buttonStyle(CyberButton(kind: .primary)).disabled(locked || chosen.isEmpty || chosen == model.activeHost)
                }
            }
            if let bridge = model.bridges[chosen] {
                Button("Multi") { model.multi.open = true }.neonEdge(selected:bridge.phase == .listening)
            } else {
            IdentityButton(model: model, host: chosen, replace: orbit.details?.clientCertificate == true, currentID: orbit.details?.certificateID)
                .disabled(locked || protected || orbit.details?.id != chosen
                          || orbit.details?.security != "TLS" || model.systemProxy.checking)
            }
            Button { checks.prepare([chosen], protected: model.protectedProfiles) } label: {
                Label("Test", systemImage: "waveform.path.ecg")
            }.disabled(checks.running || model.busy || orbit.inspectingVault || !model.profiles.contains(chosen)
                       || model.engines["xray"]?.pin.isEmpty != false)
            if protected {
                Button("Details") { inspectVault() }.disabled(model.busy || orbit.inspectingVault || checks.running)
            } else {
                Button { orbit.inspector = orbit.details } label: {
                    Label("Details", systemImage: "info.circle")
                }.disabled(orbit.details?.id.lowercased() != chosen.lowercased() || model.busy)
                Button("Edit") {
                    orbit.editingHost = chosen
                    orbit.editing = true
                }.disabled(locked || model.bridges[chosen] != nil || chosen == model.activeHost || !model.profiles.contains(chosen))
                Menu("More") {
                    Button("Check JSON") { model.command("xray", "check-profile", chosen) }
                    Button("Duplicate") { model.command("xray", "duplicate-profile", chosen) }.disabled(locked || model.bridges[chosen] != nil)
                    Button("Archive") {
                        orbit.editingHost = chosen
                        orbit.confirmingArchive = true
                    }.disabled(locked || chosen == model.activeHost)
                    Button("Show file") { reveal(chosen) }
                }.disabled(model.busy || checks.running || !model.profiles.contains(chosen)).fixedSize()
            }
            if protected || (orbit.details != nil && chosen != model.activeHost) {
                Button(protected ? "Restore JSON" : "Keychain…") {
                    orbit.restoring = protected
                    orbit.editingHost = chosen
                    orbit.confirmingTransfer = true
                }.disabled(locked || orbit.inspectingVault)
            }
            Spacer()
        }
    }

    private func inspectVault() {
        let home = model.home, host = chosen
        orbit.inspectingVault = true
        Task { @MainActor in
            let details = await Task.detached(priority: .userInitiated) {
                try? ProfileVault(home: home).details(host)
            }.value
            orbit.inspectingVault = false
            guard host == chosen, protected else { return }
            if let details { orbit.inspector = details }
            else { model.status = "Keychain access denied or profile unavailable" }
        }
    }

    private func clearEditor() {
        orbit.port = ""
        orbit.replacement = ""
    }
    private func infoButton(_ details: ProfileDetails) -> some View {
        Button { orbit.inspector = details } label: {
            Image(systemName: "info.circle.fill").font(.system(size: 18))
                .foregroundStyle(NexusTheme.accent).padding(3).background(NexusTheme.canvas, in: Circle())
        }.buttonStyle(.plain).help("View saved profile").accessibilityLabel("View saved profile")
    }
    private func planet(_ host: String, central: Bool, compact: Bool, upper: Bool) -> some View {
        let size: CGFloat = compact ? (central ? 56 : 38) : (central ? 104 : 54)
        return Button { orbit.selected = host } label: {
            ZStack {
                ZStack {
                    Circle().fill(RadialGradient(colors: [.white.opacity(0.9), .cyan.opacity(0.65), Color(red: 0.05, green: 0.20, blue: 0.34), NexusTheme.canvas], center: .topLeading, startRadius: 0, endRadius: size))
                    Circle().strokeBorder(checks.tint(host).opacity(0.9), lineWidth: checks.results[host] == nil && checks.current != host ? 1 : 3)
                    Image(systemName: model.protectedProfiles.contains(host) ? "lock.fill" : model.bridges[host]?.node?.symbol ?? (central ? "bolt.fill" : "server.rack")).font(.system(size: size * 0.34)).foregroundStyle(.white)
                    if let plan = model.fallback, plan.hosts.contains(host) {
                        let tint = host == plan.primary ? NexusTheme.accent : Color.orange
                        Circle().stroke(tint,style:StrokeStyle(lineWidth:1.6,dash:[5,4]))
                            .padding(-10).shadow(color:tint,radius:4)
                        Image(systemName:host == plan.primary ? "star.fill" : "arrow.triangle.2.circlepath")
                            .foregroundStyle(tint).padding(4).background(NexusTheme.canvas,in:Circle())
                            .offset(x:size*0.43,y:-size*0.43)
                            .help(uiText(host == plan.primary ? "Primary" : "Backup"))
                    } else if checks.winner == host {
                        Circle().stroke(NexusTheme.signal,style:StrokeStyle(lineWidth:2,dash:[4,3]))
                            .padding(-10).shadow(color:NexusTheme.signal,radius:5)
                        Image(systemName:"crown.fill").foregroundStyle(NexusTheme.signal)
                            .offset(x:-size*0.42,y:-size*0.42)
                    }
                    if central {
                        Circle().stroke(Color.mint, lineWidth: 2).padding(-3)
                            .shadow(color: .mint.opacity(0.7), radius: 5)
                    }
                    if chosen == host {
                        TimelineView(.animation(minimumInterval: 1.0/24, paused: reduced || phase != .active)) { clock in
                            Circle().trim(from: 0, to: 0.35).stroke(.cyan, style: StrokeStyle(lineWidth: 3, lineCap: .round)).rotationEffect(.degrees(reduced ? 0 : clock.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy: 2)*180)).padding(central ? -7 : -5).shadow(color: .cyan, radius: 5)
                        }
                    }
                }.frame(width: size, height: size).shadow(color: .cyan.opacity(chosen == host || orbit.hovered == host ? 0.65 : 0.2), radius: 12)
                if !central {
                    HStack(spacing: 5) {
                        Text(model.bridges[host] != nil ? model.displayName(host) : host.contains("~") ? host : String(host.split(separator: ".").first ?? ""))
                            .font(.caption).lineLimit(1).truncationMode(.middle)
                        if checks.current == host {
                            Text("Testing…").font(.caption2).foregroundStyle(.orange)
                        } else if let result = checks.results[host] {
                            Text(uiText(result.label)).font(.caption2.monospaced()).lineLimit(1).foregroundStyle(checks.tint(host))
                        }
                    }.offset(y: (upper ? -1 : 1) * (size / 2 + (compact ? 10 : 14)))
                }
            }.frame(width: central ? size : 150, height: central ? size : size + (compact ? 34 : 44)).contentShape(Rectangle())
        }.buttonStyle(.plain).accessibilityLabel(host)
        .overlay(alignment: .top) {
            if let details = orbit.details, chosen == host, details.id.lowercased() == host.lowercased() {
                infoButton(details).offset(x: size * 0.42, y: central ? 1 : 18)
            }
        }
        .onHover { inside in
            if inside { orbit.hovered = host }
            else if orbit.hovered == host { orbit.hovered = "" }
        }
    }
}
