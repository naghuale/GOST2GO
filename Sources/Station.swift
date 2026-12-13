import SwiftUI

enum StationSection: String, CaseIterable {
    case xray = "Xray", profile = "Profile", rules = "Routing Rules", chain = "Proxy Chain", proxy = "System Proxy"
    var icon: String {
        switch self {
        case .xray: return "power"
        case .profile: return "server.rack"
        case .rules: return "slider.horizontal.3"
        case .chain: return "link"
        case .proxy: return "network"
        }
    }
}

enum StationDestination { case profiles, details, test, paste, edit, templates, validate }

struct StationEvent: Identifiable {
    let id = UUID()
    let date = Date()
    let section: StationSection
    let text: String
    let failed: Bool
}

// Keep only concise, non-secret summaries. Full errors are transient.
final class StationState: ObservableObject {
    @Published var section = StationSection.xray
    @Published var historyOpen = false
    @Published var detailsOpen = false
    @Published private(set) var history = [StationEvent]()
    @Published private(set) var notices = [StationSection:StationEvent]()
    @Published private(set) var details = [StationSection:String]()
    var destination: StationDestination?
    func post(_ module: StationSection, _ text: String, failed: Bool = false, detail: String = "") {
        let event = StationEvent(section: module, text: text, failed: failed)
        history.insert(event, at: 0)
        if history.count > 30 { history.removeLast() }
        notices[module] = event
        details[module] = detail
        if !failed {
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) { [weak self] in
                guard self?.notices[module]?.id == event.id else { return }
                self?.dismiss(module)
            }
        }
    }
    func dismiss(_ module: StationSection) {
        notices[module] = nil
        details[module] = nil
    }
}

struct StationBar: View {
    @Environment(\.diagnose) private var diagnose
    @ObservedObject var model: ControlModel
    @ObservedObject var proxy: SystemProxyModel
    @ObservedObject var state: StationState
    @ObservedObject var chain: ChainChoice
    var navigate: (StationDestination) -> Void
    @Environment(\.accessibilityReduceMotion) private var reduced
    private var engine: Bool? { model.engines["xray"]?.active }
    private var active: Bool { engine == true && !model.tun }
    private var mixed: Bool { model.engines["sing-box"]?.active == true }
    private var entry: String? { model.engines["xray"]?.entry }
    private var locked: Bool { model.tun || engine != false }
    private var busy: Bool { model.busy || proxy.checking }
    private var notice: StationEvent? { state.notices[state.section] }
    private var tone: Color {
        if busy || notice == nil { return NexusTheme.accent }
        return notice?.failed == true ? NexusTheme.warning : NexusTheme.signal
    }

    private func value(_ module: StationSection) -> String {
        switch module {
        case .xray: return model.connection.phase.rawValue
        case .profile: return model.activeHost.isEmpty ? "Choose…" : model.activeHost
        case .rules: return model.activeConfig
        case .chain: return entry == nil ? "Single" : "Two profiles"
        case .proxy: return proxy.checking ? "Checking…" : proxy.snapshot == .unmanaged ? proxy.mode.rawValue : proxy.snapshot.label
        }
    }

    private func module(_ item: StationSection) -> some View {
        let noMotion = reduced
        let selected = state.section == item
        let error = state.notices[item]?.failed == true && !busy
        let tint = error ? NexusTheme.warning : NexusTheme.accent
        return Button {
            if selected && !busy && !state.detailsOpen { state.dismiss(item) }
            state.section = item
        } label: {
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 4) {
                    Image(systemName: item.icon).frame(width: 14)
                    Text(uiText(item == .profile && entry != nil ? "Single profile" : item.rawValue))
                        .lineLimit(1).minimumScaleFactor(0.78)
                    Spacer(minLength: 0)
                    if error { Image(systemName: "exclamationmark.triangle.fill") }
                }.font(.system(size: 11, weight: .medium)).foregroundStyle(tint)
                Text(item == .xray || item == .chain || (item == .rules && model.activeConfig == "Default") || (item == .profile && model.activeHost.isEmpty) ? uiText(value(item)) : value(item)).font(NexusTheme.body.weight(.medium)).lineLimit(1).truncationMode(.middle)
                    .foregroundStyle(item == .xray ? model.connection.phase.tone.tone : NexusTheme.ink)
            }.padding(.horizontal, 9).frame(maxWidth: .infinity, minHeight: 54, maxHeight: 54, alignment: .leading)
                .background(NexusTheme.sidebar, in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8).fill(selected ? tint.opacity(0.10) : .clear))
                .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(selected || error ? tint : NexusTheme.edge))
                .overlay(alignment: .bottom) {
                    if selected {
                        Capsule().fill(tint).frame(width: 3, height: 11).offset(y: 10)
                            .shadow(color: tint, radius: 4)
                            .keyframeAnimator(initialValue: 1.0, trigger: state.section) { view, scale in
                                view.scaleEffect(y: noMotion ? 1 : scale, anchor: .top)
                            } keyframes: { _ in
                                LinearKeyframe(0.1, duration: 0.02)
                                LinearKeyframe(1, duration: 0.2)
                            }
                    }
                }.neonEdge().contentShape(Rectangle())
        }.buttonStyle(.plain).help(item.rawValue + " · " + value(item))
            .accessibilityAddTraits(selected ? .isSelected : [])
    }

    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                ForEach(StationSection.allCases, id: \.self) { item in module(item) }
            }.padding(9).background {
                Rectangle().fill(NexusTheme.accent.opacity(0.4)).frame(height: 1)
            }
            Divider()
            HStack(spacing: 8) {
                Capsule().fill(tone).frame(width: 3, height: 18).shadow(color: tone, radius: 4)
                Label(uiText(state.section.rawValue), systemImage: state.section.icon)
                    .font(.caption.monospaced().bold()).foregroundStyle(tone).fixedSize()
                Divider().frame(height: 16)
                content
                Spacer(minLength: 0)
                Button { state.historyOpen = true } label: { Image(systemName: "clock.arrow.circlepath") }
                    .help("Overview history").accessibilityLabel("Overview history")
                    .popover(isPresented: $state.historyOpen) { history }
            }.buttonStyle(CyberButton()).padding(.horizontal, 10).frame(height: 42)
                .background(LinearGradient(colors: [tone.opacity(0.10), .clear], startPoint: .leading, endPoint: .trailing))
        }.clipShape(RoundedRectangle(cornerRadius: 12)).nexusPanel()
            .animation(reduced ? nil : NexusTheme.quick, value: state.section)
            .animation(reduced ? nil : NexusTheme.quick, value: notice?.id)
            .sheet(isPresented: $chain.open) { ChainEditor(model: model, choice: chain) }
            .onAppear {
                proxy.refresh()
                if [.conflict, .invalid, .unavailable].contains(proxy.snapshot) && state.notices[.proxy] == nil {
                    state.post(.proxy, proxy.snapshot.label, failed: true, detail: proxy.message)
                }
            }
            .onDisappear { proxy.cancelCheck() }
            .onChange(of: proxy.mode) { _, _ in proxy.refresh() }
    }

    @ViewBuilder private var content: some View {
        if proxy.checking {
            ProgressView().controlSize(.small)
            Text(proxy.checkingLab ? "Loopback · SOCKS5 / HTTP / CONNECT…" : "Checking local listeners…")
            Button("Cancel") { proxy.cancelCheck() }
        } else if model.busy {
            ProgressView().controlSize(.small)
            Text(uiText(model.stationProgress)).lineLimit(1)
        } else if let notice {
            if notice.failed {
                Button {
                    diagnose(HealthIssue(source:state.section == .proxy ? "System Proxy" : "Xray",message:notice.text,critical:true))
                } label: { Label(uiText("Diagnostics"),systemImage:"exclamationmark.triangle.fill").foregroundStyle(tone) }
            } else { Image(systemName:"checkmark.circle.fill").foregroundStyle(tone) }
            Text(uiText(notice.text)).lineLimit(1).truncationMode(.middle).help(uiText(notice.text))
            if let detail = state.details[state.section], !detail.isEmpty {
                Button("Details") { state.detailsOpen = true }
                    .popover(isPresented: $state.detailsOpen) {
                        ScrollView { Text(detail).textSelection(.enabled).padding() }.frame(width: 380, height: 140)
                    }
            }
            if notice.failed && state.section == .proxy && (proxy.lastCheckWasLab || proxy.listenerMode != nil) {
                Button(proxy.lastCheckWasLab ? uiText("Retry lab") : uiText("Check listeners")) {
                    if proxy.lastCheckWasLab { proxy.checkLab() } else { proxy.checkListeners() }
                }
            }
            if notice.failed && state.section == .xray && engine == false && !model.tun && model.engines["xray"]?.pin.isEmpty == false {
                Button("Connect") { model.command("xray","start") }
            }
            Button("Commands") { state.dismiss(state.section) }
        } else {
            commands
        }
    }

    @ViewBuilder private var commands: some View {
        switch state.section {
        case .xray:
            Button("Connect") { model.command("xray","start") }
                .disabled(locked || model.engines["xray"]?.pin.isEmpty != false)
            Button("Reconnect") { model.command("xray","restart") }.disabled(!active)
            if !active && model.recovery.wanted && !model.tun {
                Button("Cancel retries") { model.recovery.arm(false) }
            } else {
                Button("Stop") { model.command("xray","stop") }.disabled(!active)
            }
            Button("Refresh") { model.command("", "refresh") }
        case .profile:
            Menu("Select") {
                if model.profiles.isEmpty { Text("Add a server in Profiles") }
                ForEach(model.profiles, id: \.self) { name in
                    Button(name) { model.command("xray","choose",name) }
                        .disabled(model.protectedProfiles.contains(name))
                }
            }.fixedSize().disabled(locked || entry != nil)
            Button("Test") { navigate(.test) }.disabled(!model.profiles.contains(model.activeHost) || model.engines["xray"]?.pin.isEmpty != false)
            Button("Details") { navigate(.details) }.disabled(!model.profiles.contains(model.activeHost))
            Button("Paste & review") { navigate(.paste) }.disabled(locked || entry != nil)
            Button("Profiles") { navigate(.profiles) }
        case .rules:
            Button("Edit") { navigate(.edit) }
            Button("Templates") { navigate(.templates) }
            Button("Validate") { navigate(.validate) }
            Menu("Apply preset") {
                ForEach(model.configProfiles, id: \.self) { name in
                    Button(name) { model.configAction("preset-activate", name: name) }
                }
            }.fixedSize().disabled(locked || entry != nil || model.configProfiles.isEmpty)
        case .chain:
            Button("Configure") { configure(false) }
            Button("Swap") { configure(true) }.disabled(locked || entry == nil)
            Button("Disable…") { configure(false, dual: false) }.disabled(locked || entry == nil)
        case .proxy:
            SystemProxyControl(proxy: proxy, active: active, mixed: mixed, station: true)
        }
    }

    private func configure(_ swap: Bool, dual: Bool = true) {
        let exit = model.engines["xray"]?.chainExit ?? model.activeHost
        chain.entry = swap ? exit : entry ?? ""
        chain.exit = swap ? entry ?? "" : exit
        chain.dual = dual
        chain.focusExit = false
        chain.open = true
    }

    private var history: some View {
        VStack(alignment: .leading) {
            Text("Overview history").font(.headline)
            if state.history.isEmpty { Text("No operations yet").foregroundStyle(.secondary) }
            ScrollView {
                ForEach(state.history) { event in
                    HStack {
                        Text(event.date, style: .time).font(.caption.monospaced())
                        Text(uiText(event.section.rawValue)).foregroundStyle(event.failed ? NexusTheme.warning : NexusTheme.accent)
                        Text(uiText(event.text)).lineLimit(2)
                        Spacer()
                    }
                }
            }
        }.padding().frame(width: 440, height: 240)
    }
}
