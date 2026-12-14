import SwiftUI

private final class GroupControl: ObservableObject {
    @Published var customRouting = false
    @Published var priority = false
    @Published var confirm = false
    @Published var monitoring = false
    @Published var approved: [String] = []
}

struct ServerGroupBar: View {
    @ObservedObject var model: ControlModel
    @ObservedObject var groups: ProfileGroups
    @ObservedObject var checks: ProfileChecks
    @Environment(\.scenePhase) private var scene
    @StateObject private var control = GroupControl()
    private var names: [String] {
        groups.ranked(model.profiles).filter { !model.protectedProfiles.contains($0) }
    }
    private var live: Bool { model.engines["xray"]?.active == true }
    private var blocked: Bool {
        guard let engine = model.engines["xray"] else { return true }
        return model.fallback != nil || model.busy || model.systemProxy.checking || model.tun || engine.entry != nil ||
            engine.pin.isEmpty || checks.showSpeed || checks.running || names.isEmpty || control.customRouting
    }

    private var customRouting: Bool {
        ["session-policy.json","routing.conf"].contains { FileManager.default.fileExists(atPath:model.home.appendingPathComponent($0).path) }
    }

    var body: some View {
        HStack(spacing:10) {
            Image(systemName:"circle.hexagongrid.fill").foregroundStyle(NexusTheme.accent)
            Picker("Server groups",selection:$groups.mode) {
                Text("URL Test").tag(GroupMode.urlTest)
                Text("Smart").tag(GroupMode.smart)
                Text("Fallback").tag(GroupMode.fallback)
            }.labelsHidden().pickerStyle(.segmented).frame(width:246).disabled(checks.running || control.monitoring || model.fallback != nil)
            Button { control.priority = true } label: {
                Label(uiText("Priority") + " · \(names.count)", systemImage:"list.number")
            }.popover(isPresented:$control.priority) { priorities }
            Spacer(minLength:2)
            if let host = checks.winner {
                Label(model.displayName(host),systemImage:"crown.fill").foregroundStyle(NexusTheme.signal)
                    .lineLimit(1).truncationMode(.middle).help(host)
            }
            if control.monitoring {
                Button("Stop monitoring") { control.monitoring = false; checks.cancel() }
            } else {
                Button("Test & select") { control.confirm = true }
                    .buttonStyle(CyberButton(kind:.primary)).disabled(blocked)
            }
        }.font(.caption).padding(8).nexusPanel()
        .alert("Test & select",isPresented:$control.confirm) {
            Button("Cancel",role:.cancel) {}
            Button("Run once") { run() }.disabled(blocked)
            if live {
                if groups.mode == .smart && names.count == 2 && names.contains(model.activeHost) {
                    Button("Smart · Full TUN + Kill Switch") {
                        guard !blocked, !customRouting else { return }
                        model.fallback = FallbackPlan(group:groups.current,hosts:names,primary:model.activeHost,smart:true)
                    }.disabled(blocked)
                }
                if groups.mode == .fallback {
                    Button("Auto Fallback") {
                        guard !blocked, !customRouting else { return }
                        model.fallback = FallbackPlan(group:groups.current,hosts:names,primary:model.activeHost)
                    }.disabled(blocked || names.count < 2 || !names.contains(model.activeHost))
                    if names.count == 2 && names.contains(model.activeHost) {
                        Button("Auto Fallback · Full TUN + Kill Switch") {
                            guard !blocked, !customRouting else { return }
                            model.fallback = FallbackPlan(group:groups.current,hosts:names,primary:model.activeHost,guarded:true)
                        }.disabled(blocked)
                    }
                }
                Button("Every 5 min") { control.approved = names; control.monitoring = true; run() }.disabled(blocked)
            }
        } message: {
            if groups.mode == .smart {
                Text(uiText("Per profile via Cloudflare: 4 MiB down, 1 MiB up, up to 12 UDP probes. Repeats use 60 MiB per profile in 12 cycles. Switching interrupts connections and rechecks via api.ipify.org. Both see exit IPs. For guarded Smart select two public IP profiles, then start Full TUN with Kill Switch. It compares every 5 min across tabs."))
            } else {
                Text(uiText(groups.mode == .urlTest ? "Select the fastest HTTPS response." : "Select the first available server in priority order.") + " " +
                     uiText("Checks use api.ipify.org, which sees exit IPs. Switching a running Xray repeats the check and interrupts connections. The 5-minute mode runs only in Profiles.") +
                     (groups.mode == .fallback && live ? uiText(" Auto Fallback checks every 30s across tabs. Two failures trigger failover. Two successful probes restore the primary. For guarded mode start Full TUN with Kill Switch next. Both server IPs bypass TUN and PF permits their service ports.") : ""))
            }
        }
        .task(id:control.monitoring) {
            guard control.monitoring else { return }
            while !Task.isCancelled {
                do { try await Task.sleep(for:.seconds(300)) } catch { return }
                if control.monitoring && scene == .active && live && names == control.approved && !blocked { run() }
            }
        }
        .onChange(of:model.busy,initial:true) { _, busy in
            if !busy { control.customRouting = customRouting }
        }
        .onChange(of:control.monitoring) { _, value in
            if !value && model.fallback == nil {
                model.smartDecision=nil
                model.smartPolicy.resetEvidence()
            }
        }
        .onChange(of:names) { _,_ in control.monitoring = false; checks.reset() }
        .onChange(of:groups.mode) { _,_ in checks.reset() }
        .onChange(of:live) { _,value in if !value { control.monitoring = false } }
        .onChange(of:checks.stopping) { _,value in if value { control.monitoring = false } }
        .onDisappear { control.monitoring = false }
    }

    private var priorities: some View {
        VStack(alignment:.leading,spacing:10) {
            Label("Priority",systemImage:"list.number").foregroundStyle(NexusTheme.accent)
            Text("Keychain-only profiles are skipped. Disable TUN, chains and custom routing before selection.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
            Menu("Add to group") {
                ForEach(model.profiles.filter { !groups.includes($0) && !model.protectedProfiles.contains($0) },id:\.self) { host in
                    Button(model.displayName(host)) { groups.toggle(host,in:groups.current) }
                }
            }.disabled(checks.running || control.monitoring || model.fallback != nil)
            ScrollView {
                ForEach(Array(names.enumerated()),id:\.element) { index,host in
                    HStack {
                        Text(String(format:"%02d",index+1)).monospacedDigit().foregroundStyle(NexusTheme.accent)
                        Text(model.displayName(host)).lineLimit(1).truncationMode(.middle)
                        Spacer()
                        ForEach([-1,1],id:\.self) { step in
                            Button { groups.move(host,by:step,among:names) } label: {
                                Image(systemName:step == -1 ? "chevron.up" : "chevron.down")
                            }.disabled(!names.indices.contains(index+step) || checks.running || control.monitoring)
                        }
                    }.padding(5).nexusPanel()
                }
            }.frame(height:min(260,CGFloat(names.count)*42))
        }.padding(16).frame(width:360).background(NexusTheme.canvas)
    }

    private func run() {
        guard !blocked, !customRouting else { return }
        let generation = model.connection.generation
        let hosts = names
        let wasLive = live
        checks.runGroup(hosts,mode:groups.mode,home:model.home,incumbent:control.monitoring ? model.activeHost : nil) { best in
            guard generation == model.connection.generation, names == hosts, live == wasLive, !blocked, !customRouting else { return }
            if control.monitoring && groups.mode == .smart {
                let current=model.activeHost
                func key(_ host:String) -> String {
                    SpeedHistory.key(home:model.home,name:host,protected:false)
                }
                let alternative = hosts.filter { $0 != current && checks.results[$0]?.sample.valid == true }
                    .max { (SpeedSummary(checks.history[key($0)]).score ?? 0) < (SpeedSummary(checks.history[key($1)]).score ?? 0) }
                if let alternative, hosts.contains(current), checks.results[current]?.sample.valid == true {
                    let pair=[current,alternative]
                    let keys=pair.map(key)
                    let decision=model.smartPolicy.evaluate(pair,keys:keys,summaries:keys.map { SpeedSummary(checks.history[$0]) })
                    model.smartDecision=decision
                    guard decision.state == .switchNow else { model.status="Current profile retained"; return }
                } else {
                    model.smartPolicy.resetEvidence()
                    model.smartDecision=nil
                }
            }
            guard let best else { model.status = "No server responded. Profile unchanged."; return }
            guard best != model.activeHost else { model.status = "Current profile retained"; return }
            model.command("xray",wasLive ? "switch-profile" : "choose",best)
        }
    }
}
