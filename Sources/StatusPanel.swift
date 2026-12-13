import SwiftUI

struct StatusPanel:View {
    @ObservedObject var model:ControlModel
    @ObservedObject var proxy:SystemProxyModel
    @Environment(\.openWindow) private var openWindow
    @AppStorage("ui.language") private var language="en"
    private var core:EngineState? { model.engines["xray"] }
    private var active:Bool { core?.active==true }
    private var locked:Bool { model.busy || proxy.checking || model.tun || core==nil }
    private var custom:Bool {
        ["routing.conf","session-policy.json"].contains {
            FileManager.default.fileExists(atPath:model.home.appendingPathComponent($0).path)
        }
    }
    func profileAction(_ name:String)->String? {
        guard !locked,core?.entry==nil,name != model.activeHost,model.profiles.contains(name),
              !model.protectedProfiles.contains(name),!(active && custom) else{return nil}
        return active ? "switch-profile" : "choose"
    }
    private func select(_ name:String) {
        guard let action=profileAction(name) else{return}
        model.command("xray",action,name)
    }
    private func show(_ settings:Bool) {
        if settings { model.openDesktop=true }
        openWindow(id:"routes")
        NSApp.activate(ignoringOtherApps:true)
    }
    var body:some View {
        VStack(alignment:.leading,spacing:13) {
            HStack {
                CyberMark().frame(width:24,height:24)
                Text(verbatim:"GOST2GO").font(.headline)
                Spacer()
                CyberBadge(model.connection.phase.rawValue,model.connection.phase.tone)
            }.foregroundStyle(NexusTheme.accent)
            VStack(alignment:.leading,spacing:10) {
                Label("Profile",systemImage:"server.rack").foregroundStyle(NexusTheme.accent)
                Menu {
                    ForEach(model.profiles,id:\.self) { name in
                        Button {
                            select(name)
                        } label:{
                            Label(name,systemImage:model.protectedProfiles.contains(name) ? "lock" : name==model.activeHost ? "checkmark" : "circle")
                        }.disabled(name==model.activeHost || model.protectedProfiles.contains(name))
                    }
                } label:{
                    Text(verbatim:model.activeHost.isEmpty ? "—" : model.activeHost).lineLimit(1).truncationMode(.middle)
                }.disabled(locked || model.profiles.isEmpty || core?.entry != nil || (active && custom))
                if model.tun || core?.entry != nil || (active && custom) {
                    Text("Switching unavailable with TUN, a chain or live custom rules.").font(.caption).foregroundStyle(.orange)
                } else if active {
                    Text("Switching first checks HTTPS, then restarts Xray.").font(.caption).foregroundStyle(.secondary)
                }
                HStack {
                    Button {model.command("xray",active ? "stop":"start")} label:{
                        Label(active ? "Stop" : "Connect",systemImage:"power")
                    }.buttonStyle(CyberButton(kind:.primary)).disabled(locked || (!active && core?.pin.isEmpty != false))
                    Button("Reconnect"){model.command("xray","restart")}.disabled(locked || !active)
                    Spacer()
                    Button {proxy.refresh();model.command("","refresh")} label:{Image(systemName:"arrow.clockwise")}
                        .accessibilityLabel("Refresh").disabled(model.busy || proxy.checking)
                }
                if model.busy { ProgressView().controlSize(.small) }
                else { Text(uiText(model.status)).font(.caption).lineLimit(3).textSelection(.enabled) }
            }.padding(12).nexusPanel()
            HStack {
                VStack(alignment:.leading,spacing:5) {
                    Image(systemName:"globe").font(.title2).foregroundStyle(NexusTheme.accent)
                    Text(proxy.mode.rawValue).font(.caption.monospaced()).lineLimit(2)
                }
                Spacer()
                SystemProxyControl(proxy:proxy,active:active && !model.tun,mixed:model.engines["sing-box"]?.active==true)
                    .disabled(model.busy || model.tun)
            }.padding(12).nexusPanel()
            HStack {
                Button("Open GOST2GO"){show(false)}
                Spacer()
                Button("App settings"){show(true)}
            }
        }.padding(16).frame(width:392).background(NexusTheme.canvas)
            .foregroundStyle(NexusTheme.ink).tint(NexusTheme.accent).buttonStyle(CyberButton())
            .environment(\.locale,Locale(identifier:language)).preferredColorScheme(.dark)
            .onAppear { if !model.busy && !proxy.checking { model.command() } }
    }
}
