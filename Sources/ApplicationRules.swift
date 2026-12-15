import AppKit
import SwiftUI
import UniformTypeIdentifiers

final class AppRuleDraft:ObservableObject,Identifiable {
    @Published var path:String
    @Published var action:String
    @Published var error=""
    init(_ path:String,_ rules:[String:String]) {
        self.path=path
        self.action=rules[path] ?? "PROXY"
    }
    func select(_ path:String,_ rules:[String:String]) {
        self.path=path
        action=rules[path] ?? "PROXY"
        error=""
    }
}

struct ApplicationRules:View {
    @ObservedObject var model:ControlModel
    @ObservedObject var draft:AppRuleDraft
    private let cyan=NexusTheme.accent

    private func choose() {
        let picker=NSOpenPanel()
        picker.allowedContentTypes=[.applicationBundle]
        picker.canChooseDirectories=false
        picker.allowsMultipleSelection=false
        guard picker.runModal() == .OK,let url=picker.url else { return }
        guard let exe=Bundle(url:url)?.executableURL else { draft.error="Select an executable application"; return }
        draft.select(exe.resolvingSymlinksInPath().path,model.applicationRules)
    }
    private func save() {
        let path=draft.path
        guard path.hasPrefix("/"),path.utf8.count<=1024,FileManager.default.isExecutableFile(atPath:path),
              !["xray","xray-mtls","sing-box"].contains(URL(fileURLWithPath:path).lastPathComponent) else {
            draft.error="Select an executable application"; return
        }
        var next=model.applicationRules
        next[path]=draft.action
        guard next.count<=32,let payload=try? JSONEncoder().encode(next),payload.count<=24576 else {
            draft.error="Application rules too large"; return
        }
        model.applicationRules=next
        draft.error=""
    }
    private func tone(_ action:String)->Color {
        action=="DIRECT" ? NexusTheme.signal : action=="REJECT" ? NexusTheme.warning : cyan
    }
    var body:some View {
        VStack(alignment:.leading,spacing:14) {
            HStack {
                Label("Application rules",systemImage:"square.stack.3d.up").font(.title2.bold())
                Spacer()
                Button("Close"){ model.appDraft=nil }.keyboardShortcut(.cancelAction)
            }
            Label("Next Full TUN start",systemImage:"clock").foregroundStyle(cyan)
            Text("Matches the executable path for captured traffic. Helpers need their own rules.")
                .fixedSize(horizontal:false,vertical:true)
            VStack(alignment:.leading,spacing:12) {
                HStack {
                    Image(systemName:"app").foregroundStyle(cyan)
                    Text(verbatim:draft.path.isEmpty ? "—" : URL(fileURLWithPath:draft.path).lastPathComponent).font(.headline)
                    Spacer()
                    Button("Choose application…"){ choose() }
                }
                Text(verbatim:draft.path.isEmpty ? "—" : draft.path).font(NexusTheme.metric).textSelection(.enabled).lineLimit(2).truncationMode(.middle)
                HStack {
                    ForEach(["PROXY","DIRECT","REJECT","ASK"],id:\.self) { action in
                        Button { draft.action=action; draft.error="" } label:{
                            Label(action,systemImage:action=="ASK" ? "hand.raised" : action=="PROXY" ? "bolt" : action=="DIRECT" ? "globe" : "nosign")
                                .foregroundStyle(tone(action))
                        }.buttonStyle(CyberButton(kind:.tab(action==draft.action || (action=="PROXY" && ["TCP-ONLY","NO-QUIC"].contains(draft.action)))))
                    }
                    Spacer()
                    Button("Save"){ save() }.disabled(draft.path.isEmpty || model.applicationRules[draft.path]==draft.action)
                }
                if ["PROXY","TCP-ONLY","NO-QUIC"].contains(draft.action) {
                    let ru=InterfaceLanguage.code=="ru"
                    Picker("UDP",selection:$draft.action) {
                        Text(ru ? "Через Xray":"Via Xray").tag("PROXY")
                        Text(ru ? "Без QUIC":"No QUIC").tag("NO-QUIC")
                        Text(ru ? "Только TCP":"TCP only").tag("TCP-ONLY")
                    }.pickerStyle(.segmented)
                    if draft.action=="NO-QUIC" {
                        Text(ru ? "Блокируются весь UDP/443 и распознанный QUIC на других портах." : "Blocks all UDP/443 and detected QUIC on other ports.").font(.caption).foregroundStyle(NexusTheme.warning)
                    }
                }
                if draft.action=="ASK" {
                    Text(InterfaceLanguage.code=="ru" ? "ASK обрабатывает TCP в выбранном режиме. UDP и QUIC блокируются. Оставьте GOST2GO открытым." : "ASK handles TCP in the selected mode. UDP and QUIC are blocked. Keep GOST2GO open.").foregroundStyle(.orange)
                }
                if draft.action=="DIRECT" {
                    Text("Bypasses Xray via the physical interface. Incompatible with Kill Switch.").foregroundStyle(.orange)
                }
                if !draft.error.isEmpty { Text(uiText(draft.error)).foregroundStyle(.orange) }
            }.padding(14).nexusPanel()
            HStack {
                Text("Saved rules").font(.headline)
                Spacer()
                Text(verbatim:"\(model.applicationRules.count) / 32").font(NexusTheme.metric)
            }
            ScrollView {
                VStack(spacing:6) {
                    ForEach(model.applicationRules.keys.sorted(),id:\.self) { path in
                        let action=model.applicationRules[path] ?? ""
                        HStack {
                            Button { draft.select(path,model.applicationRules) } label:{
                                HStack {
                                    Text(verbatim:path).lineLimit(1).truncationMode(.middle).help(path)
                                    Spacer()
                                    Text(verbatim:action).foregroundStyle(tone(action))
                                }.contentShape(Rectangle())
                            }.buttonStyle(.plain)
                            Button("Remove"){ model.applicationRules.removeValue(forKey:path) }
                        }.font(NexusTheme.metric).padding(6).nexusPanel()
                    }
                }
            }.frame(height:128)
        }.padding(20).frame(width:570).background(NexusTheme.canvas).disabled(model.busy)
            .foregroundStyle(NexusTheme.ink).buttonStyle(CyberButton()).preferredColorScheme(.dark)
    }
}
