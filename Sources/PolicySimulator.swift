import SwiftUI
import AppKit
import UniformTypeIdentifiers
import Combine

final class PolicySheet:ObservableObject { @Published var shown=false }

private struct PolicyResult:Decodable {
    let action:String
    let rule:String
    var fallback:String?
}

private final class PolicyInputs:ObservableObject {
    @Published var host=""
    @Published var port="443"
    @Published var network="tcp"
    @Published var app=""
    @Published var busy=false
    @Published var result:PolicyResult?
    init(_ host:String,_ port:String,_ network:String) {
        self.host=host
        self.port=port
        self.network=network
    }
}

struct PolicySimulator:View {
    @ObservedObject var model:ControlModel
    var draft:String? = nil
    @StateObject private var form:PolicyInputs
    init(model:ControlModel,draft:String?=nil,host:String="",port:String="443",network:String="tcp") {
        self.model=model
        self.draft=draft
        _form=StateObject(wrappedValue:PolicyInputs(host,port,network))
    }
    @Environment(\.dismiss) private var dismiss
    private let cyan=NexusTheme.accent
    private var tone:Color {
        switch form.result?.action {
        case "DIRECT": return .mint
        case "REJECT","CONFLICT","INVALID": return .red
        case "PROXY",nil: return cyan
        default:return .orange
        }
    }
    private func evaluate() {
        guard let script=Bundle.main.path(forResource:"policy_preview",ofType:"py") else {
            form.result=PolicyResult(action:"INVALID",rule:"");return
        }
        let file=model.home.appendingPathComponent("routing.conf")
        let input:[String:Any]=["host":form.host,"port":form.port,"network":form.network,"app":form.app,
                                "apps":model.applicationRules,"guard":model.requestGuard]
        form.busy=true
        form.result=nil
        DispatchQueue.global(qos:.userInitiated).async {
            let output:PolicyResult
            do {
                var query=input
                if query["app"] as? String == "" {
                    if let draft { query["text"]=draft }
                    else if FileManager.default.fileExists(atPath:file.path) {
                        let info=try file.resourceValues(forKeys:[.isRegularFileKey,.isSymbolicLinkKey,.fileSizeKey])
                        guard info.isRegularFile==true,info.isSymbolicLink != true,(info.fileSize ?? Int.max)<=1048576 else {throw CocoaError(.fileReadCorruptFile)}
                        query["text"]=try String(contentsOf:file,encoding:.utf8)
                    } else { query["text"]="[Rule]\nFINAL,PROXY\n" }
                }
                let data=try JSONSerialization.data(withJSONObject:query)
                guard data.count<=8*1024*1024 else {throw CocoaError(.fileReadTooLarge)}
                let text=try model.invoke("/usr/bin/python3",["-I","-B",script],input:String(decoding:data,as:UTF8.self))
                output=try JSONDecoder().decode(PolicyResult.self,from:Data(text.utf8))
            } catch { output=PolicyResult(action:"INVALID",rule:"") }
            DispatchQueue.main.async { form.result=output;form.busy=false }
        }
    }
    private func node(_ icon:String,_ title:String)->some View {
        VStack(spacing:9) {
            Image(systemName:icon).font(.title2).foregroundStyle(tone)
                .frame(width:54,height:54).background(NexusTheme.canvas,in:Circle())
                .overlay(Circle().stroke(tone,lineWidth:1.5))
                .overlay(Circle().stroke(tone.opacity(0.55),style:StrokeStyle(lineWidth:2,dash:[2,4])).padding(-5))
                .shadow(color:tone.opacity(0.36),radius:9)
            Text(verbatim:title).font(.caption.monospaced().bold()).lineLimit(1).truncationMode(.middle).help(title)
        }.frame(width:144)
    }
    private func link(_ active:Bool)->some View {
        ZStack {
            Capsule().fill(active ? tone : Color.secondary.opacity(0.35)).frame(height:1)
            if active {
                HStack(spacing:10) {
                    ForEach(1...4,id:\.self) { i in Circle().fill(tone.opacity(Double(i)/4)).frame(width:5,height:5) }
                }.shadow(color:tone,radius:5)
            }
        }.offset(y:-12)
    }
    var body:some View {
        VStack(alignment:.leading,spacing:16) {
            HStack {
                Label("Policy Simulator",systemImage:"point.3.connected.trianglepath.dotted").font(.title2.bold())
                Spacer()
                Text("OFFLINE").font(.caption.monospaced()).foregroundStyle(cyan)
                Button("Close"){dismiss()}.keyboardShortcut(.cancelAction)
            }
            VStack(alignment:.leading,spacing:10) {
                if draft == nil {
                    HStack {
                        Menu {
                            Button("Xray · Saved rules"){form.app=""}
                            ForEach(model.applicationRules.keys.sorted(),id:\.self) { path in
                                Button(path){form.app=path}
                            }
                        } label:{ Text(verbatim:form.app.isEmpty ? uiText("Xray · Saved rules") : "Full TUN · "+form.app).lineLimit(1).truncationMode(.middle) }
                        Button("Choose application…"){
                            let panel=NSOpenPanel()
                            panel.allowedContentTypes=[.applicationBundle]
                            if panel.runModal() == .OK,let url=panel.url,let exe=Bundle(url:url)?.executableURL {
                                form.app=exe.resolvingSymlinksInPath().path
                            }
                        }
                    }
                } else { Text("OFFLINE / DRAFT").foregroundStyle(cyan) }
                HStack {
                    TextField("Destination host or IP",text:$form.host).nexusInput()
                    TextField("Port",text:$form.port).nexusInput().frame(width:80)
                    Picker("Network",selection:$form.network) {
                        Text("TCP").tag("tcp")
                        Text("UDP").tag("udp")
                    }.labelsHidden().pickerStyle(.segmented).frame(width:116)
                    Button("Simulate"){evaluate()}.buttonStyle(CyberButton(kind:.primary))
                        .keyboardShortcut(.defaultAction).disabled(form.host.isEmpty || form.port.isEmpty)
                }
            }.disabled(form.busy)
            Text(form.app.isEmpty ? uiText("Xray rules only. No DNS queries or chain simulation.") : uiText("Full TUN only. Assumes capture and default Xray. LAN and server IP bypass TUN."))
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
            VStack(alignment:.leading,spacing:14) {
                let action=form.result?.action ?? "—"
                let routed=["PROXY","DIRECT"].contains(action)
                HStack(spacing:0) {
                    node(form.app.isEmpty ? "slider.horizontal.3" : "app",form.app.isEmpty ? "Xray" : URL(fileURLWithPath:form.app).lastPathComponent)
                    link(form.result != nil && action != "INVALID" && action != "BYPASS")
                    node(routed ? "arrow.triangle.branch" : "shield",action)
                    link(routed)
                    node(routed ? "globe" : "minus.circle",form.host.isEmpty ? "—" : form.host)
                }.frame(height:106)
                Divider()
                if form.busy { ProgressView().controlSize(.small) }
                else if let result=form.result {
                    Text(result.rule.isEmpty ? uiText("Check destination, port, rules and local databases.") : result.rule)
                        .font(.body.monospaced()).foregroundStyle(tone).textSelection(.enabled)
                    if let fallback=result.fallback { Text(uiText("Without DNS answer")+" · "+fallback) }
                } else { Text("Enter a destination to preview the route.").foregroundStyle(.secondary) }
            }.padding(18).nexusPanel()
        }.padding(24).frame(width:700).background(NexusTheme.canvas)
        .onChange(of:[form.host,form.port,form.network,form.app]) { _,_ in form.result=nil }
    }
}
