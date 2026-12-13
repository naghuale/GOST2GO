import SwiftUI
import AppKit
import Darwin

struct AskTarget:Codable,Hashable {
    let path,host:String
    let port:Int
    var address:String { host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)" }
    var name:String { URL(fileURLWithPath:path).lastPathComponent }
}
struct AskRule:Codable {
    let target:AskTarget
    let allow:Bool
}
struct AskRequest:Identifiable {
    let id:String
    let target:AskTarget
    let pid:Int32
    let date=Date()
    var row:TrafficRow {
        TrafficRow(key:id,site:nil,client:ClientProcess(pid:pid,name:target.name,executable:target.path),
                   fields:[date.formatted(date:.omitted,time:.standard),"pending","tcp",target.host,String(target.port),"ASK"],sample:nil)
    }
}

@MainActor final class FirstRequest:ObservableObject {
    private struct Message:Decodable {
        let event:String
        let id,path,host,pin:String?
        let port:Int?
        let pid:Int32?
    }
    private static let key="routing.ask.decisions.v1"
    @Published var settings=false
    @Published private(set) var ready=false
    @Published private(set) var starting=false
    @Published private(set) var failed=false
    @Published private(set) var waiting=[AskRequest]()
    @Published var saved:[AskRule] = [] {
        didSet { UserDefaults.standard.set(try? JSONEncoder().encode(saved),forKey:Self.key) }
    }
    @Published private(set) var transparent=false
    private var prepared:((String)->Void)?
    private var worker:Process?
    private var input:FileHandle?
    private var panel:NSPanel?
    init() {
        if let raw=UserDefaults.standard.data(forKey:Self.key),
           let rules=try? JSONDecoder().decode([AskRule].self,from:raw) { saved=rules }
    }
    func launchTUN(_ model:ControlModel) {
        let action=model.requestGuard ? "guard" : "full"
        let rules=model.applicationRules
        let paths=rules.filter { $0.value=="ASK" }.map(\.key)
        if paths.isEmpty { model.command("tun",action); return }
        guard !starting,worker==nil else { model.status="Stop manual ASK first"; return }
        start { [weak self,weak model] bridge in
            guard let self,let model,rules==model.applicationRules,
                  (action=="guard")==model.requestGuard,!model.busy else { self?.stop(); return }
            model.command("tun",action,bridge,acceptBridge:{ [weak self] key in
                guard let self else { return }
                guard let key else { self.stop(); return }
                do {
                    var bytes=try JSONSerialization.data(withJSONObject:["paths":paths,"token":key])
                    bytes.append(10)
                    try self.input?.write(contentsOf:bytes)
                } catch { self.stop(); self.failed=true }
            })
            if !model.busy { self.stop() }
        }
    }
    func start(prepare:((String)->Void)?=nil) {
        guard worker==nil,let script=Bundle.main.path(forResource:"first_request",ofType:"py") else { return }
        let task=Process(),commands=Pipe(),events=Pipe()
        task.executableURL=URL(fileURLWithPath:"/usr/bin/python3")
        transparent=prepare != nil
        prepared=prepare
        task.arguments=["-I","-B",script]+(transparent ? ["--transparent"] : [])
        task.standardInput=commands
        task.standardOutput=events
        task.standardError=FileHandle.nullDevice
        failed=false
        starting=true
        worker=task
        input=commands.fileHandleForWriting
        _ = fcntl(commands.fileHandleForWriting.fileDescriptor,F_SETNOSIGPIPE,1)
        do { try task.run() } catch { stop(); failed=true; return }
        DispatchQueue.global(qos:.utility).async { [weak self] in
            var buffer=Data()
            while true {
                let chunk=events.fileHandleForReading.availableData
                if chunk.isEmpty { break }
                buffer.append(chunk)
                while let end=buffer.firstIndex(of:10) {
                    let line=Data(buffer[..<end])
                    buffer.removeSubrange(...end)
                    DispatchQueue.main.async { [weak self] in
                        guard let self,self.worker===task else { return }
                        self.receive(line)
                    }
                }
            }
            DispatchQueue.main.async { [weak self] in
                guard let self,self.worker===task else { return }
                self.stop()
                self.failed=true
            }
        }
    }
    func stop() {
        if let task=worker,task.isRunning { task.terminate() }
        worker=nil
        prepared=nil
        transparent=false
        try? input?.close()
        input=nil
        ready=false
        starting=false
        waiting=[]
        panel?.orderOut(nil)
        panel=nil
    }
    private func send(_ id:String,_ allow:Bool) {
        do {
            var bytes=try JSONSerialization.data(withJSONObject:["id":id,"allow":allow])
            bytes.append(10)
            try input?.write(contentsOf:bytes)
        } catch { stop(); failed=true }
    }
    private func receive(_ line:Data) {
        guard let msg=try? JSONDecoder().decode(Message.self,from:line) else { return }
        if msg.event=="ready",let callback=prepared,let port=msg.port,let pin=msg.pin {
            prepared=nil
            callback("\(port):\(pin)")
            return
        }
        if msg.event==(transparent ? "armed" : "ready") { ready=true; starting=false; return }
        guard let id=msg.id else { return }
        if msg.event=="closed" {
            let first=waiting.first?.id==id
            waiting.removeAll{$0.id==id}
            if first { present() }
            return
        }
        guard msg.event=="ask",let path=msg.path,let host=msg.host,let port=msg.port,let pid=msg.pid else { return }
        let target=AskTarget(path:path,host:host,port:port)
        if let rule=saved.first(where:{$0.target==target}) { send(id,rule.allow); return }
        waiting.append(AskRequest(id:id,target:target,pid:pid))
        if waiting.count==1 { present() }
    }
    func decide(_ request:AskRequest,allow:Bool,remember:Bool) {
        guard waiting.first?.id==request.id,Date().timeIntervalSince(request.date)<25 else { return }
        if remember {
            saved.removeAll{$0.target==request.target}
            saved.append(AskRule(target:request.target,allow:allow))
        }
        send(request.id,allow)
        waiting.removeFirst()
        present()
    }
    func present() {
        panel?.orderOut(nil)
        panel=nil
        guard let request=waiting.first else { return }
        let host=NSHostingView(rootView:LiveAskCard(gate:self,request:request).environment(\.locale,InterfaceLanguage.locale))
        let window=NSPanel(contentRect:NSRect(origin:.zero,size:host.fittingSize),
                           styleMask:[.nonactivatingPanel,.fullSizeContentView,.titled],backing:.buffered,defer:false)
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent=true
        window.isMovableByWindowBackground=true
        window.contentView=host
        window.isReleasedWhenClosed=false
        window.hidesOnDeactivate=false
        window.level = .floating
        window.collectionBehavior=[.canJoinAllSpaces,.fullScreenAuxiliary]
        window.identifier=NSUserInterfaceItemIdentifier("GOST2GO.LiveAsk")
        if let frame=NSScreen.main?.visibleFrame {
            window.setFrameTopLeftPoint(NSPoint(x:frame.maxX-window.frame.width-18,y:frame.maxY-18))
        }
        panel=window
        window.orderFrontRegardless()
    }
}

private final class RememberChoice:ObservableObject {
    @Published var checked=false
}
private struct LiveAskCard:View {
    @ObservedObject var gate:FirstRequest
    let request:AskRequest
    @StateObject private var choice=RememberChoice()
    var body:some View {
        VStack(alignment:.leading,spacing:12) {
            HStack {
                Label("ASK · LIVE",systemImage:"exclamationmark.triangle.fill").foregroundStyle(NexusTheme.warning)
                Spacer()
                TimelineView(.periodic(from:.now,by:1)) { tick in
                    Text(verbatim:"\(max(0,25-Int(tick.date.timeIntervalSince(request.date)))) s").monospacedDigit()
                }
            }
            Text(uiText("First request")).font(.title2.bold())
            Text(verbatim:request.pid>0 ? "\(request.target.name) · PID \(request.pid)" : request.target.name+" · Full TUN").font(.headline)
            Text(verbatim:request.target.path).font(.caption.monospaced()).lineLimit(2).truncationMode(.middle).help(request.target.path)
            Text(verbatim:request.target.address).font(NexusTheme.metric).foregroundStyle(NexusTheme.accent).fixedSize(horizontal:false,vertical:true)
            Text(uiText("No response blocks the request. Allow uses Xray routing.")).font(.caption).foregroundStyle(NexusTheme.muted)
            Toggle(uiText("Remember this executable, host and port"),isOn:$choice.checked)
            HStack {
                Button(uiText("Block")){ gate.decide(request,allow:false,remember:choice.checked) }
                Spacer()
                Text(verbatim:"1 / \(gate.waiting.count)").font(NexusTheme.metric)
                Spacer()
                Button(uiText("Allow")){ gate.decide(request,allow:true,remember:choice.checked) }
            }.buttonStyle(CyberButton())
        }.padding(20).frame(width:460).background(NexusTheme.canvas).foregroundStyle(NexusTheme.ink).preferredColorScheme(.dark)
    }
}

struct FirstRequestSettings:View {
    @ObservedObject var gate:FirstRequest
    @ObservedObject var controls:ControlModel
    var body:some View {
        VStack(alignment:.leading,spacing:14) {
            HStack {
                Label("First request",systemImage:"hand.raised").font(.title2.bold())
                Spacer()
                Button("Close"){ gate.settings=false }.keyboardShortcut(.cancelAction)
            }
            if gate.transparent {
                Label("Transparent ASK · Full TUN",systemImage:"shield.lefthalf.filled").foregroundStyle(NexusTheme.accent)
                Text("Stop Full TUN to end this session.")
            } else {
            HStack {
                Text(verbatim:"SOCKS5 · 127.0.0.1:19082").font(NexusTheme.metric).textSelection(.enabled).foregroundStyle(NexusTheme.accent)
                Spacer()
                if gate.ready { Button("Stop"){ gate.stop() } }
                else { Button("Enable"){ gate.start() }.disabled(gate.starting || controls.engines["xray"]?.active != true) }
            }.padding(12).nexusPanel()
            Text("Manual TCP mode requires Xray and this SOCKS5 proxy. For transparent TCP, select ASK in Application rules and start Full TUN.")
            }
            Text("Keep GOST2GO open. Stopping ASK disconnects its clients.").foregroundStyle(.orange)
            if gate.failed { Text("ASK stopped. Check the listener or restart Full TUN.").foregroundStyle(.orange) }
            if !gate.waiting.isEmpty { Button("ASK · LIVE"){ gate.present() } }
            Text("Saved rules").font(.headline)
            ScrollView {
                LazyVStack {
                    ForEach(gate.saved,id:\.target) { rule in
                        HStack {
                            VStack(alignment:.leading) {
                                Text(verbatim:rule.target.name).help(rule.target.path)
                                Text(verbatim:rule.target.address).font(NexusTheme.metric).textSelection(.enabled)
                            }
                            Spacer()
                            Text(uiText(rule.allow ? "Allow" : "Block")).foregroundStyle(rule.allow ? NexusTheme.signal : NexusTheme.warning)
                            Button("Remove"){ gate.saved.removeAll{$0.target==rule.target} }
                        }.padding(8).nexusPanel()
                    }
                }
            }.frame(height:175)
        }.padding(20).frame(width:540).background(NexusTheme.canvas).foregroundStyle(NexusTheme.ink).buttonStyle(CyberButton()).preferredColorScheme(.dark)
    }
}
