import SwiftUI
import AppKit
import Darwin

struct AskRequest:Identifiable {
    let id:String
    let target:AskTarget
    let pid:Int32
    var identity:FirewallIdentity? = nil
    let date=Date()
    var row:TrafficRow {
        TrafficRow(key:id,site:nil,client:ClientProcess(pid:pid,name:target.name,executable:target.path),
                   fields:[date.formatted(date:.omitted,time:.standard),"pending",target.network.lowercased(),target.host,String(target.port),"ASK"],sample:nil)
    }
}

@MainActor final class FirstRequest:ObservableObject {
    private struct Message:Decodable {
        let event:String
        let id,path,host,pin,network:String?
        let denies:[SessionDecision]?
        let port:Int?
        let pid:Int32?
    }
    private static let key="routing.ask.decisions.v1"
    @Published var settings=false
    @Published var journalVisible=false
    @Published var blockedOnly=false
    @Published private(set) var journal=[FirewallEvent]()
    @Published private(set) var blocks=[FirewallEvent]()
    @Published private(set) var storageError=false
    private let history=FirewallHistory()
    private func restoreBlocks() {
        do {
            blocks=try history.load().compactMap { row in
                guard let reason=FirewallEvent.Reason(rawValue:row.reason) else { return nil }
                let target=AskTarget(path:row.name,host:row.host,port:row.port,datagram:row.network=="TCP" ? nil : row.network)
                let request=AskRequest(id:UUID().uuidString,target:target,pid:row.pid)
                return FirewallEvent(time:row.time,request:request,allow:false,silent:row.silent,tun:row.tun,reason:reason)
            }
            journal=blocks
        } catch { storageError=true }
    }
    func clearJournal() {
        do { try history.clear(); storageError=false; journal=[]; blocks=[] }
        catch { storageError=true }
    }
    private func record(_ request:AskRequest,_ allow:Bool,_ reason:FirewallEvent.Reason) {
        journal.insert(.init(request:request,allow:allow,silent:silent,tun:transparent,reason:reason),at:0)
        if !allow {
            blocks.insert(journal[0],at:0)
            if blocks.count>128 { blocks.removeLast() }
            if !storageError {
                do {
                    try history.save(blocks.map { item in
                        let t=item.request.target
                        return FirewallHistory.Block(time:item.time,name:t.name,host:t.host,network:t.network,
                            reason:item.reason.rawValue,port:t.port,pid:item.request.pid,silent:item.silent,tun:item.tun)
                    })
                } catch { storageError=true }
            }
        }
        if journal.count>128 { journal.removeLast(journal.count-128) }
    }
    @Published var silent=UserDefaults.standard.bool(forKey:"routing.ask.silent") {
        didSet { UserDefaults.standard.set(silent,forKey:"routing.ask.silent") }
    }
    @Published private(set) var ready=false
    @Published private(set) var starting=false
    @Published private(set) var failed=false
    @Published private(set) var waiting=[AskRequest]()
    @Published var saved:[AskRule] = [] {
        didSet { UserDefaults.standard.set(try? JSONEncoder().encode(saved),forKey:Self.key) }
    }
    @Published private(set) var transparent=false
    private var prepared:((String)->Void)?
    private var checking=Set<String>()
    private var worker:Process?
    private var input:FileHandle?
    @Published private(set) var temporary=[SessionDecision]()
    func clearTemporary() {
        temporary=[]
        if transparent { try? input?.write(contentsOf:Data("{\"denies\":[]}\n".utf8)) }
    }
    private var resumed=false
    private var termination:NSObjectProtocol?
    private struct Reply:Encodable {
        let id:String
        let allow:Bool
        let denies:[SessionDecision]
    }
    private var panel:NSPanel?
    init() {
        restoreBlocks()
        if let raw=UserDefaults.standard.data(forKey:Self.key),
           let rules=try? JSONDecoder().decode([AskRule].self,from:raw) { saved=rules }
        termination=NotificationCenter.default.addObserver(forName:NSApplication.willTerminateNotification,object:nil,queue:.main) { [weak self] _ in
            MainActor.assumeIsolated { self?.stop() }
        }
        if CommandLine.arguments.dropFirst().first=="--resume-ask" {
            resumed=true
            transparent=true
            starting=true
            input=FileHandle.standardOutput
            _ = fcntl(STDOUT_FILENO,F_SETNOSIGPIPE,1)
            observe(FileHandle.standardInput,nil)
        }
    }
    deinit { if let termination { NotificationCenter.default.removeObserver(termination) } }
    func launchTUN(_ model:ControlModel) {
        let action=model.requestGuard ? "guard" : "full"
        let rules=model.applicationRules
        let paths=rules.filter { $0.value=="ASK" }.map(\.key)
        if paths.isEmpty { model.command("tun",action); return }
        guard !resumed,!starting,worker==nil else { model.status="Stop manual ASK first"; return }
        start(guarded:action=="guard") { [weak self,weak model] bridge in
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
    func start(guarded:Bool=false,prepare:((String)->Void)?=nil) {
        guard !resumed,worker==nil,let script=Bundle.main.path(forResource:"first_request",ofType:"py") else { return }
        let task=Process(),commands=Pipe(),events=Pipe()
        task.executableURL=URL(fileURLWithPath:"/usr/bin/python3")
        transparent=prepare != nil
        prepared=prepare
        task.arguments=["-I","-B",script]+(transparent ? ["--transparent"] : [])+(guarded ? ["--guarded"] : [])
        task.standardInput=commands
        task.standardOutput=events
        task.standardError=FileHandle.nullDevice
        failed=false
        starting=true
        worker=task
        input=commands.fileHandleForWriting
        _ = fcntl(commands.fileHandleForWriting.fileDescriptor,F_SETNOSIGPIPE,1)
        do { try task.run() } catch { stop(); failed=true; return }
        observe(events.fileHandleForReading,task)
    }
    private func observe(_ source:FileHandle,_ task:Process?) {
        DispatchQueue.global(qos:.utility).async { [weak self] in
            var buffer=Data()
            while true {
                let chunk=source.availableData
                if chunk.isEmpty { break }
                buffer.append(chunk)
                while let end=buffer.firstIndex(of:10) {
                    let line=Data(buffer[..<end])
                    buffer.removeSubrange(...end)
                    DispatchQueue.main.async { [weak self] in
                        guard let self,self.worker===task,task != nil || self.resumed else { return }
                        self.receive(line)
                    }
                }
            }
            DispatchQueue.main.async { [weak self] in
                guard let self,self.worker===task,task != nil || self.resumed else { return }
                self.stop()
                self.failed=true
            }
        }
    }
    func stop() {
        if transparent { try? input?.write(contentsOf:Data("{\"stop\":true}\n".utf8)) }
        resumed=false
        if let task=worker,task.isRunning { task.terminate() }
        worker=nil
        prepared=nil
        transparent=false
        if input !== FileHandle.standardOutput { try? input?.close() }
        input=nil
        ready=false
        starting=false
        checking.removeAll()
        temporary=[]
        waiting=[]
        panel?.orderOut(nil)
        panel=nil
    }
    private func send(_ id:String,_ allow:Bool) {
        do {
            var bytes=try JSONEncoder().encode(Reply(id:id,allow:allow,denies:temporary.filter { !$0.allow }))
            bytes.append(10)
            try input?.write(contentsOf:bytes)
        } catch { stop(); failed=true }
    }
    private func receive(_ line:Data) {
        guard let msg=try? JSONDecoder().decode(Message.self,from:line) else { return }
        if msg.event=="offline" {
            ready=false
            starting=true
            checking.removeAll()
            for item in waiting { record(item,false,.interrupted) }
            waiting=[]
            temporary.removeAll { $0.allow }
            present()
            return
        }
        if msg.event=="recover",resumed,starting,let denies=msg.denies {
            temporary=denies.filter { !$0.allow }
            do { try input?.write(contentsOf:Data("resume\n".utf8)) }
            catch { stop(); failed=true }
            return
        }
        if msg.event=="ready",let callback=prepared,let port=msg.port,let pin=msg.pin {
            prepared=nil
            callback("\(port):\(pin)")
            return
        }
        if msg.event==(transparent ? "armed" : "ready") { ready=true; starting=false; return }
        guard let id=msg.id else { return }
        if msg.event=="closed" {
            checking.remove(id)
            let first=waiting.first?.id==id
            if let item=waiting.first(where:{$0.id==id}) { record(item,false,.expired) }
            waiting.removeAll{$0.id==id}
            if first { present() }
            return
        }
        guard ["ask","blocked"].contains(msg.event),let path=msg.path,let host=msg.host,let port=msg.port,let pid=msg.pid else { return }
        let net=msg.network ?? "TCP"
        guard ["TCP","UDP","QUIC"].contains(net) else { send(id,false); return }
        let target=AskTarget(path:path,host:host,port:port,datagram:net=="TCP" ? nil : net)
        let request=AskRequest(id:id,target:target,pid:pid)
        if msg.event=="blocked" { record(request,false,.capacity); return }
        checking.insert(id)
        Task { [weak self] in
            let identity=await Task.detached(priority:.userInitiated) {
                FirewallIdentity.read(pid:pid,path:path)
            }.value
            guard let self,self.checking.remove(id) != nil else { return }
            if pid>0 && identity==nil { self.record(request,false,.identity); self.send(id,false); return }
            var item=request
            item.identity=identity
            if let answer=AskPolicy.resolve(target,pin:identity?.pin,saved:self.saved,temporary:self.temporary,silent:self.silent) {
                self.record(item,answer,answer ? (self.silent ? .automatic : .matched) : .blocked)
                self.send(id,answer)
                return
            }
            self.waiting.append(item)
            if self.waiting.count==1 { self.present() }
        }
    }
    func decide(_ request:AskRequest,allow:Bool,duration:AskDuration,scope:AskScope) {
        guard waiting.first?.id==request.id,checking.insert(request.id).inserted else { return }
        Task { [weak self] in
            let current=await Task.detached(priority:.userInitiated) {
                FirewallIdentity.read(pid:request.pid,path:request.target.path)
            }.value
            guard let self,self.checking.remove(request.id) != nil,self.waiting.first?.id==request.id else { return }
            guard current==request.identity,Date().timeIntervalSince(request.date)<25 else {
                self.record(request,false,current==request.identity ? .expired : .identity)
                self.waiting.removeFirst()
                self.send(request.id,false)
                self.present()
                return
            }
            self.finish(request,allow:allow,duration:allow && current?.pin==nil ? .once : duration,scope:scope)
        }
    }
    private func finish(_ request:AskRequest,allow:Bool,duration:AskDuration,scope:AskScope) {
        if duration == .session {
            temporary.removeAll { $0.scope==scope && scope.matches($0.target,request.target) }
            temporary.append(SessionDecision(target:request.target,scope:scope,allow:allow,pin:request.identity?.pin))
        }
        if duration == .always {
            saved.removeAll{$0.target==request.target}
            saved.append(AskRule(target:request.target,allow:allow,pin:request.identity?.pin))
        }
        record(request,allow,.manual)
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

struct LiveAskCard:View {
    @StateObject private var state=LiveAskCardState()
    @ObservedObject var gate:FirstRequest
    let request:AskRequest
    @AppStorage("ui.language") private var language="en"
    private var ru:Bool { language=="ru" }
    private var target:AskTarget { request.target }
    private var processIcon:NSImage {
        var url=URL(fileURLWithPath:target.path)
        while url.pathComponents.count>1 {
            if url.pathExtension=="app" { return NSWorkspace.shared.icon(forFile:url.path) }
            url.deleteLastPathComponent()
        }
        return NSWorkspace.shared.icon(forFile:target.path)
    }
    private func answer(_ allow:Bool) {
        gate.decide(request,allow:allow,duration:state.duration,scope:state.duration == .session ? state.scope : .exact)
    }
    var body:some View {
        VStack(alignment:.leading,spacing:13) {
            HStack {
                Image(nsImage:processIcon).resizable().frame(width:42,height:42)
                VStack(alignment:.leading,spacing:4) {
                    Text(verbatim:target.name).font(.title2.bold()).lineLimit(1)
                    Text(verbatim:target.network+" → "+target.address).font(.body.monospaced().bold()).foregroundStyle(NexusTheme.accent)
                        .lineLimit(2).truncationMode(.middle).help(target.address)
                }
                Spacer()
                TimelineView(.periodic(from:.now,by:1)) { tick in
                    Text(verbatim:"ASK · "+String(max(0,25-Int(tick.date.timeIntervalSince(request.date))))+(ru ? " с":" s"))
                        .font(.headline.monospaced()).foregroundStyle(NexusTheme.warning)
                }
            }
            VStack(alignment:.leading,spacing:7) {
                Text(verbatim:request.pid>0 ? "PID "+String(request.pid) : "Full TUN")
                Text(verbatim:target.path).font(.caption.monospaced()).lineLimit(2).truncationMode(.middle).help(target.path)
                if let identity=request.identity {
                    if gate.transparent {
                        Text(ru ? "PID по сокету и пути · Full TUN" : "PID by socket and path · Full TUN").font(.caption).foregroundStyle(NexusTheme.muted)
                    }
                    Text(verbatim:identity.source.summary).foregroundStyle(identity.source.pin==nil ? NexusTheme.warning : NexusTheme.signal)
                    if let parent=identity.parent {
                        Text(verbatim:(ru ? "Родитель" : "Parent")+" · "+String(parent.pid)+" · "+parent.path)
                            .lineLimit(1).truncationMode(.middle).help(parent.path)
                        Text(verbatim:parent.summary).foregroundStyle(NexusTheme.muted)
                    }
                }
                if request.identity?.pin==nil {
                    Label(ru ? "Нет подтверждённой пары подписей. Разрешить можно только один раз." : "Signature pair unavailable. Allow once only.",systemImage:"exclamationmark.triangle")
                        .foregroundStyle(NexusTheme.warning).font(.callout)
                }
            }.frame(maxWidth:.infinity,alignment:.leading).padding(12).nexusPanel()
            Picker(ru ? "Срок" : "Duration",selection:$state.duration) {
                Text(ru ? "Один раз" : "Once").tag(AskDuration.once)
                Text(ru ? "До остановки ASK" : "Until ASK stops").tag(AskDuration.session)
                Text(ru ? "Постоянно" : "Always").tag(AskDuration.always)
            }.pickerStyle(.segmented).onChange(of:state.duration) { state.scope = .exact }
            Picker(ru ? "Область" : "Scope",selection:$state.scope) {
                ForEach(AskScope.allCases,id:\.self) { item in
                    Text(verbatim:item.label(target,ru:ru)).lineLimit(1).truncationMode(.middle)
                        .tag(item).disabled(state.duration != .session && item != .exact)
                }
            }.pickerStyle(.radioGroup).disabled(state.duration != .session)
            Text(ru ? "Без ответа запрос блокируется. Разрешённый трафик проходит через правила Xray." : "No reply blocks the request. Allowed traffic follows Xray rules.")
                .foregroundStyle(NexusTheme.muted).font(.caption).fixedSize(horizontal:false,vertical:true)
            HStack {
                Button(role:.destructive) { answer(false) } label: { Label(ru ? "Запретить" : "Deny",systemImage:"nosign") }
                Spacer()
                Text(verbatim:"1 / "+String(gate.waiting.count)).font(NexusTheme.metric)
                Spacer()
                Button { answer(true) } label: { Label(request.identity?.pin==nil ? (ru ? "Разрешить один раз":"Allow once") : (ru ? "Разрешить":"Allow"),systemImage:"checkmark.shield") }.buttonStyle(CyberButton(kind:.primary))
            }.buttonStyle(CyberButton())
        }.padding(22).frame(width:540).background(NexusTheme.canvas)
        .overlay(RoundedRectangle(cornerRadius:12).strokeBorder(NexusTheme.warning.opacity(0.7)).allowsHitTesting(false))
        .foregroundStyle(NexusTheme.ink).tint(NexusTheme.accent).preferredColorScheme(.dark)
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
                Button { gate.journalVisible=true } label: {
                    Label(InterfaceLanguage.code=="ru" ? "Журнал":"Journal",systemImage:"list.bullet.rectangle")
                }
                Button("Close"){ gate.settings=false }.keyboardShortcut(.cancelAction)
            }
            let ru=InterfaceLanguage.code=="ru"
            Picker(ru ? "Новые подключения":"New connections",selection:$gate.silent) {
                Text(ru ? "Спрашивать":"Ask").tag(false)
                Text(ru ? "Тихий режим":"Silent").tag(true)
            }.pickerStyle(.segmented)
            Text(gate.silent
                 ? (ru ? "Без запрета трафик передаётся правилам Xray даже без подтверждения подписей. Новые разрешения не сохраняются." : "Unless denied, traffic follows Xray rules even without verified signatures. No new grants are saved.")
                 : (ru ? "Новые запросы без подходящего правила ждут ответа до 25 секунд." : "New requests without a matching rule wait up to 25 seconds."))
                .font(.callout).foregroundStyle(gate.silent ? NexusTheme.warning : NexusTheme.muted)
                .fixedSize(horizontal:false,vertical:true)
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
            Text("Manual TCP mode requires Xray and this SOCKS5 proxy. For transparent TCP, UDP and QUIC, select ASK in Application rules and start Full TUN.")
            }
            Text("Keep GOST2GO open. Stopping ASK disconnects its clients.").foregroundStyle(.orange)
            if gate.failed { Text("ASK stopped. Check the listener or restart Full TUN.").foregroundStyle(.orange) }
            if !gate.waiting.isEmpty { Button("ASK · LIVE"){ gate.present() } }
            if !gate.temporary.isEmpty {
                Button(InterfaceLanguage.code=="ru" ? "Сбросить временные решения ASK" : "Clear temporary ASK decisions") { gate.clearTemporary() }
            }
            Text("Saved rules").font(.headline)
            ScrollView {
                LazyVStack {
                    ForEach(gate.saved,id:\.target) { rule in
                        HStack {
                            VStack(alignment:.leading) {
                                Text(verbatim:rule.target.name).help(rule.target.path)
                                Text(verbatim:rule.target.network+" · "+rule.target.address).font(NexusTheme.metric).textSelection(.enabled)
                            }
                            Spacer()
                            Text(rule.allow && rule.pin==nil ? (InterfaceLanguage.code=="ru" ? "Нужно подтверждение":"Confirm again") : uiText(rule.allow ? "Allow" : "Block")).foregroundStyle(rule.allow ? NexusTheme.signal : NexusTheme.warning)
                            Button("Remove"){ gate.saved.removeAll{$0.target==rule.target} }
                        }.padding(8).nexusPanel()
                    }
                }
            }.frame(height:175)
        }.padding(20).frame(width:540).background(NexusTheme.canvas).foregroundStyle(NexusTheme.ink).buttonStyle(CyberButton()).preferredColorScheme(.dark)
        .sheet(isPresented:$gate.journalVisible) { FirewallJournal(gate:gate) }
    }
}

private final class LiveAskCardState:ObservableObject {
    @Published var duration=AskDuration.once
    @Published var scope=AskScope.exact
}
