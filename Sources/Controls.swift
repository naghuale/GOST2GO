import Foundation
import SwiftUI
import AppKit
import UniformTypeIdentifiers

struct EngineState: Decodable {
    var entry: String? = nil
    var chainExit: String? = nil
    var versions: [String] = []
    var pin = ""
    var previous = ""
    var active = false
}
private struct EngineSnapshot: Decodable {
    let cores: [String:EngineState]
    let host: String
    let interfaces: [String]
}
struct ImportPreview: Decodable, Identifiable {
    let host, kind, transport: String
    let hasCredentials: Bool
    let port: Int
    var id: String { host }
}

final class ControlModel: ObservableObject {
    let multi = MultiSession()
    @Published var bridges = [String:MultiSession]()
    func displayName(_ name:String) -> String {
        guard let node = bridges[name]?.node else { return name }
        return (node.title ?? "Multi") + " · " + node.host + " #" + (name.split(separator:"~").last.map(String.init) ?? "")
    }
    @Published var openDesktop=false
    @Published var preview: ImportPreview?
    private var reviewToken: UUID?

    @MainActor func pasteProfile(from board: NSPasteboard) {
        do { reviewProfile(try ProfileClipboard.read(from: board)) }
        catch { status = error.localizedDescription }
    }

    private var reviewedInput = ""

    func exportProfile(_ item: ProfileDetails, protected: Bool) async -> ProfileShare? {
        guard let script = Bundle.main.path(forResource: "share_profile", ofType: "py") else { return nil }
        return await Task.detached(priority: .userInitiated) { [self] () -> ProfileShare? in
            guard let raw = try? ProfileVault(home: home).exportData(item.id, protected: protected),
                  let input = String(data: raw, encoding: .utf8),
                  let output = try? invoke("/usr/bin/python3", ["-I", "-B", script], input: input),
                  let data = try? JSONDecoder().decode(ProfileShare.self, from: Data(output.utf8)),
                  data.host.lowercased() == item.host.lowercased() else { return nil }
            return data
        }.value
    }

    @MainActor func openProfileImage() {
        guard !busy, preview == nil else { return }
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.png, .jpeg, .tiff, .json, .plainText]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.prompt = uiText("Import")
        if panel.runModal() == .OK, let url = panel.url { reviewProfile(.file(url)) }
    }

    func reviewProfile(_ text: String) { reviewProfile(.text(text)) }

    private func reviewProfile(_ source: ProfileClipboard.Input) {
        guard !busy, preview == nil else { return }
        guard let script = Bundle.main.path(forResource: "profile", ofType: "py") else {
            status = "Profile reader unavailable"
            return
        }
        let token = UUID()
        reviewToken = token
        busy = true
        status = "Reading profile…"
        DispatchQueue.global(qos: .userInitiated).async {
            let outcome: Result<(String, ImportPreview), ProfileClipboard.Failure>
            do {
                let input = try source.resolve()
                let output = try self.invoke("/usr/bin/python3", ["-I", "-B", script], input: input)
                let item = try JSONDecoder().decode(ImportPreview.self, from: Data(output.utf8))
                outcome = .success((input, item))
            } catch let error as ProfileClipboard.Failure {
                outcome = .failure(error)
            } catch { outcome = .failure(.format) }
            DispatchQueue.main.async {
                guard self.reviewToken == token else { return }
                self.reviewToken = nil
                self.busy = false
                switch outcome {
                case let .success((input, item)):
                    self.status = "Review before saving"
                    self.reviewedInput = input
                    self.preview = item
                case .failure(let reason):
                    self.status = reason.localizedDescription
                    self.reviewedInput = ""
                }
            }
        }
    }

    func dismissImport() {
        reviewedInput = ""
        preview = nil
    }

    func saveReviewedProfile(activate: Bool, replace:Bool=false, copy:Bool=false) {
        guard preview != nil, !reviewedInput.isEmpty else { return }
        let input = reviewedInput
        dismissImport()
        link = ""
        command("xray", copy ? "copy-import" : (activate ? (replace ? "replace-profile" : "profile") : "create-profile"), edit: input)
    }

    let systemProxy = SystemProxyModel()
    init() { systemProxy.station = station }
    @Published var connection = ConnectionManager()
    @Published var engines = [String:EngineState]()
    let station = StationState()
    @Published var ruleRequest: StationDestination?
    @Published var stationProgress = "Refreshing…"
    @Published var recovery = Recovery()
    @Published var smartProgress = ""
    @Published var smartRevision = 0
    var nextSmart = ContinuousClock.now
    @Published var fallback: FallbackPlan? {
        didSet {
            if oldValue?.id != fallback?.id {
                smartPolicy=SmartPolicy()
                smartDecision=nil
                nextSmart = .now
                smartProgress = ""
            }
        }
    }
    @Published var autoReconnect = UserDefaults.standard.bool(forKey:"xray.autoReconnect") {
        didSet {
            UserDefaults.standard.set(autoReconnect,forKey:"xray.autoReconnect")
            recovery.arm(autoReconnect && engines["xray"]?.active == true)
        }
    }
    @Published var busy = false
    @Published var status = "Loading…"
    @Published var appDraft:AppRuleDraft?
    @Published var applicationRules = UserDefaults.standard.dictionary(forKey:"routing.applicationRules") as? [String:String] ?? [:] {
        didSet { UserDefaults.standard.set(applicationRules,forKey:"routing.applicationRules") }
    }
    @Published var fullTun = false
    @Published var requestGuard = false
    @Published var guardPending = false
    @Published var confirmRecovery = false
    @Published var confirmFull = false
    @Published var tun = false
    @Published var archives = [String:String]()
    @Published var profiles=[String]()
    @Published var protectedProfiles = Set<String>()
    @Published var activeHost="" {
        didSet {
            if oldValue != activeHost && (fallback?.smart == true || smartDecision != nil) {
                smartPolicy.changed()
            }
        }
    }
    var smartPolicy=SmartPolicy()
    @Published var smartDecision:SmartDecision?
    @Published var link = ""
    @Published var free=[String]()
    @Published var existing=[String]()
    @Published var tunName="auto"
    @Published var proposedAddress = ""
    @MainActor func suggestAddress() async {
        guard !tun, let path=Bundle.main.path(forResource:"tun",ofType:"py") else { return }
        proposedAddress = ""
        let value = await Task.detached(priority:.utility) { [self] in
            try? invoke("/usr/bin/python3",["-I","-B",path,"suggest"])
        }.value
        if !Task.isCancelled && !tun { proposedAddress = value ?? "—" }
    }
    @Published var other=""
    @Published var appName=""
    @Published var inverse=false
    @Published var target = ""
    let home = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/GOST2GO")
    func invoke(_ path:String, _ args:[String], input:String?=nil) throws -> String {
        let p=Process(), pipe=Pipe()
        p.executableURL=URL(fileURLWithPath:path)
        p.arguments=args
        p.standardOutput=pipe
        p.standardError=pipe
        let stream=Pipe()
        if input != nil {p.standardInput=stream}
        try p.run()
        if let text=input {
            try stream.fileHandleForWriting.write(contentsOf:Data(text.utf8))
            try stream.fileHandleForWriting.close()
        }
        let msg=String(decoding:pipe.fileHandleForReading.readDataToEndOfFile(),as:UTF8.self).trimmingCharacters(in:.whitespacesAndNewlines)
        p.waitUntilExit()
        if p.terminationStatus != 0 { throw NSError(domain:"GOST2GO",code:Int(p.terminationStatus),userInfo:[NSLocalizedDescriptionKey:msg.isEmpty ? "Operation failed" : msg]) }
        return msg
    }
    @Published var configProfiles: [String] = []
    @Published var activeConfig = "—"
    @Published var configRevision = 0
    func refreshConfigs() {
        let folder = home.appendingPathComponent("config-profiles")
        let files = (try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)) ?? []
        configProfiles = files.filter { $0.pathExtension == "conf" }.map { $0.deletingPathExtension().lastPathComponent }.sorted()
        let rules = home.appendingPathComponent("routing.conf")
        guard FileManager.default.fileExists(atPath: rules.path) else { activeConfig = "Default"; return }
        guard let current = try? Data(contentsOf: rules) else { activeConfig = "Unreadable"; return }
        let matches = configProfiles.filter { name in
            return (try? Data(contentsOf: folder.appendingPathComponent(name + ".conf"))) == current
        }
        activeConfig = matches.count == 1 ? matches[0] : matches.isEmpty ? "Custom" : "Matching presets"
    }
    func configAction(_ action: String, name: String, draft: String = "") {
        guard !busy, engines["xray"]?.active == false, !tun,
              let script = Bundle.main.path(forResource: "configui", ofType: "py") else { return }
        stationProgress = "Applying preset…"
        busy = true
        DispatchQueue.global(qos: .userInitiated).async {
            let result: String
            do { result = try self.invoke("/usr/bin/python3", ["-I", script, action, name], input: draft) }
            catch { result = error.localizedDescription }
            DispatchQueue.main.async {
                self.status = result; self.refreshConfigs(); self.busy = false
                if action == "preset-activate", result == "Preset applied for next start" { self.configRevision += 1 }
                if action == "preset-activate" {
                    let ok = result == "Preset applied for next start"
                    self.station.post(.rules, ok ? "Preset saved for next start" : "Preset failed", failed: !ok, detail: ok ? "" : result)
                }
            }
        }
    }
    func command(_ key:String="",_ action:String="",_ version:String="", edit:String?=nil, automatic:Bool=false, planID:UUID?=nil, acceptBridge:((String?)->Void)?=nil) {
        guard !busy,let script=Bundle.main.path(forResource:"engine",ofType:"py"),let helper=Bundle.main.url(forResource:"tun",withExtension:"py") else {return}
        guard !systemProxy.checking else { status = "Checking proxy listeners"; return }
        let fullRequest=key=="tun" && ["full","guard","preflight"].contains(action)
        let asks=fullRequest && applicationRules.values.contains("ASK")
        if asks && action != "preflight" && acceptBridge == nil { status="Start Transparent ASK first"; return }
        var policy=""
        if fullRequest {
            if (action=="guard" || (action=="preflight" && requestGuard)) && applicationRules.values.contains("DIRECT") {
                status="Remove DIRECT rules before enabling Kill Switch"; return
            }
            guard let raw=try? JSONEncoder().encode(applicationRules),raw.count<=24576 else {
                status="Application rules too large"; return
            }
            policy=String(decoding:raw,as:UTF8.self)
            systemProxy.refresh()
            guard !tun, !systemProxy.hasJournal else { status = "Stop TUN and restore System Proxy first"; return }
        }
        if let planID {
            guard let plan = fallback, plan.id == planID, plan.hosts.contains(version),
                  plan.guarded == tun, action == (tun ? "guard-switch" : "switch-profile") else { return }
        } else if action == "guard-switch" { return }
        if key == "tun" && !["preflight","inspect"].contains(action) && !(action == "guard" && fallback?.guarded == true) {
            fallback = nil
        }
        if automatic {
            guard autoReconnect, key == "xray", action == "start", !tun, recovery.wanted else { return }
        } else if key == "xray" && ["stop","choose","chain","pin","rollback","switch-profile","start","restart"].contains(action) {
            if planID == nil { fallback = nil }
            recovery.arm(false)
        }
        if key == "vault" {
            guard ["protect", "restore"].contains(action), !tun,
                  engines["xray"]?.active == false, profiles.contains(version),
                  version.caseInsensitiveCompare(activeHost) != .orderedSame else {
                status = "Stop Xray and TUN and select an inactive profile"; return
            }
        }
        let section: StationSection = action == "chain" ? .chain : action == "choose" ? .profile : .xray
        let progress = ["start":"Connecting…", "restart":"Reconnecting…", "stop":"Stopping…", "choose":"Selecting profile…", "chain":"Updating chain…"]
        stationProgress = progress[action] ?? "Refreshing…"
        let restored: Bool
        if ProxyRecord.requiresRestore(key, action) {
            systemProxy.refresh()
            restored = systemProxy.hasJournal
            if restored {
                systemProxy.change(false, active: true)
                guard !systemProxy.hasJournal else {
                    status = systemProxy.message
                    station.post(section, "Proxy recovery blocked", failed: true, detail: status)
                    return
                }
            }
        } else { restored = false }
        let secret=edit ?? (action=="profile" ? link : nil)
        if action=="profile" {link=""}
        let reserve = (action == "guard" || action == "preflight") && fallback?.guarded == true ? fallback?.backup : nil
        let iface=asks ? version : tunName, alternate=fullRequest ? policy : other, process=appName, direction=inverse ? "1":"0"
        let address=target, pin=engines["sing-box"]?.pin ?? ""
        if key=="xray" { connection.begin(automatic ? "restart" : action) }
        busy=true
        status="Working…"
        DispatchQueue.global(qos:.userInitiated).async { [self] in
            var gate:Process?
            var sessionKey:String?
            var failed = false
            var msg="Status refreshed"
            var overview: EngineSnapshot?
            do {
                if key == "vault" {
                    try ProfileVault(home: home).transfer(version, restore: action == "restore")
                    msg = action == "restore" ? "JSON restored · Keychain backup retained" : "Saved profile moved to Keychain"
                } else if key=="tun" {
                    let source="DNS_APP_PID=\(ProcessInfo.processInfo.processIdentifier)\n"+(try String(contentsOf:helper,encoding:.utf8))
                    let apple="""
                    on run argv
                        set cmd to "/usr/bin/python3 -I -c"
                        repeat with a in argv
                            set cmd to cmd & " " & quoted form of (contents of a)
                        end repeat
                        do shell script cmd with administrator privileges
                    end run
                    """
                    var destination = address, owner = process, parameter = direction
                    if ["full","guard","preflight"].contains(action) {
                        let check = helper.deletingLastPathComponent().appendingPathComponent("full_tun.py")
                        let parts = try invoke("/usr/bin/python3",["-I",check.path,pin,reserve == nil ? action : "guard",iface] + (reserve.map { [$0] } ?? []),input:alternate).split(separator:" ")
                        guard parts.count == 3 else { throw CocoaError(.fileReadCorruptFile) }
                        destination = String(parts[0])
                        owner = String(parts[1])
                        if action == "guard" { parameter = String(parts[2]) }
                    }
                    if action == "preflight" {
                        msg = "Local checks passed · routes unchanged"
                    } else {
                        var args=["-e",apple,source,action,pin,home.appendingPathComponent("sing-box/"+pin+"/sing-box").path,destination,iface,alternate,owner,parameter]
                        if action=="guard", reserve != nil {
                            let child=Process(), pipe=Pipe()
                            child.executableURL=URL(fileURLWithPath:"/usr/bin/python3")
                            child.arguments=["-I",helper.deletingLastPathComponent().appendingPathComponent("udp_gate.py").path]
                            child.standardOutput=pipe
                            try child.run()
                            gate=child
                            let data=pipe.fileHandleForReading.availableData
                            guard let port=UInt16(String(decoding:data,as:UTF8.self).trimmingCharacters(in:.whitespacesAndNewlines)), port>=1024, child.isRunning else { throw CocoaError(.fileReadCorruptFile) }
                            args.append(String(port))
                        }
                        msg=try invoke("/usr/bin/osascript",args)
                        if asks {
                            let fields=msg.split(whereSeparator: { $0.isWhitespace })
                            if fields.count>=2,fields[fields.count-2]=="ASK",let last=fields.last,
                               last.count==64,last.allSatisfy({$0.isHexDigit}) {
                                sessionKey=String(last)
                                msg="Full TUN · Transparent ASK"
                            } else { failed=true; msg="ASK unavailable · stop Full TUN" }
                        }
                    }
                } else if !key.isEmpty {
                    msg=try invoke("/usr/bin/python3",["-I",script,key,automatic ? "recover" : action,version],input:secret)
                    if msg.isEmpty {msg=key+" · done"}
                }
            } catch {failed=true; msg=asks && action != "preflight" ? "Transparent ASK startup failed" : error.localizedDescription}
            if let acceptBridge {
                let key=sessionKey
                DispatchQueue.main.async { acceptBridge(key) }
            }
            do {
                let data=try invoke("/usr/bin/python3",["-I",script,"xray","snapshot",""])
                overview=try JSONDecoder().decode(EngineSnapshot.self,from:Data(data.utf8))
            } catch {failed=true; msg=error.localizedDescription}
            if restored { msg += " · Previous macOS proxy settings restored. Enable System Proxy again if needed." }
            let pending = FileManager.default.fileExists(atPath:"/private/var/run/local.gost2go.guard")
            let loaded=(try? invoke("/bin/launchctl",["print","system/local.gost2go.utun"])) != nil
            if !pending, let gate, gate.isRunning { gate.terminate() }
            let files=(try? FileManager.default.contentsOfDirectory(atPath:home.appendingPathComponent("profiles").path)) ?? []
            let protected = Set(files.filter { $0.hasSuffix(".vault") }.map { String($0.dropLast(6)) })
            let names = protected.union(files.filter { $0.hasSuffix(".json") }.map { String($0.dropLast(5)) }).sorted()
            let saved = names.compactMap { name -> (String,MultiSession.Node)? in
                guard name.hasPrefix("127.0.0.1~"), !protected.contains(name),
                      let info = ProfileDetails.load(home:home,host:name),
                      let kind = MultiSession.Node.labels.first(where: { $0.value == info.kind })?.key else { return nil }
                return (name,MultiSession.Node(kind:kind,host:info.host,port:info.port))
            }
            let folder = home.appendingPathComponent("profile-archive")
            let entries = (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []
            var versions = [String:String]()
            for id in entries where id.range(of: "^[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$", options: .regularExpression) != nil {
                let item = folder.appendingPathComponent(id)
                guard (try? item.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == false,
                      let file = (try? FileManager.default.contentsOfDirectory(atPath: item.path))?.first(where: { $0.hasSuffix(".json") }) else { continue }
                versions[id] = String(file.dropLast(5))
            }
            for id in entries where id.range(of: "^[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$", options: .regularExpression) != nil {
                let item = folder.appendingPathComponent(id)
                guard (try? item.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == false,
                      let file = (try? FileManager.default.contentsOfDirectory(atPath: item.path))?.first(where: { $0.hasSuffix(".json") }) else { continue }
                versions[id] = String(file.dropLast(5))
            }
            let archived = versions
            let host=overview?.host ?? ""
            let interfaces=overview?.interfaces ?? []
            let unused=(0..<256).map{"utun"+String($0)}.filter{n in !interfaces.contains(where:{$0.hasPrefix(n+":")})}
            let snapshot=overview?.cores ?? [:], message=msg, commandFailed=failed
            if key == "xray" && progress[action] != nil {
                let success = ["start":"Xray started","stop":"Xray stopped","restart":"Xray restarted",
                               "choose":"Profile selected","chain":version.isEmpty ? "Chain disabled" : "Chain saved for next start"]
                let errors = ["start":"Xray start failed","restart":"Xray restart failed","stop":"Xray stop failed",
                              "choose":"Profile selection failed","chain":"Chain update failed"]
                let summary = commandFailed ? (errors[action] ?? "Operation failed") : (success[action] ?? "Done")
                DispatchQueue.main.async {
                    self.station.post(section, summary + (restored ? " · macOS proxy restored" : ""),
                                      failed: commandFailed, detail: commandFailed ? message : "")
                }
            } else if key.isEmpty && action == "refresh" && !commandFailed {
                let running = snapshot["xray"]?.active
                DispatchQueue.main.async {
                    self.station.post(.xray, running.map { $0 ? "Xray running" : "Xray stopped" } ?? "Xray status unavailable", failed: running == nil)
                }
            } else if key.isEmpty && commandFailed {
                DispatchQueue.main.async { self.station.post(.xray, "Refresh failed", failed: true, detail: message) }
            }
            DispatchQueue.main.async {
                if !automatic && self.autoReconnect && snapshot["xray"]?.active == true &&
                    ((self.engines["xray"] == nil && key.isEmpty) ||
                     (key == "xray" && ["start","restart","switch-profile","pin","rollback"].contains(action) && !commandFailed)) {
                    self.recovery.arm(true)
                }
                self.connection.finish(active:snapshot["xray"]?.active, failed:commandFailed, refresh:key.isEmpty)
                self.free=Array(unused.prefix(12));self.existing=interfaces; self.protectedProfiles=protected; self.profiles=names; self.archives=archived; self.activeHost=host;self.engines=snapshot; self.status=message; self.tun=loaded || pending
                let previous = self.bridges
                var next = [String:MultiSession]()
                for (id,node) in saved {
                    if let prior = previous[id], prior.node == node { next[id] = prior }
                    else { next[id] = MultiSession(id:id,node:node) }
                }
                for (id,prior) in previous where next[id] !== prior { prior.stop() }
                self.bridges = next
                self.guardPending=pending
                if let planID, self.fallback?.id == planID, commandFailed || host != version {
                    self.fallback = nil
                }
                if let plan = self.fallback, plan.guarded && (loaded || pending) && !(loaded && pending) {
                    self.fallback = nil
                }
                if pending { self.fullTun=true }
                 self.busy=false; self.refreshConfigs()}
        }
    }
}
struct EngineCard: View {
    @ObservedObject var model:ControlModel
    let key:String
    @StateObject private var form=VersionForm()
    @AppStorage private var expanded: Bool
    init(model: ControlModel, key: String) {
        self.model = model
        self.key = key
        self._expanded = AppStorage(wrappedValue: false, "ui.core." + key + ".expanded")
    }
    final class VersionForm:ObservableObject {
        @Published var text=""
    }
    var body: some View {
        let state=model.engines[key] ?? EngineState()
        VStack(alignment:.leading,spacing:10) {
                HStack {
                    SignalDial(icon: key == "xray" ? "waveform.path.ecg" : "network", active: state.active)
                    VStack(alignment: .leading, spacing: 5) {
                        Label(key == "xray" ? "Xray" : "sing-box", systemImage: key == "xray" ? "cpu" : "network").font(.title2.bold())
                        Text(state.pin.isEmpty ? "No pinned version" : "Pinned · " + state.pin).font(.caption.monospaced()).foregroundStyle(.secondary)
                    }
                    Spacer()
                    CyberBadge(model.engines[key] == nil ? "Unknown" : state.active ? "Running" : "Stopped", state.active ? .running : .inactive)
                }
                DisclosureGroup("Installed versions · \(state.versions.count)", isExpanded: $expanded) {
                ForEach(state.versions,id: \.self) { v in
                    HStack {
                        Text(v).monospaced()
                        Spacer()
                        if v==state.pin {Label("Pinned",systemImage:"pin.fill").foregroundStyle(.cyan)}
                        else {Button("Pin"){model.command(key,"pin",v)}.disabled(model.tun)}
                    }
                }
                }
                HStack {
                    TextField("Latest stable or version",text:$form.text).nexusInput().frame(maxWidth: 260)
                    Button("Download"){model.command(key,"download",form.text)}.buttonStyle(CyberButton())
                }
                HStack {
                    Button(uiText(state.active ? "Stop" : "Start")){model.command(key,state.active ? "stop":"start")}.disabled(state.pin.isEmpty || model.tun)
                    Button(uiText("Roll back ")+state.previous){model.command(key,"rollback")}.disabled(state.previous.isEmpty || model.tun)
                    Button("JSON"){NSWorkspace.shared.activateFileViewerSelecting([model.home.appendingPathComponent(key+".json")])}
                }.buttonStyle(CyberButton())
            }.padding(16).frame(maxWidth: .infinity, alignment: .leading)
    }
}
final class SettingsNavigation: ObservableObject { @Published var page = 0 }
struct OrbitalSettings: View {
    @ObservedObject var model: ControlModel
    @AppStorage("ui.settings.page") private var page = 0
    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack { Spacer(); Button("Refresh") { model.command() } }
            HStack {
                Button("Network Cores") { page = 0 }.buttonStyle(CyberButton(kind: .tab(page == 0)))
                Button("TUN / Routes") { page = 1 }.buttonStyle(CyberButton(kind: .tab(page == 1)))
                Button("App settings") { page = 3 }.buttonStyle(CyberButton(kind:.tab(page == 3)))
                Button("System Proxy") { page = 2 }.buttonStyle(CyberButton(kind: .tab(page == 2)))
                Spacer()
            }.buttonStyle(.plain)
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    if page == 3 { DesktopSettings() } else if page == 2 {
                        HStack {
                            VStack(alignment: .leading, spacing: 8) {
                                Label("System Proxy", systemImage: "network").font(.title2.bold())
                                Text("Choose a macOS service or copy shell exports for bash / zsh.").foregroundStyle(.secondary)
                            }
                            Spacer()
                            SystemProxyControl(proxy: model.systemProxy, active: model.engines["xray"]?.active == true && !model.tun, mixed: model.engines["sing-box"]?.active == true)
                        }.padding().nexusPanel()
                    } else if page == 0 {
                        Text("Network Cores").font(.title2.bold())
                        HStack(spacing:12) {
                            Image(systemName:"arrow.triangle.2.circlepath").foregroundStyle(NexusTheme.accent)
                            VStack(alignment:.leading,spacing:4) {
                                Text("Auto Reconnect").font(.headline)
                                Text("Check Xray after network changes and wake. Up to 3 retries. Excludes TUN.")
                                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
                            }
                            Spacer()
                            Toggle("Auto Reconnect",isOn:$model.autoReconnect).labelsHidden().toggleStyle(.switch).disabled(model.busy)
                        }.padding().nexusPanel()
                        Text("Downloads do not change the pinned version.").foregroundStyle(.secondary)
                        LazyVGrid(columns: [GridItem(.adaptive(minimum: 405), spacing: 14, alignment: .top)]) {
                            EngineCard(model: model, key: "sing-box").nexusPanel()
                            EngineCard(model: model, key: "xray").nexusPanel()
                        }
                        HStack(spacing: 16) {
                            SignalDial(icon: "network", active: model.tun)
                            VStack(alignment: .leading, spacing: 6) {
                                Text("Selective TUN").font(.headline)
                                Text(model.engines.isEmpty ? uiText("Unknown") : model.tun ? uiText("Service loaded") : "Service not loaded").font(NexusTheme.metric)
                            }
                            Spacer()
                            Button("TUN / Routes") { page = 1 }
                            Button("System Proxy & Shell") { page = 2 }
                        }.padding().nexusPanel()
                        VStack(alignment: .leading, spacing: 8) {
                            Label("Last operation", systemImage: "terminal").foregroundStyle(NexusTheme.accent)
                            Text(uiText(model.status)).font(NexusTheme.metric).textSelection(.enabled)
                        }.padding().frame(maxWidth: .infinity, alignment: .leading).nexusPanel()
                    } else {
                        if model.guardPending {
                            Label("Kill Switch session · verify PF or recover before leaving",systemImage:"exclamationmark.shield.fill")
                                .foregroundStyle(.orange).fixedSize(horizontal:false,vertical:true)
                        }
                        Picker("TUN", selection:$model.fullTun) {
                            Text("Selective routes").tag(false)
                            Text("Full TUN").tag(true)
                        }.pickerStyle(.segmented)
                        if model.fullTun {
                            FullTunPanel(model:model)
                        } else {
                        Text("TUN / Selective routes").font(.title2.bold())
                        if !model.tun {
                            HStack {
                                Label("Automatic TUN address",systemImage:"network")
                                Text(verbatim:model.proposedAddress).font(NexusTheme.metric)
                            }.foregroundStyle(NexusTheme.accent)
                                .task(id:model.busy) { if !model.busy { await model.suggestAddress() } }
                            Text("Rechecked at start. Only selected destinations use this tunnel.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                HStack {
                    Picker("Create",selection:$model.tunName) {
                        Text("Auto").tag("auto")
                        ForEach(model.free,id: \.self){Text($0).tag($0)}
                    }
                    Picker("Secondary exit",selection:$model.other) {
                        Text("Not used").tag("")
                        ForEach(model.existing,id: \.self){Text($0).tag($0)}
                    }
                }.disabled(model.tun)
                if !model.other.isEmpty {
                    HStack {
                        TextField("Process name, e.g. Safari",text:$model.appName).nexusInput()
                        Toggle("Route this process via Xray and others via the second TUN",isOn:$model.inverse)
                    }.disabled(model.tun)
                    Text("By default this process uses the second TUN and others use Xray. This applies only to captured packets for the selected IPs. Unknown processes follow the other apps.").foregroundStyle(.orange)
                }
                Text("A separate sing-box process forwards to Xray using pinned version 1.14.8 or 1.14.9. The service runs after the window closes until stopped or the Mac restarts.")
                HStack {
                    TextField("IPv4 / IPv6 separated by commas",text:$model.target).nexusInput().frame(minWidth:250).disabled(model.tun)
                    Button("Start TUN…"){model.command("tun","start")}.disabled(model.target.isEmpty || model.tun || model.engines["xray"]?.active != true || model.engines["sing-box"]?.pin.isEmpty != false)
                    Button("Stop TUN…"){model.command("tun","stop")}
                    Text(uiText(model.tun ? "Service loaded":"Not detected")).foregroundStyle(.secondary)
                }
                    }
                    }
                }.frame(maxWidth: 780, alignment: .leading).frame(maxWidth: .infinity, alignment: .leading).disabled(model.busy)
            }
            Text(uiText(model.status)).font(.caption).textSelection(.enabled)
        }.padding(24).onAppear { model.command() }
    }
}


struct FullTunPanel: View {
    @EnvironmentObject private var gate:FirstRequest
    @ObservedObject var model: ControlModel
    @ViewBuilder private var tunHeader: some View {
        HStack(spacing:16) {
            Image(systemName:"network").font(.system(size:36))
                .foregroundStyle(NexusTheme.accent).shadow(color:NexusTheme.accent.opacity(0.55),radius:8)
            VStack(alignment:.leading) {
                Text("Full TUN · Beta").font(.title2.bold())
                Text(verbatim:"sing-box   →   Xray   ·   SOCKS5").font(NexusTheme.metric)
            }
            Spacer()
            Text(uiText(model.tun ? "Service loaded":"Not detected")).foregroundStyle(.secondary)
        }
        HStack {
            ForEach(["IPv4","IPv6","TCP","UDP"],id:\.self) { item in
                Text(verbatim:item).font(NexusTheme.metric).frame(maxWidth:.infinity).padding(8)
                    .background(NexusTheme.accent.opacity(0.08),in:RoundedRectangle(cornerRadius:8))
            }
        }.foregroundStyle(NexusTheme.accent)
        if !model.requestGuard && !model.guardPending {
        Label("Bypass · LAN, loopback, link-local and server IP",systemImage:"arrow.triangle.branch").foregroundStyle(NexusTheme.signal)
        }
    }

    @ViewBuilder private var routingSummary: some View {
        HStack {
            Label("Next Full TUN start",systemImage:"app")
            Spacer()
            Text(verbatim:"PROXY ×\(model.applicationRules.values.filter{["PROXY","TCP-ONLY","NO-QUIC"].contains($0)}.count)   DIRECT ×\(model.applicationRules.values.filter{$0=="DIRECT"}.count)   REJECT ×\(model.applicationRules.values.filter{$0=="REJECT"}.count)").font(NexusTheme.metric)
        }
        if model.applicationRules.values.contains("ASK") || gate.transparent {
            Label("Transparent ASK · Full TUN",systemImage:"shield.lefthalf.filled").foregroundStyle(NexusTheme.accent)
            Text(InterfaceLanguage.code=="ru" ? "ASK проверяет TCP, UDP и QUIC. Оставьте GOST2GO открытым." : "ASK checks TCP, UDP and QUIC. Keep GOST2GO open.")
            if gate.ready && !gate.transparent {
                Button("Stop manual ASK first"){ gate.stop() }
            } else if gate.transparent && gate.ready {
                Text("ASK listener ready").foregroundStyle(NexusTheme.signal)
            } else if model.tun {
                Text("ASK unavailable · stop Full TUN").foregroundStyle(.orange)
            }
            if gate.failed { Text("Transparent ASK startup failed").foregroundStyle(.orange) }
        }
        if model.requestGuard && model.applicationRules.values.contains("DIRECT") {
            Text("Remove DIRECT rules before enabling Kill Switch").foregroundStyle(.orange)
        }
        if let plan = model.fallback, plan.guarded {
            Label(plan.primary + " ⇄ " + (plan.backup ?? "—"),systemImage:"shield.lefthalf.filled")
                .foregroundStyle(NexusTheme.accent).textSelection(.enabled)
            Text("Two distinct public IPs required. Both service ports remain reachable until TUN stops.")
                .foregroundStyle(.orange).fixedSize(horizontal:false,vertical:true)
        } else {
            Label("Start Xray with one public server IP, UDP and default routing. Restore System Proxy first.",systemImage:"shield")
        }
    }

    @ViewBuilder private var guardPanel: some View {
        VStack(alignment:.leading,spacing:10) {
            if !model.guardPending {
                Toggle(isOn:$model.requestGuard) {
                    Label("Kill Switch · experimental",systemImage:model.requestGuard ? "shield.lefthalf.filled" : "shield")
                        .foregroundStyle(NexusTheme.accent)
                }.toggleStyle(.switch).tint(NexusTheme.signal).disabled(model.tun)
            }
            if model.requestGuard || model.guardPending {
                Text("Blocks new TCP/UDP outside TUN, including LAN and local DNS. Loopback and the server port stay open. Existing PF states may bypass filtering.")
                    .foregroundStyle(.orange)
            } else {
                Text("Without Kill Switch, DNS and traffic can bypass TUN after a failure.").foregroundStyle(.secondary)
            }
            if model.guardPending {
                Button("Verify PF…"){ model.command("tun","inspect") }
            }
            Button("Emergency recovery…"){ model.confirmRecovery=true }
                .alert("Stop TUN and release the network lock?",isPresented:$model.confirmRecovery) {
                    Button("Recover network",role:.destructive){ model.command("tun","recover") }
                    Button("Cancel",role:.cancel){}
                } message: { Text("Direct traffic and DNS may resume immediately.") }
        }.padding(12).frame(maxWidth:.infinity,alignment:.leading)
            .background(NexusTheme.accent.opacity(0.055),in:RoundedRectangle(cornerRadius:10))
    }

    private var confirmation: Text {
        if let plan = model.fallback, plan.guarded {
            let notice: String = uiText("PF permits both server endpoints until TUN stops.")
            let other: String = plan.backup ?? "—"
            return Text(verbatim:"\(notice) \(plan.primary) ⇄ \(other)")
        } else if model.requestGuard {
            return Text("Enable temporary PF rules for all apps? If a core fails, use Emergency recovery to restore direct access.")
        } else { return Text("Temporary system routes affect all apps. Stop TUN to release them and verify previous paths.") }
    }

    private var startDisabled: Bool {
        let missingGuard = model.fallback?.guarded == true && !model.requestGuard
        let conflict = gate.ready && model.applicationRules.values.contains("ASK")
        return missingGuard || model.tun || gate.starting || conflict
    }

    var body: some View {
        VStack(alignment:.leading, spacing:16) {
            tunHeader
            routingSummary
            guardPanel
            Divider()
            HStack {
                Button("Check locally"){ model.command("tun","preflight") }.disabled(model.tun)
                Button("Start Full TUN…"){ model.confirmFull=true }.disabled(startDisabled)
                Spacer()
                Button("Stop TUN…"){ model.command("tun","stop") }
            }
        }.fixedSize(horizontal:false,vertical:true).padding(18).nexusPanel()
        .alert("Route public traffic through Xray?",isPresented:$model.confirmFull) {
            Button("Start Full TUN…"){ gate.launchTUN(model) }
            Button("Cancel",role:.cancel){}
        } message: { confirmation }
    }
}
