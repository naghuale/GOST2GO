import SwiftUI

extension CertificateWindow {
    var tone:CyberState {
        switch risk() {
        case .normal: return .running
        case .soon: return .warning
        default: return .failed
        }
    }
}

struct HealthIssue: Equatable {
    let source:String
    private let reason:String
    let certificateWindow:CertificateWindow?
    var message:String { certificateWindow?.label ?? reason }

    init(source:String,message:String,critical:Bool,certificateWindow:CertificateWindow? = nil) {
        self.source = source
        self.reason = message
        self.critical = critical
        self.certificateWindow = certificateWindow
    }
    let critical:Bool
    var tone:CyberState { critical ? .failed : .warning }

    static func certificate(_ source:String,_ window:CertificateWindow?) -> Self? {
        guard let window else { return Self(source:source,message:"Cannot read certificate dates",critical:false) }
        guard window.risk() != .normal else { return nil }
        return Self(source:source,message:"",critical:window.risk() != .soon,certificateWindow:window)
    }

    // Decode certificate material only. Private keys and profile credentials are never projected.
    private struct Session:Decodable {
        struct Outbound:Decodable {
            struct Stream:Decodable {
                struct TLS:Decodable {
                    struct Pair:Decodable { let certificate:[String]? }
                    let certificates:[Pair]?
                    let allowInsecure:Bool?
                }
                let tlsSettings:TLS?
            }
            let tag:String?
            let streamSettings:Stream?
        }
        let outbounds:[Outbound]
    }

    static func scan(home:URL,active:Bool,entry:String?,exitName:String?,profile:String) -> [Self] {
        var issues = [Self]()
        if active {
            let path = home.appendingPathComponent("session.json")
            guard let file = try? path.resourceValues(forKeys:[.isRegularFileKey,.isSymbolicLinkKey,.fileSizeKey]),
                  file.isRegularFile == true, file.isSymbolicLink == false, let size = file.fileSize, size <= 4_194_304,
                  let data = try? Data(contentsOf:path), let session = try? JSONDecoder().decode(Session.self,from:data)
            else { return [Self(source:"Xray",message:"Cannot inspect session certificates",critical:false)] }
            for output in session.outbounds {
                let name = output.tag == "g2g-entry" ? "Entry" : "Exit"
                guard let tls = output.streamSettings?.tlsSettings else { continue }
                if tls.allowInsecure == true {
                    issues.append(Self(source:name,message:"TLS verification disabled",critical:true))
                }
                if let pair = tls.certificates?.first,
                   let warning = certificate(name + " mTLS",CertificateWindow.leaf(pair.certificate)) {
                    issues.append(warning)
                }
            }
        } else {
            for (name,host) in [("Entry",entry ?? ""),("Exit",exitName ?? profile)] where !host.isEmpty {
                guard let details = ProfileDetails.load(home:home,host:host) else { continue }
                if details.clientCertificate, let warning = certificate(name + " mTLS",details.validity) {
                    issues.append(warning)
                }
                if details.security == "TLS · unverified" {
                    issues.append(Self(source:name,message:"TLS verification disabled",critical:true))
                }
            }
        }
        return issues
    }
}

struct HealthMonitor: View {
    @AppStorage("ui.language") private var language = "en"
    @ObservedObject var controls:ControlModel
    @ObservedObject var graph:GraphState
    @ObservedObject var trust:TrustModel
    @ObservedObject var meter:Telemetry
    @ObservedObject var station:StationState
    @Environment(\.scenePhase) private var phase

    var body: some View {
        let engine = controls.engines["xray"]
        let entry = engine?.entry
        let exitName = engine?.chainExit
        let profile = controls.activeHost
        let active = engine?.active == true
        let tun = controls.tun
        let manual = trust.validity
        let rejected = trust.certificateAccepted == false
        let failure = meter.result == "HTTPS unavailable" ? (meter.probeFailure ?? "Check failed") : ""
        let problems = [StationSection.xray,.proxy,.chain].compactMap { station.notices[$0] }.filter { $0.failed }
        let listenerFailed = active && controls.connection.local?.socks == false
        let mixedFailed = active && controls.engines["sing-box"]?.active == true && controls.connection.local?.mixed == false && !listenerFailed
        let revision = [String(mixedFailed),String(listenerFailed),entry ?? "",exitName ?? "",profile,String(active),String(tun),String(controls.busy),
                        String(phase == .active),String(manual?.end.timeIntervalSince1970 ?? 0),String(rejected),language,
                        failure,problems.map { $0.id.uuidString }.joined()]
        Color.clear.allowsHitTesting(false)
        .task(id:revision) {
            guard phase == .active, !controls.busy else { return }
            let home = controls.home
            while !Task.isCancelled {
                var issues = await Task.detached(priority:.utility) {
                    HealthIssue.scan(home:home,active:active,entry:entry,exitName:exitName,profile:profile)
                }.value
                guard !Task.isCancelled else { return }
                if let manual, let warning = HealthIssue.certificate("TLS / HTTP probe",manual) {
                    issues.append(warning)
                } else if rejected {
                    issues.append(HealthIssue(source:"TLS / HTTP probe",message:"Certificate rejected",critical:true))
                }
                if tun && engine?.active == false {
                    issues.append(HealthIssue(source:"TUN",message:"Service loaded while Xray is stopped",critical:true))
                }
                if mixedFailed { issues.append(HealthIssue(source:"sing-box",message:"Listener check failed",critical:true)) }
                if listenerFailed { issues.append(HealthIssue(source:"SOCKS",message:"Listener check failed",critical:true)) }
                if !failure.isEmpty {
                    issues.append(HealthIssue(source:"HTTPS",message:failure,critical:true))
                }
                for problem in problems {
                    let source = problem.section == .proxy ? "System Proxy" : "Xray"
                    issues.append(HealthIssue(source:source,message:problem.text,critical:true))
                }
                issues.sort { $0.critical && !$1.critical }
                for issue in issues where !graph.issues.contains(issue) {
                    graph.log(issue.source + " · " + issue.message,issue.source.contains("TLS") || issue.message.contains("TLS") ? .secure : .diagnostic,failed:true)
                }
                if graph.issues != issues {
                    if let focus = graph.focus, graph.issues.contains(focus) {
                        graph.focus = issues.first { $0.source == focus.source }
                    }
                    graph.issues = issues
                }
                try? await Task.sleep(for:.seconds(300))
            }
        }
    }
}

struct HealthWarnings: View {
    @ObservedObject var graph:GraphState
    @Environment(\.diagnose) private var diagnose
    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        if !graph.issues.isEmpty {
            VStack(alignment:.leading,spacing:4) {
                ForEach(Array(graph.issues.filter { $0 != graph.focus }.enumerated()),id:\.offset) { _, issue in
                    Button { diagnose(issue) } label: { Label(issue.title,systemImage:issue.tone.symbol)
                        .fixedSize(horizontal:false, vertical:true).padding(.trailing,18)
                        .font(NexusTheme.metric).foregroundStyle(issue.tone.tone)
                        .frame(maxWidth:.infinity,alignment:.leading).padding(.horizontal,10).padding(.vertical,5)
                        .background(issue.tone.tone.opacity(0.10),in:RoundedRectangle(cornerRadius:6))
                        .overlay(alignment:.trailing) { Image(systemName:"chevron.right").padding(.trailing,8) }
                    }.buttonStyle(.plain)
                }
            }
        }
    }
}
