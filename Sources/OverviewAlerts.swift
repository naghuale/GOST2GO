import SwiftUI

extension HealthIssue {
    var destination:Int {
        if source == "TLS" || source == "TLS / HTTP probe" { return 1 }
        if source == "System Proxy" || (source == "Xray" && message.contains("failed")) { return 3 }
        return 6
    }
    var node:Int {
        switch source {
        case "TUN": return 2
        case "DNS": return 3
        case "sing-box": return 1
        default: return 0
        }
    }
    var shortTitle:String {
        let summary = message.components(separatedBy:" · ").first ?? message
        return uiText(source) + " · " + uiText(summary)
    }
    var title:String {
        let name = uiText(source)
        return name + " · " + uiText(message)
    }
}

struct OverviewAlerts: View {
    let issues:[HealthIssue]
    let open:(HealthIssue)->Void
    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        if let first = issues.first {
            let tone = first.tone.tone
            HStack(spacing:6) {
                Button { open(first) } label: {
                    HStack(spacing:7) {
                        Image(systemName:first.tone.symbol).shadow(color:tone.opacity(0.65),radius:4)
                        Text(first.shortTitle).fixedSize(horizontal:false, vertical:true).font(.system(size:12,weight:.medium))

                        Text(uiText("Diagnostics")).font(.caption.bold()).fixedSize()
                        Image(systemName:"chevron.right").font(.caption2)
                    }.padding(.horizontal,10).frame(minHeight:30)
                        .background(tone.opacity(0.10),in:RoundedRectangle(cornerRadius:8))
                        .overlay(RoundedRectangle(cornerRadius:8).stroke(tone.opacity(0.48)))
                }.buttonStyle(.plain).foregroundStyle(tone).help(first.title)
                if issues.count > 1 {
                    Menu {
                        ForEach(Array(issues.enumerated()),id:\.offset) { _, issue in
                            Button { open(issue) } label: { Label(issue.title,systemImage:issue.tone.symbol) }
                        }
                    } label: { Text("+\(issues.count-1)").monospacedDigit() }
                    .fixedSize().help("All warnings")
                }
            }
        } else { CyberBadge("Network Nexus",.selected) }
    }
}

struct CertificateInfo: View {
    let profile: ProfileDetails
    var onIssue: ((HealthIssue)->Void)? = nil
    @Environment(\.locale) private var locale
    var body: some View {
        VStack(alignment:.leading,spacing:12) {
            Label("Client certificate",systemImage:"checkmark.seal.fill").font(.headline)
            if let cert = profile.validity {
                if cert.risk() != .normal { CyberBadge(cert.label,cert.tone) }
                ForEach([true,false],id:\.self) { from in
                    HStack {
                        Text(uiText(from ? "Issued" : "Expires")).foregroundStyle(.secondary)
                        Spacer()
                        Text((from ? cert.start : cert.end).formatted(Date.FormatStyle(date:.abbreviated,time:.shortened).locale(locale)))
                            .monospacedDigit()
                    }
                }
            } else { CyberBadge("Check certificate dates",.warning) }
            if let onIssue, let issue = HealthIssue.certificate("mTLS · " + profile.id,profile.validity) {
                Button { onIssue(issue) } label: { Label(uiText("Diagnostics"),systemImage:"arrow.right.circle") }
            }
            if let id = profile.certificateID {
                Divider()
                Text("SHA-256 · PEM").font(.caption).foregroundStyle(.secondary)
                Text(id).font(NexusTheme.metric).textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
            }
        }.padding(16).frame(width:338).background(NexusTheme.canvas).preferredColorScheme(.dark)
    }
}
private struct DiagnoseAction: EnvironmentKey {
    static let defaultValue: (HealthIssue) -> Void = { _ in }
}
extension EnvironmentValues {
    var diagnose: (HealthIssue) -> Void {
        get { self[DiagnoseAction.self] }
        set { self[DiagnoseAction.self] = newValue }
    }
}

extension HealthIssue {
    var guidance:String {
        if source.contains("mTLS") {
            if message.hasPrefix("Not valid") || message.hasPrefix("Действует с") {
                return uiText("Check the Mac clock and the certificate start date. Use a valid identity in Profiles → mTLS.")
            }
            return uiText("The server may reject this identity. In Profiles → mTLS select a renewed certificate with its matching key, then reconnect.")
        }
        switch source {
        case "TLS": return uiText("Review the profile transport and server name. Without TLS the proxy connection may be unencrypted.")
        case "TLS / HTTP probe":
            return uiText("Check the hostname, Mac clock and issuer in TLS / HTTP. Keep certificate verification enabled.")
        case "TUN":
            return uiText("Traffic routed to the stopped proxy may fail. Start Xray or stop TUN in Settings.")
        case "HTTPS", "SOCKS", "sing-box":
            return uiText("Use Measure SOCKS to check the local listener. If it responds, check Entry and Exit before retrying HTTPS.")
        case "System Proxy":
            return uiText("Check the active network service and listener status in Settings → System Proxy before retrying.")
        default:
            if message.contains("TLS") { return uiText("Verify the server name and enable TLS certificate verification in the profile.") }
            return uiText("Review the last operation in Services. Check the pinned engine and selected profile before reconnecting.")
        }
    }
}

struct IssueDetail: View {
    let issue:HealthIssue
    let close:()->Void
    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        VStack(alignment:.leading,spacing:7) {
            HStack {
                Label(issue.title,systemImage:issue.tone.symbol).foregroundStyle(issue.tone.tone)
                    .font(NexusTheme.metric).textSelection(.enabled)
                Spacer()
                Button(action:close) { Image(systemName:"xmark") }.buttonStyle(.plain).help("Close")
            }
            Text(issue.guidance).fixedSize(horizontal:false,vertical:true)
                .font(.callout).foregroundStyle(NexusTheme.ink)
        }.padding(12).frame(maxWidth:.infinity,alignment:.leading)
            .background(issue.tone.tone.opacity(0.08),in:RoundedRectangle(cornerRadius:10))
            .overlay(RoundedRectangle(cornerRadius:10).stroke(issue.tone.tone.opacity(0.5)))
    }
}
