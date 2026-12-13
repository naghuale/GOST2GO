import SwiftUI

struct PropertyOrbit: View {
    @Environment(\.diagnose) private var diagnose
    let profile: ProfileDetails
    let angle: Double
    let compact: Bool
    let radius: CGFloat

    var body: some View {
        let security = profile.clientCertificate && profile.security == "TLS" ? "mTLS" : profile.security
        let certificateTone = profile.validity?.tone ?? .warning
        let alert = profile.clientCertificate && certificateTone != .running
        let height: CGFloat = compact ? 48 : 76
        let items = [(profile.kind == "Shadowsocks" ? "SS" : profile.kind, "point.3.connected.trianglepath.dotted", Color.cyan),
                     (profile.transport, "arrow.left.arrow.right", Color.indigo),
                     (security, alert ? "exclamationmark.triangle.fill" : profile.clientCertificate ? "checkmark.seal" : profile.security == "TLS" ? "lock.shield" : profile.security == "AEAD" ? "shield" : "lock.open",
                      alert ? certificateTone.tone : profile.security == "AEAD" ? Color.cyan : profile.security == "TLS" ? Color.mint : Color.orange)]
        ZStack {
            Ellipse().stroke(.cyan.opacity(0.36), style: StrokeStyle(lineWidth: 1, dash: [2, 4])).allowsHitTesting(false)
                .frame(width: radius * 2, height: height * 2)
            ForEach(items.indices, id: \.self) { i in
                let t = -angle * 3 + Double(i) * 2 * .pi / 3
                let item = items[i]
                HStack(spacing: 3) {
                    Image(systemName: item.1).foregroundStyle(item.2)
                    Text(item.0).foregroundStyle(.white)
                }
                .font(.system(size: compact ? 10 : 11, weight: .semibold, design: .rounded))
                .fixedSize().padding(.horizontal, 6).padding(.vertical, 4)
                .background(NexusTheme.canvas, in: Capsule())
                .overlay(Capsule().stroke(item.2.opacity(0.8)))
                .shadow(color: item.2.opacity(0.38), radius: 4)
                .offset(x: radius * cos(t), y: height * sin(t))
                .accessibilityLabel(item.0)
                .onTapGesture {
                    if let issue = HealthIssue.certificate("mTLS · " + profile.id,profile.validity) { diagnose(issue) }
                }
                .allowsHitTesting(i == 2 && alert)
            }
        }
    }
}
