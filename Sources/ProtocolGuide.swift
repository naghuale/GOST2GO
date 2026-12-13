import SwiftUI

private final class GuideState: ObservableObject {
    @Published var open = false
}

struct ProtocolGuide: View {
    @StateObject private var state = GuideState()

    private func row(_ name:String,_ detail:String, _ symbol:String, _ color:Color) -> some View {
        HStack {
            Image(systemName:symbol).frame(width:22).foregroundStyle(color)
                .shadow(color:color.opacity(0.55),radius:5)
            Text(name).font(.body.bold())
            Spacer()
            Text(detail).font(.caption.monospaced()).foregroundStyle(color)
        }.padding(9).nexusPanel()
    }

    var body: some View {
        Button { state.open = true } label: {
            Image(systemName:"info.circle").foregroundStyle(NexusTheme.accent)
        }.help("Supported formats").accessibilityLabel("Supported formats")
            .popover(isPresented:$state.open) {
                VStack(alignment:.leading,spacing:8) {
                    Label("Supported formats",systemImage:"circle.hexagongrid.fill")
                        .font(.headline).foregroundStyle(NexusTheme.accent)
                    row("Shadowsocks","AEAD · SIP002 / Base64","shield.lefthalf.filled",NexusTheme.accent)
                    row("VMess v2","TLS · TCP / WS","lock.fill",NexusTheme.signal)
                    row("VLESS · Trojan","TLS · TCP / WS / XHTTP","lock.fill",NexusTheme.signal)
                    row("HTTPS","TLS · TCP","lock.fill",NexusTheme.signal)
                    row("SOCKS5",uiText("No TLS"),"lock.open",.orange)
                    Text("Shadowsocks supports AES-128/256-GCM and ChaCha20-IETF-Poly1305 without plugins. VMess requires TLS and alterId 0.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
                }.padding(16).frame(width:380).background(NexusTheme.canvas)
            }
    }
}
