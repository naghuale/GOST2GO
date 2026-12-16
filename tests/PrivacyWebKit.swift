import AppKit
import WebKit

// No public ICE servers. The two fake mapped addresses identify the exit.
@main @MainActor final class PrivacyWebKit: NSObject, WKScriptMessageHandler {
    var web: WKWebView!
    static var owner: PrivacyWebKit?
    static func main() {
        precondition(getuid() != 0)
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        app.finishLaunching()
        let test = PrivacyWebKit()
        owner = test
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.userContentController.add(test, name:"ice")
        test.web = WKWebView(frame:CGRect(x:0,y:0,width:20,height:20),configuration:config)
        test.web.loadHTMLString("""
        <script>
        (async () => {
          const pc = new RTCPeerConnection({iceServers:[{urls:"stun:192.0.2.42:3478"}]})
          pc.onicecandidate = ({candidate:c}) => {
            if (c && c.type === "srflx") window.webkit.messageHandlers.ice.postMessage(c.address)
          }
          pc.createDataChannel("privacy")
          await pc.setLocalDescription(await pc.createOffer())
        })()
        </script>
        """,baseURL:nil)
        DispatchQueue.main.asyncAfter(deadline:.now()+9) { exit(3) }
        app.run()
    }
    func userContentController(_ controller:WKUserContentController,didReceive message:WKScriptMessage) {
        guard message.frameInfo.isMainFrame, let ip=message.body as? String else { return }
        exit(ip=="198.51.100.11" ? 11 : ip=="198.51.100.12" ? 12 : 4)
    }
}
