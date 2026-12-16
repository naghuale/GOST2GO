import Foundation
import Network
import WebKit

enum PrivacyIP {
    static func canonical(_ raw:String?,family:Int?=nil)->String? {
        guard let raw,raw.count<64,!raw.contains("%"),!raw.utf8.contains(0) else { return nil }
        if family != 6,let v=IPv4Address(raw) { return v.debugDescription }
        if family != 4,let v=IPv6Address(raw) { return v.debugDescription }
        return nil
    }
    static func masked(_ ip:String)->String {
        if let v=IPv4Address(ip) {
            let bytes=Array(v.rawValue)
            return "\(bytes[0]).•••.•••.\(bytes[3])"
        }
        guard let v=IPv6Address(ip) else { return "—" }
        let bytes=Array(v.rawValue)
        return String(format:"%02x%02x:…:%x",bytes[0],bytes[1],Int(bytes[14])*256+Int(bytes[15]))
    }
    static func iceAddress(_ entry:[String])->String? {
        guard entry.count==2,let ip=canonical(entry[1]) else { return nil }
        if entry[0]=="srflx" { return ip }
        guard entry[0]=="host" else { return nil }
        if let v=IPv6Address(ip) { return v.rawValue.first.map { ($0 & 0xe0)==0x20 } == true ? ip:nil }
        guard let v=IPv4Address(ip) else { return nil }
        let b=Array(v.rawValue)
        if [0,10,127].contains(b[0]) || b[0]>=224 || (b[0]==192 && b[1]==168)
            || (b[0]==100 && (64...127).contains(b[1])) || (b[0]==169 && b[1]==254)
            || (b[0]==172 && (16...31).contains(b[1])) { return nil }
        return ip
    }
    static func resolver(_ data:[UInt8])->String? {
        var offset=0
        var fields=[String]()
        while offset<data.count {
            let count=Int(data[offset])
            offset+=1
            guard count<=data.count-offset else { return nil }
            fields.append(String(decoding:data[offset..<offset+count],as:UTF8.self))
            offset+=count
        }
        guard fields.count==2,fields.first=="ns" else { return nil }
        return canonical(fields.last)
    }
}

struct PrivacyCandidates {
    var mapped=[String]()
    var hosts=[String]()

    init(_ raw:[[String]] = []) {
        for entry in raw.prefix(32) {
            guard let ip=PrivacyIP.iceAddress(entry) else { continue }
            if entry[0]=="srflx" { mapped.append(ip) } else { hosts.append(ip) }
        }
        mapped=Set(mapped).sorted()
        hosts=Set(hosts).sorted()
    }
}

// Local HTML only. No camera, microphone, remote scripts, partner or media stream.
@MainActor final class PrivacyICE:NSObject,WKScriptMessageHandler {
    private var view:WKWebView?
    private var pending:CheckedContinuation<PrivacyCandidates,Never>?
    private func finish(_ addresses:PrivacyCandidates) {
        guard let pending else { return }
        self.pending=nil
        view?.configuration.userContentController.removeScriptMessageHandler(forName:"ice")
        view?.stopLoading()
        view=nil
        pending.resume(returning:addresses)
    }
    func userContentController(_ userContentController:WKUserContentController,didReceive message:WKScriptMessage) {
        guard message.frameInfo.isMainFrame,let raw=message.body as? [[String]] else { return }
        finish(PrivacyCandidates(raw))
    }
    func collect() async -> PrivacyCandidates {
        await withCheckedContinuation { continuation in
            pending=continuation
            let config=WKWebViewConfiguration()
            config.websiteDataStore = .nonPersistent()
            config.userContentController.add(self,name:"ice")
            let web=WKWebView(frame:CGRect(x:0,y:0,width:1,height:1),configuration:config)
            view=web
            #if PRIVACY_ICE_FIXTURE
            let server="192.0.2.42"
            #else
            let server="stun.cloudflare.com"
            #endif
            web.loadHTMLString("""
            <!doctype html><meta charset="utf-8"><script>
            (async () => {
              const ips = []
              let pc, done = false
              function end() {
                if (done) return
                done = true
                if (pc) pc.close()
                window.webkit.messageHandlers.ice.postMessage([...ips])
              }
              try {
                pc = new RTCPeerConnection({iceServers:[{urls:'stun:\(server):3478'}]})
                pc.onicecandidate = ({candidate:c}) => {
                  if (!c) return end()
                  if (c.address && (c.type === 'srflx' || c.type === 'host')) ips.push([c.type,c.address])
                }
                pc.createDataChannel('privacy')
                setTimeout(end, 6500)
                await pc.setLocalDescription(await pc.createOffer())
              } catch (_) { end() }
            })()
            </script>
            """,baseURL:nil)
            DispatchQueue.main.asyncAfter(deadline:.now()+9) { [weak self] in self?.finish(PrivacyCandidates()) }
        }
    }
}
