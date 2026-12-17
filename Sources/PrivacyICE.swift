import Foundation
import Network
import WebKit

enum TunnelPaths:String {
    case off, unknown, both="11", v4="10", v6="01", neither="00"
    var guarded:Bool { self != .off && self != .unknown }
    var ipv4:Bool { self == .both || self == .v4 }
    var ipv6:Bool { self == .both || self == .v6 }
    static func snapshot() async -> Self {
        await Task.detached(priority:.utility) {
            guard let script=Bundle.main.path(forResource:"tun",ofType:"py") else { return Self.unknown }
            let task=Process(), pipe=Pipe()
            task.executableURL=URL(fileURLWithPath:"/usr/bin/python3")
            task.arguments=["-IB",script,"paths"]
            task.standardOutput=pipe
            task.standardError=FileHandle.nullDevice
            do { try task.run() } catch { return Self.unknown }
            let bytes=pipe.fileHandleForReading.readDataToEndOfFile()
            task.waitUntilExit()
            guard task.terminationStatus==0 else { return Self.unknown }
            return Self(rawValue:String(decoding:bytes,as:UTF8.self).trimmingCharacters(in:.whitespacesAndNewlines)) ?? .unknown
        }.value
    }
}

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
        #if PRIVACY_ICE_FIXTURE
        let servers=CommandLine.arguments.last=="v6" ? ["[2001:db8:1::42]"]:["192.0.2.42"]
        #else
        let paths=await TunnelPaths.snapshot()
        let servers=paths == .off ? ["stun.cloudflare.com"] :
            (paths.ipv4 ? ["162.159.207.0"]:[]) + (paths.ipv6 ? ["[2606:4700:49::]"]:[])
        guard !servers.isEmpty else { return PrivacyCandidates() }
        #endif
        let urls=servers.map { "'stun:"+$0+":3478'" }.joined(separator:",")
        return await withCheckedContinuation { continuation in
            pending=continuation
            let config=WKWebViewConfiguration()
            config.websiteDataStore = .nonPersistent()
            config.userContentController.add(self,name:"ice")
            let web=WKWebView(frame:CGRect(x:0,y:0,width:1,height:1),configuration:config)
            view=web
            web.loadHTMLString("""
            <!doctype html><meta charset="utf-8"><script>
            (async () => {
              const ips = []
              let pc, done = false
              function candidate(type,address) {
                if ((type !== 'srflx' && type !== 'host') || typeof address !== 'string') return
                const ip = address.replace(/^\\[|\\]$/g,'')
                if (!ips.some(pair => pair[0] === type && pair[1] === ip)) ips.push([type,ip])
              }
              function parsed(line) {
                if (!/^(a=)?candidate:/.test(line)) return
                const fields=line.trim().split(/\\s+/)
                if (fields[6] === 'typ') candidate(fields[7],fields[4])
              }
              async function end() {
                if (done) return
                done = true
                if (pc) {
                  // Only export candidate addresses. SDP and ICE credentials stay in WebKit.
                  try {
                    const local=pc.localDescription
                    if (local) local.sdp.split('\\n').forEach(parsed)
                    const stats=await Promise.race([pc.getStats(),new Promise(resolve=>setTimeout(()=>resolve([]),400))])
                    stats.forEach(row=>{
                      if (row.type === 'local-candidate') candidate(row.candidateType,row.address || row.ip)
                    })
                  } catch (_) {}
                  pc.close()
                }
                window.webkit.messageHandlers.ice.postMessage(ips)
              }
              try {
                pc = new RTCPeerConnection({iceServers:[{urls:[\(urls)]}]})
                pc.onicecandidate = ({candidate:c}) => {
                  if (!c) return setTimeout(end,150)
                  candidate(c.type,c.address)
                  parsed(c.candidate)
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
