import Foundation

struct AskTarget:Codable,Hashable {
    let path,host:String
    let port:Int
    // A missing value is the original TCP encoding in saved rules.
    var datagram:String? = nil
    var network:String { datagram ?? "TCP" }
    var address:String { host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)" }
    var name:String { URL(fileURLWithPath:path).lastPathComponent }
}
struct AskRule:Codable {
    let target:AskTarget
    let allow:Bool
    var pin:String? = nil
}
enum AskScope:Int,CaseIterable,Codable {
    case exact,host,port,all
    func matches(_ original:AskTarget,_ next:AskTarget)->Bool {
        guard original.network==next.network,original.path==next.path else { return false }
        switch self {
        case .exact: return original==next
        case .host: return original.host==next.host
        case .port: return original.port==next.port
        case .all: return true
        }
    }
    func label(_ target:AskTarget,ru:Bool)->String {
        switch self {
        case .exact: return target.address+" · "+target.network
        case .host: return target.host+(ru ? " · все порты " : " · all ports ")+target.network
        case .port: return (ru ? "Любой адрес" : "Any host")+" · "+target.network+" "+String(target.port)
        case .all: return target.network+(ru ? " · все соединения процесса" : " · all connections for this executable")
        }
    }
}
enum AskDuration { case once,session,always }
struct SessionDecision:Codable {
    let target:AskTarget
    let scope:AskScope
    let allow:Bool
    var pin:String? = nil
}


enum AskPolicy {
    static func resolve(_ target:AskTarget,pin:String?,saved:[AskRule],temporary:[SessionDecision],silent:Bool=false)->Bool? {
        let exact=saved.filter { $0.target==target }
        let matches=temporary.filter { $0.scope.matches($0.target,target) }
        if exact.contains(where:{ !$0.allow }) || matches.contains(where:{ !$0.allow }) { return false }
        if silent { return true }
        guard let pin else { return nil }
        if exact.contains(where:{ $0.pin==pin }) || matches.contains(where:{ $0.pin==pin }) { return true }
        return nil
    }
}
