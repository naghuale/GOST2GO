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
struct AskRule:Codable,Equatable {
    let target:AskTarget
    let allow:Bool
    var pin:String? = nil
    // Older ASK decisions are permanent exact matches.
    var scope:AskScope? = nil
    var expires:Date? = nil
    // Older builds must never interpret an expiring grant as permanent.
    var timedPin:String? = nil
    var grant:String? { expires == nil ? pin:timedPin }
    var area:AskScope { scope ?? .exact }
    func matches(_ next:AskTarget,at now:Date)->Bool {
        (expires.map { $0>now } ?? true) && area.matches(target,next)
    }
    func description(ru:Bool)->String {
        let label=area.label(target,ru:ru)
        guard let expires else { return label }
        let format=DateFormatter()
        format.locale=Locale(identifier:ru ? "ru_RU":"en_US")
        format.dateStyle = .short
        format.timeStyle = .short
        return label+(ru ? " · до ":" · until ")+format.string(from:expires)
    }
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
    static func resolve(_ target:AskTarget,pin:String?,saved:[AskRule],temporary:[SessionDecision],silent:Bool=false,now:Date=Date())->Bool? {
        let stored=saved.filter { $0.matches(target,at:now) }
        let matches=temporary.filter { $0.scope.matches($0.target,target) }
        if stored.contains(where:{ !$0.allow }) || matches.contains(where:{ !$0.allow }) { return false }
        if silent { return true }
        guard let pin else { return nil }
        if stored.contains(where:{ $0.grant==pin }) || matches.contains(where:{ $0.pin==pin }) { return true }
        return nil
    }
}

// A port-only rule and a host-only rule intersect even if neither of their
// stored placeholder targets matches the other. Compare constrained axes.
extension AskScope {
    func overlaps(_ a:AskTarget,_ other:AskScope,_ b:AskTarget)->Bool {
        guard a.path==b.path,a.network==b.network else { return false }
        if (self == .exact || self == .host) && (other == .exact || other == .host) && a.host != b.host { return false }
        if (self == .exact || self == .port) && (other == .exact || other == .port) && a.port != b.port { return false }
        return true
    }
}

struct AskMatch {
    let rule:AskRule
    let session:Bool
    var actionable:Bool { !rule.allow || rule.grant != nil }
    func active(_ time:Date)->Bool { rule.expires.map { $0>time } ?? true }

    static func entries(_ saved:[AskRule],_ temporary:[SessionDecision])->[Self] {
        saved.map { Self(rule:$0,session:false) } + temporary.map {
            Self(rule:AskRule(target:$0.target,allow:$0.allow,pin:$0.pin,scope:$0.scope),session:true)
        }
    }
    static func remaining(_ end:Date,at now:Date)->String {
        let seconds=Int(min(315360000,max(0,ceil(end.timeIntervalSince(now)))))
        if seconds>=3600 { return String(format:"%02d:%02d:%02d",seconds/3600,seconds/60%60,seconds%60) }
        return String(format:"%02d:%02d",seconds/60,seconds%60)
    }
    func opposes(_ target:AskTarget,scope:AskScope,allow:Bool,at now:Date)->Bool {
        active(now) && actionable && rule.allow != allow && rule.area.overlaps(rule.target,scope,target)
    }
}

// Quick actions are always exact. Neither a grant nor an extension may
// remove a block, change the scope or replace a stored signature.
enum QuickPolicy {
    static func add(_ target:AskTarget,allow:Bool,pin:String?,saved:[AskRule],
                    temporary:[SessionDecision],now:Date=Date())->[AskRule]? {
        guard target.path.hasPrefix("/"),!target.host.isEmpty,(1...65535).contains(target.port),
              ["TCP","UDP","QUIC"].contains(target.network) else { return nil }
        if allow {
            guard let pin,!pin.isEmpty,
                  AskPolicy.resolve(target,pin:pin,saved:saved,temporary:temporary,now:now)==nil else { return nil }
        } else if AskPolicy.resolve(target,pin:nil,saved:saved,temporary:temporary,now:now)==false { return nil }
        var result=saved.filter { ($0.expires ?? .distantFuture)>now }
        guard result.count<20000 else { return nil }
        result.append(AskRule(target:target,allow:allow,scope:.exact,expires:now.addingTimeInterval(900),timedPin:allow ? pin:nil))
        return result
    }

    static func extend(_ rule:AskRule,in saved:[AskRule],now:Date=Date())->[AskRule]? {
        guard let end=rule.expires,end>now,let index=saved.firstIndex(of:rule) else { return nil }
        var next=saved
        next[index].expires=end.addingTimeInterval(900)
        return next
    }

    static func keepingBlocks(_ target:AskTarget,saved:[AskRule],temporary:[SessionDecision],
                               now:Date=Date())->([AskRule],[SessionDecision])? {
        guard AskPolicy.resolve(target,pin:nil,saved:saved,temporary:temporary,now:now)==false else { return nil }
        // Never silently revoke access to unrelated hosts or ports.
        let kept=saved.filter { !($0.allow && $0.area == .exact && $0.matches(target,at:now)) }
        let session=temporary.filter { !($0.allow && $0.scope == .exact && $0.target==target) }
        guard kept.count<saved.count || session.count<temporary.count else { return nil }
        return (kept,session)
    }
}
