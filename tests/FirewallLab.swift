import Foundation

@main struct FirewallLab {
    static func main() {
        let a=CommandLine.arguments
        let target=AskTarget(path:a[2],host:a[3],port:Int(a[4])!)
        guard let id=FirewallIdentity.read(pid:Int32(a[1])!,path:target.path),
              let parent=id.parent,parent.pid==Int32(a[5]),let pin=id.pin else {
            print("identity unavailable")
            exit(1)
        }
        let other=AskTarget(path:target.path,host:"other.test",port:target.port)
        let second=AskTarget(path:target.path,host:target.host,port:target.port+1)
        let rule=AskRule(target:target,allow:true,pin:pin)
        let deny=SessionDecision(target:target,scope:.all,allow:false)
        func result(_ candidate:AskTarget,_ scope:AskScope)->Bool? {
            AskPolicy.resolve(target,pin:pin,saved:[],temporary:[SessionDecision(target:candidate,scope:scope,allow:true,pin:pin)])
        }
        let decision:Bool?
        switch a[6] {
        case "exact":decision=AskPolicy.resolve(target,pin:pin,saved:[rule],temporary:[])
        case "deny":decision=AskPolicy.resolve(target,pin:pin,saved:[rule],temporary:[deny])
        case "legacy":decision=AskPolicy.resolve(target,pin:pin,saved:[AskRule(target:target,allow:true)],temporary:[])
        case "changed":decision=AskPolicy.resolve(target,pin:pin+"!",saved:[rule],temporary:[])
        case "host":decision=result(second,.host)
        case "port":decision=result(other,.port)
        case "mismatch":decision=result(other,.exact)
        case "process":decision=result(other,.all)
        case "silent":decision=AskPolicy.resolve(target,pin:nil,saved:[],temporary:[],silent:true)
        case "silent-deny":decision=AskPolicy.resolve(target,pin:nil,saved:[AskRule(target:target,allow:false)],temporary:[],silent:true)
        case "silent-temp":decision=AskPolicy.resolve(target,pin:pin,saved:[],temporary:[deny],silent:true)
        case "timeout":decision=nil
        default:exit(2)
        }
        print(decision.map { $0 ? "allow":"deny" } ?? "ask")
    }
}
