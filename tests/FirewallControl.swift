import Foundation
import Darwin

// Same control protocol on launch and after the Python listener recovers its parent.
@main struct FirewallControl {
    static func main() throws {
        let args=CommandLine.arguments
        let child=Process(), input=Pipe(), events=Pipe()
        let resumed=args.last=="--resume-ask"
        let soak=ProcessInfo.processInfo.environment["LAB_SOAK"]=="1"
        let quick=ProcessInfo.processInfo.environment["LAB_QUICK"]==args[2]
        var trials=[AskTarget:Int]()
        var blocks=[AskTarget:AskRule]()
        var recording=resumed
        var route=[String:Int]()
        if !resumed {
            child.executableURL=URL(fileURLWithPath:"/usr/bin/python3")
            child.arguments=["-IBu",args[1],"worker","--transparent"]
            if soak { child.arguments?.append("--guarded") }
            child.standardInput=input
            child.standardOutput=events
            try child.run()
        }
        let source=resumed ? FileHandle.standardInput : events.fileHandleForReading
        let sink=resumed ? FileHandle.standardOutput : input.fileHandleForWriting
        func reply(_ data:Data) throws {
            try sink.write(contentsOf:data+Data([10]))
        }
        func report(_ value:String) throws {
            if recording {
                let file=try FileHandle(forWritingTo:URL(fileURLWithPath:args[4]))
                try file.seekToEnd()
                try file.write(contentsOf:Data((value+"\n").utf8))
                try file.close()
            } else { print(value); fflush(stdout) }
        }
        var buffer=Data()
        while true {
            let bytes=source.availableData
            if bytes.isEmpty { return }
            buffer.append(bytes)
            while let end=buffer.firstIndex(of:10) {
                let line=Data(buffer[..<end])
                buffer.removeSubrange(...end)
                let msg=try JSONSerialization.jsonObject(with:line) as! [String:Any]
                switch msg["event"] as? String {
                case "recover":
                    guard resumed else { exit(6) }
                    try reply(Data("resume".utf8))
                case "ready":
                    try report("\(msg["port"]!) \(msg["pin"]!) \(child.processIdentifier)")
                    guard let config=readLine() else { return }
                    try reply(Data(config.utf8))
                    if soak {
                        DispatchQueue.global().async {
                            if readLine()=="stop" {
                                try? input.fileHandleForWriting.write(contentsOf:Data("{\"stop\":true}\n".utf8))
                            }
                        }
                    }
                case "routeReady":
                    for key in ["exitPID","keeper"] {
                        route[key]=(msg[key] as! NSNumber).intValue
                        if recording { try report(key+" "+String(route[key]!)) }
                    }
                case "watcherReady":
                    if recording { try report("watcher "+String((msg["watcher"] as! NSNumber).intValue)) }
                case "coreReady": try report("coreReady "+String((msg["pid"] as! NSNumber).intValue))
                case "offline": try report("offline")
                case "armed":
                    if soak {
                        if !recording {
                            try report("armed")
                            recording=true
                            for (key,value) in route { try report(key+" "+String(value)) }
                        }
                        try report("watcher "+String((msg["watcher"] as! NSNumber).intValue))
                    }
                    if recording { try report("handler "+String((msg["handler"] as! NSNumber).intValue)) }
                    if !soak { try report("armed") }
                case "ask":
                    let pid=(msg["pid"] as! NSNumber).int32Value
                    let net=msg["network"] as! String
                    let target=AskTarget(path:msg["path"] as! String,host:msg["host"] as! String,port:msg["port"] as! Int,datagram:net=="TCP" ? nil : net)
                    let identity=FirewallIdentity.read(pid:pid,path:target.path)
                    guard (pid==Int32(args[3]) && identity != nil) || (pid==0 && net != "TCP") else { exit(4) }
                    let deny=target.port==8124 || target.port==8444
                    var saved=deny ? [AskRule(target:target,allow:false)] : []
                    if quick {
                        let step=trials[target,default:0]
                        trials[target]=step+1
                        if step==0 {
                            guard let rule=QuickPolicy.add(target,allow:false,pin:nil,saved:[],temporary:[])?.first else { exit(11) }
                            blocks[target]=rule
                        } else if step==1 {
                            guard let old=blocks[target],var updated=QuickPolicy.extend(old,in:[old])?.first,
                                  updated.expires==old.expires?.addingTimeInterval(900) else { exit(12) }
                            // Compress only the lab deadline after checking the actual increment.
                            updated.expires=Date().addingTimeInterval(2)
                            blocks[target]=updated
                        } else if step != 2 || (blocks[target]?.expires ?? .distantFuture)>Date() { exit(13) }
                        guard let block=blocks[target] else { exit(14) }
                        saved=[block]
                    }
                    let result=AskPolicy.resolve(target,pin:identity?.pin,saved:saved,temporary:[],silent:args[2]=="silent")
                    try report(net+" "+(result==nil ? "manual" : (result==true ? "automatic" : "deny")))
                    if target.port==9443 { continue }
                    if result==nil { usleep((resumed || soak) ? 10000 : 220000) }
                    try reply(JSONSerialization.data(withJSONObject:["id":msg["id"]!,"allow":result ?? true]))
                default:break
                }
            }
        }
    }
}
