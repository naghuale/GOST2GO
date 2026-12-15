import Foundation
import Darwin

// Disposable parent of the real ASK worker. SIGKILL closes its command pipe.
@main struct FirewallControl {
    static func main() throws {
        let args=CommandLine.arguments
        let child=Process(), input=Pipe(), events=Pipe()
        child.executableURL=URL(fileURLWithPath:"/usr/bin/python3")
        child.arguments=["-IBu",args[1],"worker","--transparent"]
        child.standardInput=input
        child.standardOutput=events
        try child.run()
        func reply(_ data:Data) throws {
            try input.fileHandleForWriting.write(contentsOf:data+Data([10]))
        }
        var buffer=Data()
        while true {
            let bytes=events.fileHandleForReading.availableData
            if bytes.isEmpty { exit(3) }
            buffer.append(bytes)
            while let end=buffer.firstIndex(of:10) {
                let line=Data(buffer[..<end])
                buffer.removeSubrange(...end)
                let msg=try JSONSerialization.jsonObject(with:line) as! [String:Any]
                switch msg["event"] as? String {
                case "ready":
                    print("\(msg["port"]!) \(msg["pin"]!) \(child.processIdentifier)")
                    fflush(stdout)
                    guard let config=readLine() else { return }
                    try reply(Data(config.utf8))
                case "armed": print("armed")
                case "ask":
                    let pid=(msg["pid"] as! NSNumber).int32Value
                    let target=AskTarget(path:msg["path"] as! String,host:msg["host"] as! String,port:msg["port"] as! Int)
                    let identity=FirewallIdentity.read(pid:pid,path:target.path)
                    guard pid==Int32(args[3]),identity != nil else { print("unverified PID \(pid)"); fflush(stdout); exit(4) }
                    let result=AskPolicy.resolve(target,pin:identity?.pin,saved:[],temporary:[],silent:args[2]=="silent")
                    print(result==true ? "automatic" : "manual")
                    fflush(stdout)
                    if target.port==9443 { continue } // Simulate a controller stalled before reply.
                    let answer=result ?? (target.port==443)
                    try reply(JSONSerialization.data(withJSONObject:["id":msg["id"]!,"allow":answer]))
                default:break
                }
                fflush(stdout)
            }
        }
    }
}
