// Temporary lower-priority DNS for a simulated change of underlying network.
// The service disappears on EOF, process death or the watchdog deadline.
import Foundation
import SystemConfiguration

guard getuid()==0, CommandLine.arguments.count==2,
      CommandLine.arguments[1]=="github-arm64-dns18",
      CommandLine.arguments[0].hasSuffix("/_temp/gost-lab/DNSNetwork18"),
      let store=SCDynamicStoreCreate(nil,"GOST2GO DNS lab" as CFString,nil,nil) else { exit(2) }
let key="State:/Network/Service/GOST2GO-Lab-"+UUID().uuidString+"/DNS"
let policy:[String:Any]=["ServerAddresses":["192.0.2.42"],
                         "SupplementalMatchDomains":[""],"SearchOrder":50,
                         "SupplementalMatchOrders":[50],"ServerTimeout":1]
guard SCDynamicStoreAddTemporaryValue(store,key as CFString,policy as CFDictionary) else { exit(3) }
alarm(60)
print("ready")
fflush(stdout)
_ = readLine()
guard SCDynamicStoreRemoveValue(store,key as CFString) else { exit(4) }
