// Temporary Dynamic Store entry only on the disposable macOS runner.
// A closed stdin or a dead helper automatically releases the entry.
import Foundation
import SystemConfiguration

guard getuid()==0, CommandLine.arguments.count==2,
      CommandLine.arguments[1]=="github-arm64-dns16",
      CommandLine.arguments[0].hasSuffix("/_temp/gost-lab/DNSDefault16"),
      let store=SCDynamicStoreCreate(nil,"GOST2GO DNS lab" as CFString,nil,nil) else { exit(2) }
let key="State:/Network/Service/GOST2GO-Lab-"+UUID().uuidString+"/DNS"
let policy:[String:Any]=["ServerAddresses":["2001:db8:1::42"],
                         "SupplementalMatchDomains":[""],"SearchOrder":1,
                         "SupplementalMatchOrders":[1],"ServerTimeout":1]
guard SCDynamicStoreAddTemporaryValue(store,key as CFString,policy as CFDictionary) else { exit(3) }
print("ready")
fflush(stdout)
alarm(35)
_ = readLine()
guard SCDynamicStoreRemoveValue(store,key as CFString) else { exit(4) }
