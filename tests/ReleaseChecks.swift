import Foundation
import CryptoKit

@main enum ReleaseChecks {
    static func main() throws {
        let repo=ReleaseFeed("fixture/client")!
        let bytes=Data([80,75,3,4,0])
        let hash=SHA256.hash(data:bytes).map{String(format:"%02x",$0)}.joined()
        func item(_ v:String,_ draft:Bool=false,_ digest:String?=nil)->[String:Any] {
            ["tag_name":"v"+v,"draft":draft,"prerelease":v.contains("-"),
             "assets":[["name":"GOST2GO-"+v+".zip","size":bytes.count,"digest":digest ?? "sha256:"+hash]]]
        }
        let json=try JSONSerialization.data(withJSONObject:[item("0.5.0-alpha.100"),item("0.5.0-alpha.99"),item("0.6.0",true),item("0.5.0-alpha.9")])
        let offer=try repo.latest(json,current:"0.5.0-alpha.73",includePreview:true)!
        precondition(offer.version.label=="0.5.0-alpha.100")
        let stable=try repo.latest(json,current:"0.5.0-alpha.73",includePreview:false)
        precondition(stable==nil)
        let final=try repo.latest(JSONSerialization.data(withJSONObject:[item("0.5.0")]),current:"0.5.0-rc.2",includePreview:false)
        precondition(final?.version.label=="0.5.0")
        precondition(offer.verified(bytes) && !offer.verified(Data([80,75,3,4,1])))
        precondition(ReleaseFeed("../abc")==nil && ReleaseFeed("owner/repo?x")==nil)
        precondition(!ReleaseTransport.allowed(URL(string:"https://github.com.invalid/")!))
        let malformed=try repo.latest(JSONSerialization.data(withJSONObject:[item("0.5.1",false,"invalid")]),current:"0.5.0",includePreview:false)
        precondition(malformed?.zip==nil)
        print("PASS 7 local release checks")
    }
}
