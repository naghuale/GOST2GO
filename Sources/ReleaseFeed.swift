import Foundation
import CryptoKit

struct ReleaseFeed {
    struct Version:Comparable {
        let numbers:[Int]
        let label:String
        init?(_ raw:String) {
            let v=raw.hasPrefix("v") ? String(raw.dropFirst()) : raw
            guard v.range(of:#"^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(-(alpha|beta|rc)\.[0-9]{1,6}(\.[0-9]{1,6}){0,2})?$"#,options:.regularExpression)==v.startIndex..<v.endIndex, !v.isEmpty else {return nil}
            let parts=v.split(separator:"-")
            let suffix=parts.count==2 ? parts[1].split(separator:".") : []
            let rank=["alpha":0,"beta":1,"rc":2]
            var n=parts[0].split(separator:".").compactMap{Int($0)}
            n.append(suffix.isEmpty ? 3 : rank[String(suffix[0])]!)
            n.append(contentsOf:suffix.dropFirst().compactMap{Int($0)})
            while n.count<7 { n.append(0) }
            numbers=n
            label=v
        }
        static func ==(a:Self,b:Self)->Bool { a.numbers==b.numbers }
        static func <(a:Self,b:Self)->Bool { a.numbers.lexicographicallyPrecedes(b.numbers) }
    }
    struct Release:Decodable {
        let tag_name:String
        let draft,prerelease:Bool
        let assets:[Asset]
    }
    struct Asset:Decodable {
        let name:String
        let digest:String?
        let size:Int
    }
    struct Offer {
        let version:Version
        let page:URL
        let zip:URL?
        let hash:String?
        let size:Int
        func verified(_ data:Data)->Bool {
            guard let hash, data.count==size, data.starts(with:[80,75,3,4]) else{return false}
            return SHA256.hash(data:data).map{String(format:"%02x",$0)}.joined()==hash
        }
    }
    let repository:String
    var requestURL:URL { URL(string:"https://api.github.com/repos/"+repository+"/releases?per_page=50")! }
    init?(_ input:String) {
        let parts=input.split(separator:"/",omittingEmptySubsequences:false)
        guard parts.count==2,parts[0].count<=39,parts[1].count<=100,
              parts.allSatisfy({ part in
                  !part.isEmpty && part != "." && part != ".." &&
                  part.allSatisfy{$0.isASCII && ($0.isLetter || $0.isNumber || "._-".contains($0))}
              }) else {return nil}
        repository=input
    }
    func latest(_ data:Data,current:String,includePreview:Bool)throws->Offer? {
        guard let installed=Version(current) else {throw URLError(.cannotParseResponse)}
        let items=try JSONDecoder().decode([Release].self,from:data)
        var best:Offer?
        for item in items where !item.draft {
            guard let version=Version(item.tag_name),version > (best?.version ?? installed),
                  includePreview || (!item.prerelease && !version.label.contains("-")) else {continue}
            let base="https://github.com/"+repository+"/releases/"
            let page=URL(string:base+"tag/"+item.tag_name)!
            let name="GOST2GO-"+version.label+".zip"
            let asset=item.assets.first{$0.name==name}
            var zip:URL?
            var hash:String?
            if let asset, (1...67108864).contains(asset.size),let digest=asset.digest,
               digest.count==71,digest.hasPrefix("sha256:"),digest.dropFirst(7).allSatisfy({$0.isHexDigit}) {
                hash=String(digest.dropFirst(7)).lowercased()
                zip=URL(string:base+"download/"+item.tag_name+"/"+name)
            }
            best=Offer(version:version,page:page,zip:zip,hash:hash,size:asset?.size ?? 0)
        }
        return best
    }
}

final class ReleaseTransport:NSObject,URLSessionTaskDelegate,@unchecked Sendable {
    static func allowed(_ url:URL)->Bool {
        guard url.scheme=="https",url.user==nil,url.password==nil,url.port==nil,let host=url.host else{return false}
        return ["api.github.com","github.com","release-assets.githubusercontent.com","objects.githubusercontent.com"].contains(host)
    }
    func urlSession(_ session:URLSession,task:URLSessionTask,willPerformHTTPRedirection response:HTTPURLResponse,
                    newRequest request:URLRequest,completionHandler:@escaping(URLRequest?)->Void) {
        completionHandler(request.url.map(Self.allowed)==true ? request : nil)
    }
    func fetch(_ url:URL,maxBytes:Int) async throws -> Data {
        guard Self.allowed(url) else {throw URLError(.badURL)}
        let c=URLSessionConfiguration.ephemeral
        c.httpCookieStorage=nil
        c.urlCredentialStorage=nil
        c.timeoutIntervalForRequest=15
        c.timeoutIntervalForResource=90
        let session=URLSession(configuration:c,delegate:self,delegateQueue:nil)
        defer {session.invalidateAndCancel()}
        var request=URLRequest(url:url)
        request.setValue("GOST2GO-macOS",forHTTPHeaderField:"User-Agent")
        let (bytes,response)=try await session.bytes(for:request)
        guard (response as? HTTPURLResponse)?.statusCode==200,response.expectedContentLength<=maxBytes else{throw URLError(.badServerResponse)}
        var result=Data()
        for try await byte in bytes {
            guard result.count<maxBytes else{throw URLError(.dataLengthExceedsMaximum)}
            result.append(byte)
        }
        return result
    }
}
