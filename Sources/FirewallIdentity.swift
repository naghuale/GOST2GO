import Foundation
import Security
import Darwin

struct FirewallIdentity:Equatable {
    struct ProcessInfo:Equatable {
        let pid:Int32
        let path:String
        let start:UInt64
        let parent:Int32
        let signature:String
        let identifier:String
        let team:String
        let hash:String

        var pin:String? {
            guard signature=="valid", !hash.isEmpty else { return nil }
            return hash
        }
        var summary:String {
            [signature,team,identifier].filter { !$0.isEmpty }.joined(separator:" · ")
        }
    }
    let source:ProcessInfo
    let parent:ProcessInfo?
    var pin:String? {
        guard let child=source.pin,let parent,let owner=parent.pin else { return nil }
        return child+":"+owner+":"+parent.path
    }

    private static func info(_ pid:Int32)->(String,UInt64,Int32)? {
        var b=proc_bsdinfo()
        let n=Int32(MemoryLayout<proc_bsdinfo>.size)
        var path=[CChar](repeating:0,count:4096)
        guard pid>0,proc_pidinfo(pid,PROC_PIDTBSDINFO,0,&b,n)==n,
              proc_pidpath(pid,&path,4096)>0 else { return nil }
        return (String(cString:path),b.pbi_start_tvsec*1000000+b.pbi_start_tvusec,Int32(b.pbi_ppid))
    }

    private static func inspect(_ pid:Int32)->ProcessInfo? {
        guard let before=info(pid) else { return nil }
        let flags=SecCSFlags(rawValue:0)
        var guest:SecCode?
        var code:SecStaticCode?
        var details:CFDictionary?
        var state="unknown",identifier="",team="",hash=""
        if SecCodeCopyGuestWithAttributes(nil,[kSecGuestAttributePid as String:NSNumber(value:pid)] as CFDictionary,flags,&guest)==errSecSuccess,
           let guest,SecCodeCopyStaticCode(guest,flags,&code)==errSecSuccess,let code {
            let status=SecCodeCheckValidity(guest,flags,nil)
            if status==errSecCSUnsigned { state="unsigned" }
            else if status != errSecSuccess { state="invalid" }
            else if SecCodeCopySigningInformation(code,SecCSFlags(rawValue:kSecCSSigningInformation),&details)==errSecSuccess,
                    let dict=details as? [String:Any] {
                identifier=dict[kSecCodeInfoIdentifier as String] as? String ?? ""
                team=dict[kSecCodeInfoTeamIdentifier as String] as? String ?? ""
                if let digest=dict[kSecCodeInfoUnique as String] as? Data {
                    hash=digest.map { String(format:"%02x",$0) }.joined()
                }
                if let bits=dict[kSecCodeInfoFlags as String] as? NSNumber {
                    state=(bits.uint32Value & 2) != 0 ? "ad hoc" : "valid"
                }
            }
        }
        guard let after=info(pid),before==after else { return nil }
        return ProcessInfo(pid:pid,path:before.0,start:before.1,parent:before.2,signature:state,
                           identifier:identifier,team:team,hash:hash)
    }

    static func read(pid:Int32,path:String)->Self? {
        guard let source=inspect(pid),source.path==path else { return nil }
        let parent=inspect(source.parent)
        guard let current=info(pid),current==(path,source.start,source.parent) else { return nil }
        return Self(source:source,parent:parent)
    }
}
