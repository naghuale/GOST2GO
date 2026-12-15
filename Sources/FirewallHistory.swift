import Foundation
import Darwin

struct FirewallHistory {
    struct Block: Codable {
        let time:Date
        let name,host,network,reason:String
        let port:Int
        let pid:Int32
        let silent,tun:Bool
    }
    let directory:URL
    private var file:URL { directory.appendingPathComponent("blocked-v1.json") }
    init(root:URL = FileManager.default.urls(for:.applicationSupportDirectory,in:.userDomainMask)[0]) {
        directory=root.appendingPathComponent("GOST2GO/Firewall",isDirectory:true)
    }
    private func prepare() throws {
        let fm=FileManager.default
        try fm.createDirectory(at:directory,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
        let attrs=try fm.attributesOfItem(atPath:directory.path)
        guard attrs[.type] as? FileAttributeType == .typeDirectory,
              (attrs[.ownerAccountID] as? NSNumber)?.uint32Value==getuid(),
              let mode=attrs[.posixPermissions] as? NSNumber,mode.intValue & 0o077 == 0
        else { throw CocoaError(.fileWriteNoPermission) }
    }
    func load() throws -> [Block] {
        guard FileManager.default.fileExists(atPath:file.path) else { return [] }
        try prepare()
        let attrs=try FileManager.default.attributesOfItem(atPath:file.path)
        guard attrs[.type] as? FileAttributeType == .typeRegular,
              let size=attrs[.size] as? NSNumber,size.intValue<1024*1024 else { throw CocoaError(.fileReadCorruptFile) }
        return Array(try JSONDecoder().decode([Block].self,from:Data(contentsOf:file)).prefix(128))
    }
    func save(_ blocks:[Block]) throws {
        try prepare()
        let tmp=directory.appendingPathComponent(UUID().uuidString)
        let data=try JSONEncoder().encode(Array(blocks.prefix(128)))
        let fd=open(tmp.path,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0o600)
        guard fd>=0 else { throw CocoaError(.fileWriteUnknown) }
        let handle=FileHandle(fileDescriptor:fd,closeOnDealloc:true)
        defer { try? FileManager.default.removeItem(at:tmp) }
        try handle.write(contentsOf:data)
        try handle.close()
        guard rename(tmp.path,file.path)==0 else { throw CocoaError(.fileWriteUnknown) }
    }
    func clear() throws {
        if FileManager.default.fileExists(atPath:file.path) {
            try prepare()
            try FileManager.default.removeItem(at:file)
        }
    }
}
