import Foundation
@main struct HistoryLab {
    static func main() throws {
        let root=FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let store=FirewallHistory(root:root)
        defer { try? FileManager.default.removeItem(at:root) }
        let rows=(0...128).map { i in
            FirewallHistory.Block(time:Date(),name:"Fixture",host:"example.invalid",network:"UDP",
                reason:"blocked",port:443+i,pid:42,silent:true,tun:true)
        }
        try store.save(rows)
        let restored=try FirewallHistory(root:root).load()
        precondition(restored.count==128 && restored.first?.port==443 && restored.last?.port==570)
        let file=store.directory.appendingPathComponent("blocked-v1.json")
        let attrs=try FileManager.default.attributesOfItem(atPath:file.path)
        precondition((attrs[.posixPermissions] as? NSNumber)?.intValue==0o600)
        try store.clear()
        let after=try store.load()
        precondition(after.isEmpty && !FileManager.default.fileExists(atPath:file.path))
        print("PASS 128 blocks, reload, 0600, clear")
    }
}
