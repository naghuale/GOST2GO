import AppKit
@main enum ShareRoundtrip {
    @MainActor static func main() throws {
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at:folder,withIntermediateDirectories:false)
        defer { try? FileManager.default.removeItem(at:folder) }
        let payload = try JSONDecoder().decode(ProfileShare.self, from:FileHandle.standardInput.readDataToEndOfFile())
        guard let uri = payload.uri, let qr = ProfileShare.code(uri) else { fatalError("URI/QR") }
        for (ext,value) in [("txt",uri),("json",payload.outbound),("png",uri)] {
            let image = ext == "png"
            precondition(ProfileShare.copy(image ? nil : value,image:image ? qr : nil,to:board))
            let restored = try ProfileClipboard.read(from:board).resolve()
            precondition(restored == value)
            let file = folder.appendingPathComponent("profile."+ext)
            try (image ? board.data(forType:.png)! : Data(value.utf8)).write(to:file)
            let fromDisk = try ProfileClipboard.Input.file(file).resolve()
            precondition(fromDisk == value)
            print("PASS private pasteboard and file",ext)
        }
    }
}
