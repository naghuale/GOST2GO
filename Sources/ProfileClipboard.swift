import AppKit
import UniformTypeIdentifiers
import ImageIO
import Vision

enum ProfileClipboard {
    enum Failure: LocalizedError {
        case empty, multiple, tooLarge, format, imageSize, imageFormat, noCode, unreadable
        var errorDescription: String? {
            switch self {
            case .empty: return "Clipboard is empty"
            case .multiple: return "Select one profile or crop the image to a single QR code"
            case .tooLarge: return "Profile exceeds 64 KiB"
            case .format: return "Expected a proxy URI, Xray JSON or a QR image"
            case .imageSize: return "Image exceeds 16 MiB or 32 megapixels"
            case .imageFormat: return "Choose a single PNG, JPEG or TIFF image"
            case .noCode: return "No QR code detected. Try a clearer crop."
            case .unreadable: return "Unable to decode QR code"
            }
        }
    }

    private static let imageLimit = 16 * 1024 * 1024
    enum Input {
        case text(String), image(Data), file(URL)

        // Called on the review queue. Never open a URL found inside a QR code.
        func resolve() throws -> String {
            let input: String
            switch self {
            case .text(let value): input = value
            case .image(let bytes): input = try decode(bytes)
            case .file(let url):
                guard url.isFileURL, let info = try? url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
                      info.isRegularFile == true, let size = info.fileSize else { throw Failure.imageFormat }
                guard size <= imageLimit else { throw Failure.imageSize }
                let handle = try FileHandle(forReadingFrom: url)
                defer { try? handle.close() }
                guard let bytes = try handle.read(upToCount: imageLimit + 1) else { throw Failure.imageFormat }
                if ["txt","json","conf"].contains(url.pathExtension.lowercased()) {
                    guard bytes.count <= 65536 else { throw Failure.tooLarge }
                    guard let text = String(data:bytes,encoding:.utf8) else { throw Failure.format }
                    input = text
                } else { input = try decode(bytes) }
            }
            guard input.utf8.count <= 65536 else { throw Failure.tooLarge }
            guard !input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { throw Failure.empty }
            return input
        }
    }

    @MainActor static func read(from board: NSPasteboard) throws -> Input {
        guard let items = board.pasteboardItems, let item = items.first else { throw Failure.empty }
        guard items.count == 1 else { throw Failure.multiple }
        let json = NSPasteboard.PasteboardType(UTType.json.identifier)
        let formats: [NSPasteboard.PasteboardType] = [.png, .init(UTType.jpeg.identifier), .tiff]
        if let type = formats.first(where: { item.types.contains($0) }) {
            guard let data = item.data(forType: type) else { throw Failure.imageFormat }
            guard data.count <= imageLimit else { throw Failure.imageSize }
            return .image(data)
        }
        if item.types.contains(json) {
            guard let data = item.data(forType: json) else { throw Failure.format }
            guard data.count <= 65536 else { throw Failure.tooLarge }
            guard let text = String(data: data, encoding: .utf8) else { throw Failure.format }
            return .text(text)
        }
        guard let text = item.string(forType: .string) else { throw Failure.format }
        return .text(text)
    }

    private static func decode(_ data: Data) throws -> String {
        guard data.count <= imageLimit else { throw Failure.imageSize }
        let options = [kCGImageSourceShouldCache: false] as CFDictionary
        guard let source = CGImageSourceCreateWithData(data as CFData, options),
              let type = CGImageSourceGetType(source) as String?,
              [UTType.png.identifier, UTType.jpeg.identifier, UTType.tiff.identifier].contains(type),
              CGImageSourceGetCount(source) == 1,
              let info = CGImageSourceCopyPropertiesAtIndex(source, 0, options) as? [CFString:Any],
              let w = info[kCGImagePropertyPixelWidth] as? Int,
              let h = info[kCGImagePropertyPixelHeight] as? Int,
              w > 0, h > 0 else { throw Failure.imageFormat }
        guard w <= 32_000_000 / h else { throw Failure.imageSize }
        let settings: [CFString:Any] = [kCGImageSourceCreateThumbnailFromImageAlways: true,
                                      kCGImageSourceCreateThumbnailWithTransform: true,
                                      kCGImageSourceThumbnailMaxPixelSize: 3072]
        guard let image = CGImageSourceCreateThumbnailAtIndex(source, 0, settings as CFDictionary)
        else { throw Failure.imageFormat }
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        do { try VNImageRequestHandler(cgImage: image).perform([request]) }
        catch { throw Failure.unreadable }
        let codes = request.results ?? []
        guard !codes.isEmpty else { throw Failure.noCode }
        guard codes.count == 1 else { throw Failure.multiple }
        guard let payload = codes[0].payloadStringValue else { throw Failure.unreadable }
        return payload
    }
}
