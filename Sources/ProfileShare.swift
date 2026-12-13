import AppKit
import CoreImage
import SwiftUI

struct ProfileShare: Decodable {
    let host: String
    let outbound: String
    let uri: String?
    let qrJSON: String?
    let requiresIdentity: Bool
    var qrText: String? { uri ?? qrJSON }

    // Integer modules, four-module quiet zone. No external QR service.
    static func code(_ uri: String) -> CGImage? {
        guard uri.utf8.count <= 2300, let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(uri.utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let output = filter.outputImage else { return nil }
        let bounds = output.extent.insetBy(dx: -4, dy: -4)
        let white = CIImage(color: CIColor.white).cropped(to: bounds)
        let qr = output.composited(over: white).transformed(by: CGAffineTransform(scaleX: 6, y: 6))
        let cpu = CIContext(options: [.useSoftwareRenderer: true])
        return cpu.createCGImage(qr, from: qr.extent) ?? CIContext().createCGImage(qr, from: qr.extent)
    }

    @MainActor static func copy(_ text: String?, image: CGImage? = nil, to board: NSPasteboard = .general) -> Bool {
        let item = NSPasteboardItem()
        if let text {
            guard item.setString(text, forType: .string) else { return false }
        } else if let image, let png = NSBitmapImageRep(cgImage: image).representation(using: .png, properties: [:]) {
            guard item.setData(png, forType: .png) else { return false }
        } else { return false }
        item.setData(Data(), forType: .init("org.nspasteboard.ConcealedType"))
        item.setData(Data(), forType: .init("org.nspasteboard.TransientType"))
        board.prepareForNewContents(with: .currentHostOnly)
        guard board.writeObjects([item]) else { return false }
        let generation = board.changeCount
        DispatchQueue.main.asyncAfter(deadline: .now() + 60) {
            if board.changeCount == generation { board.clearContents() }
        }
        return true
    }
}

@MainActor private final class ShareState: ObservableObject {
    @Published var open = false
    @Published var payload: ProfileShare?
    @Published var image: CGImage?
    @Published var message = ""
    @Published var busy = false
    var token = UUID()
    func reset() {
        token = UUID()
        payload = nil
        image = nil
        message = ""
        busy = false
    }
    func copied(_ ok: Bool) { message = ok ? "Copied · clears in 60 s while open" : "Copy failed" }
}

struct ProfileShareButton: View {
    let clientCertificate: Bool
    let load: () async -> ProfileShare?
    @StateObject private var state = ShareState()

    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        Button { state.open = true } label: { Label("Export", systemImage: "square.and.arrow.up") }
            .popover(isPresented: $state.open) {
                VStack(alignment: .leading, spacing: 12) {
                    Text("Export profile").font(.headline)
                    Label("QR and copies include credentials. Share only with trusted devices.",
                          systemImage: "exclamationmark.triangle").foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                    if clientCertificate {
                        Text("QR and URI exclude mTLS. Attach the certificate after import. Full JSON includes the private key.")
                            .font(.callout).foregroundStyle(.orange).fixedSize(horizontal:false, vertical:true)
                    }
                    if let data = state.payload {
                        if let image = state.image {
                            Text(data.uri == nil ? "QR · JSON" : "QR · URI").font(.caption.monospaced())
                            Image(decorative: image, scale: 1).interpolation(.none).resizable()
                                .frame(width: 288, height: 288).frame(maxWidth: .infinity)
                        }
                        VStack(alignment:.leading, spacing:8) {
                            if let uri = data.uri {
                                Button("Copy URI") { state.copied(ProfileShare.copy(uri)) }
                            }
                            if let image = state.image {
                                Button("Copy QR") { state.copied(ProfileShare.copy(nil, image: image)) }
                            }
                            Button(clientCertificate ? "Copy JSON with private key" : "Copy JSON") { state.copied(ProfileShare.copy(data.outbound)) }
                        }
                    } else {
                        Button(state.busy ? "Preparing…" : "Reveal QR & export options") {
                            state.busy = true
                            let id = state.token
                            Task { @MainActor in
                                let result = await load()
                                let payload = result?.requiresIdentity == clientCertificate ? result : nil
                                let image = await Task.detached { payload?.qrText.flatMap(ProfileShare.code) }.value
                                guard state.token == id, state.open else { return }
                                state.busy = false
                                state.payload = payload
                                state.image = image
                                if payload == nil { state.message = "Cannot export this profile" }
                                else if image == nil { state.message = (payload?.qrText?.utf8.count ?? 0) > 2300 ? "Profile too large for QR. Copy JSON instead." : "Could not generate QR. Copy JSON instead." }
                            }
                        }.disabled(state.busy)
                    }
                    if !state.message.isEmpty { Text(LocalizedStringKey(state.message)).font(.caption).foregroundStyle(.secondary) }
                }.padding(16).frame(width: 374).background(NexusTheme.canvas)
                .onDisappear { state.reset() }
                .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in
                    state.open = false
                    state.reset()
                }
            }
    }
}
