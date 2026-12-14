import SwiftUI
import AppKit

final class MultiSession: ObservableObject {
    struct Node: Decodable {
        let kind, host: String
        let port: Int
    }
    enum Phase { case empty, reading, invalid, reviewed, starting, listening, stopping, failed }
    @Published var open = false
    @Published private(set) var phase = Phase.empty
    @Published private(set) var node: Node?
    private var payload = Data()
    private var pipe: Pipe?
    private var process: Process?
    var editable: Bool { [.empty, .invalid, .reviewed, .failed].contains(phase) }
    private var script: String { Bundle.main.path(forResource:"multi",ofType:"py") ?? "" }

    func clear() {
        guard editable else { return }
        node = nil
        payload = Data()
        phase = .empty
    }

    func review(_ input: ProfileClipboard.Input?, model: ControlModel) {
        guard editable else { return }
        clear()
        phase = .reading
        DispatchQueue.global(qos:.userInitiated).async {
            do {
                guard let input else { throw ProfileClipboard.Failure.empty }
                let data = try JSONEncoder().encode(input.resolve()) + Data([10])
                let output = try model.invoke("/usr/bin/python3",["-IB",self.script,"preview"],
                                              input:String(decoding:data,as:UTF8.self))
                let item = try JSONDecoder().decode(Node.self,from:Data(output.utf8))
                DispatchQueue.main.async {
                    self.node = item
                    self.payload = data
                    self.phase = .reviewed
                }
            } catch { DispatchQueue.main.async { self.phase = .invalid } }
        }
    }

    func start(_ pin: String) {
        guard editable, node != nil, !pin.isEmpty else { return }
        let p = Process(), input = Pipe(), output = Pipe()
        p.executableURL = URL(fileURLWithPath:"/usr/bin/python3")
        p.arguments = ["-IB",script,"run",pin]
        p.standardInput = input
        p.standardOutput = output
        p.standardError = FileHandle.nullDevice
        pipe = input
        process = p
        phase = .starting
        let bytes = payload
        DispatchQueue.global(qos:.userInitiated).async {
            do {
                try p.run()
                try input.fileHandleForWriting.write(contentsOf:bytes)
                if output.fileHandleForReading.availableData == Data("ready\n".utf8) {
                    DispatchQueue.main.async {
                        if self.phase == .starting { self.phase = .listening }
                    }
                }
                p.waitUntilExit()
            } catch {
                try? input.fileHandleForWriting.close()
                if p.isRunning { p.waitUntilExit() }
            }
            DispatchQueue.main.async {
                self.phase = self.phase == .stopping ? .reviewed : .failed
                self.pipe = nil
                self.process = nil
            }
        }
    }

    func stop() {
        guard phase == .listening else { return }
        phase = .stopping
        try? pipe?.fileHandleForWriting.close()
    }
}

struct MultiProtocolButton: View {
    @ObservedObject var model: ControlModel
    @ObservedObject var session: MultiSession
    @Environment(\.locale) private var locale
    private func tr(_ en:String,_ ru:String) -> String {
        locale.language.languageCode?.identifier == "ru" ? ru : en
    }
    private var pin:String { model.engines["sing-box"]?.pin ?? "" }
    private var status:String {
        switch session.phase {
        case .empty: return tr("Paste a URI, QR image or WireGuard .conf","Вставьте URI, QR или файл WireGuard .conf")
        case .reading: return tr("Reading…","Чтение…")
        case .invalid: return tr("Invalid or unsupported profile","Ошибочный или неподдерживаемый профиль")
        case .reviewed: return tr("Profile parsed","Профиль разобран")
        case .starting: return tr("Starting…","Запуск…")
        case .listening: return tr("Listening · remote path unverified","Порт открыт · выход не проверен")
        case .stopping: return tr("Stopping…","Остановка…")
        case .failed: return tr("Check core, profile and port 19182","Проверьте ядро, профиль и порт 19182")
        }
    }
    private func tile(_ kind:String,_ title:String,_ detail:String,_ symbol:String) -> some View {
        let active = session.node?.kind == kind
        let tint = active ? NexusTheme.signal : NexusTheme.accent
        return VStack(spacing:8) {
            Image(systemName:symbol).font(.title2).foregroundStyle(tint)
                .shadow(color:tint.opacity(active ? 0.9 : 0.4),radius:6)
            Text(verbatim:title).font(.headline)
            Text(verbatim:detail).font(.caption.monospaced()).foregroundStyle(tint)
        }.frame(maxWidth:.infinity).padding(10).nexusPanel()
            .overlay(RoundedRectangle(cornerRadius:10).stroke(tint.opacity(active ? 1 : 0.12)))
    }
    var body: some View {
        Button { session.open = true } label: {
            Label("Multi", systemImage:session.phase == .listening ? "waveform.circle.fill" : "circle.hexagongrid")
        }.neonEdge().sheet(isPresented:$session.open) {
            VStack(alignment:.leading,spacing:16) {
                HStack {
                    Label("Multi-Protocol",systemImage:"point.3.connected.trianglepath.dotted").font(.title2.bold())
                    Spacer()
                    Text(verbatim:"sing-box · "+(pin.isEmpty ? "—" : pin)).font(.body.monospaced())
                }.foregroundStyle(NexusTheme.accent)
                HStack {
                    tile("hysteria2","Hysteria2","QUIC","bolt.horizontal.circle")
                    tile("tuic","TUIC","QUIC","waveform.path.ecg")
                    tile("wireguard","WireGuard","UDP","shield.lefthalf.filled")
                    tile("vless","REALITY","VLESS · TCP","lock.shield")
                }
                Text(tr("Memory only. Independent of Smart, TUN and System Proxy. Closing this panel keeps the listener running until Stop or app exit.",
                        "Только в памяти. Отдельно от Smart, TUN и системного прокси. После закрытия панели порт работает до остановки или выхода из приложения."))
                    .foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
                HStack {
                    Button(tr("Paste","Вставить")) { session.review(try? ProfileClipboard.read(from:.general),model:model) }
                    Button(tr("File…","Файл…")) {
                        let dialog = NSOpenPanel()
                        dialog.allowsMultipleSelection = false
                        if dialog.runModal() == .OK, let url = dialog.url { session.review(.file(url),model:model) }
                    }
                    Spacer()
                    Button(tr("Clear","Очистить")) { session.clear() }
                }.disabled(!session.editable)
                VStack(alignment:.leading,spacing:10) {
                    Text(verbatim:status).foregroundStyle([.invalid,.failed].contains(session.phase) ? Color.orange : NexusTheme.signal)
                    if let n = session.node {
                        Text(verbatim:"\(n.kind.uppercased())  ·  \(n.host)  ·  \(n.port)").textSelection(.enabled)
                    }
                    Text(verbatim:"SOCKS5 + HTTP   127.0.0.1:19182").foregroundStyle(NexusTheme.accent)
                }.font(.body.monospaced()).frame(maxWidth:.infinity,alignment:.leading).padding().nexusPanel()
                HStack {
                    if pin.isEmpty { Text(tr("Pin sing-box in Settings","Выберите sing-box в настройках")) }
                    Spacer()
                    Button(tr("Done","Готово")) { session.open = false }
                    if session.phase == .listening {
                        Button(tr("Stop","Остановить")) { session.stop() }.neonEdge()
                    } else {
                        Button(tr("Start","Запустить")) { session.start(pin) }.neonEdge()
                            .disabled(!session.editable || session.node == nil || pin.isEmpty)
                    }
                }
            }.padding(22).frame(width:610).background(NexusTheme.canvas)
        }
    }
}
