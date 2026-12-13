import SwiftUI
import AppKit
import Combine

private final class ConfigurationEditorState: ObservableObject {
    @Published var draft = "[Rule]\nFINAL,PROXY\n"
    @Published var report = "Not validated"
    @Published var checking = false
    @Published var loaded = false
    @Published var templates = false
    @Published var geo = false
    @Published var sites = false
    @Published var dns = false
    @Published var port = "443"
    @Published var network = "tcp"
    @Published var previous: String?
    @Published var inserted = ""
    @Published var presetName = ""
    @Published var destination = ""
    @Published var decision = ""
    @Published var original = ""
    @Published var compare = false
}

struct ConfigurationView: View {
    @ObservedObject var model: ControlModel
    @StateObject private var previewPolicy=PolicySheet()
    @StateObject private var editor = ConfigurationEditorState()
    private var draft: String { get { editor.draft } nonmutating set { editor.draft = newValue } }
    private var report: String { get { editor.report } nonmutating set { editor.report = newValue } }
    private var checking: Bool { get { editor.checking } nonmutating set { editor.checking = newValue } }
    private var loaded: Bool { get { editor.loaded } nonmutating set { editor.loaded = newValue } }
    var file: URL { model.home.appendingPathComponent("routing.conf") }
    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Spacer()
                Button { editor.sites = true } label: { Label("GEOSITE",systemImage:"square.stack.3d.up") }
                    .disabled(checking || !loaded)
                    .sheet(isPresented:$editor.sites) {
                        GeoSiteRules(model:model,original:draft) { updated in
                            editor.previous = draft
                            editor.inserted = updated
                            draft = updated
                            editor.decision = ""
                            report = uiText("GEOSITE added · Draft only")
                            editor.sites = false
                        }
                    }
                Button { editor.dns = true } label: { Label("DNS",systemImage:"network") }
                    .disabled(checking || !loaded)
                    .sheet(isPresented:$editor.dns) {
                        DNSManager(model:model,original:draft) { updated in
                            editor.previous = draft
                            editor.inserted = updated
                            draft = updated
                            editor.decision = ""
                            report = uiText("DNS updated · Draft only")
                            editor.dns = false
                        }
                    }
                Button { editor.geo = true } label: { Label("GEOIP & DNS", systemImage: "globe") }
                    .disabled(checking || !loaded)
                    .sheet(isPresented: $editor.geo) {
                        GeoRules(model: model, original: draft) { updated in
                            editor.previous = draft
                            editor.inserted = updated
                            draft = updated
                            editor.decision = ""
                            report = "GEOIP added before FINAL · Draft only"
                        }
                    }
                Button { editor.templates = true } label: { Label("Templates", systemImage: "square.grid.2x2") }
                    .disabled(checking || !loaded)
                    .sheet(isPresented: $editor.templates) {
                        RuleTemplates { text, host in
                            editor.previous = draft
                            editor.inserted = text
                            draft = text
                            editor.destination = host
                            report = "Template loaded · inspect the example or edit the draft before saving."
                            editor.templates = false
                        }
                    }
                Spacer()
                Menu {
                    ForEach(["PROXY", "REJECT", "DIRECT"], id: \.self) { action in
                        Button(uiText("Import as ") + action + "…") { importSet(action) }
                    }
                } label: { Label("Local RULE-SET", systemImage: "list.bullet.rectangle") }
                    .fixedSize().disabled(checking || !loaded)
            }
            HStack {
                Text("Ordered rules / DIRECT · PROXY · REJECT").font(.caption.monospaced()).foregroundStyle(NexusTheme.accent)
                Spacer()
                if let previous = editor.previous, draft == editor.inserted {
                    Button("Restore previous draft") {
                        draft = previous
                        editor.previous = nil
                        report = "Draft restored · not applied"
                    }.disabled(checking)
                }
            }
                    HStack(spacing: 12) {
                VStack(alignment: .leading) {
                    Label("Rule editor", systemImage: "doc.text").font(.headline)
                    TextEditor(text: $editor.draft).autocorrectionDisabled().font(NexusTheme.metric)
                        .scrollContentBackground(.hidden).padding(6).background(NexusTheme.canvas)
                        .disabled(checking || !loaded)
                }.padding(12).frame(maxWidth: .infinity).nexusPanel()
                policyPanel
            }
            .onChange(of: editor.network) { _, _ in editor.decision = ""; report = "Transport changed · inspect again" }
            .onChange(of: editor.port) { _, _ in editor.decision = ""; report = "Port changed · inspect again" }
            .onChange(of: editor.destination) { _, _ in
                if !editor.decision.isEmpty { report = "Destination changed · inspect again" }
                editor.decision = ""
            }
            .onChange(of: editor.draft) { _, _ in
                if !editor.decision.isEmpty { report = "Draft changed · inspect again" }
                editor.decision = ""
            }
            HStack {
                Button("Reload from disk") { load() }.disabled(checking)
                Button("Import file…") { let panel = NSOpenPanel(); panel.allowsMultipleSelection = false; if panel.runModal() == .OK, let url = panel.url { do { draft = try String(contentsOf: url, encoding: .utf8); report = "Imported draft; not applied"; loaded = true } catch { report = error.localizedDescription } } }.disabled(checking)
                Button("Validate") { validate(false) }.disabled(checking || !loaded)
                Button("Save for next start") { validate(true) }.buttonStyle(CyberButton(kind: .primary)).disabled(model.engines["xray"]?.entry != nil || checking || !loaded || model.busy || model.tun || model.engines["xray"]?.active != false)
            }
            HStack {
                TextField("New preset name", text: $editor.presetName).nexusInput()
                Button("Save as preset") { model.configAction("preset-save", name: editor.presetName, draft: draft) }
                    .disabled(checking || !loaded || editor.presetName.isEmpty || model.busy || model.tun || model.engines["xray"]?.active != false)
                Text(model.activeConfig).foregroundStyle(.secondary)
            }
            HStack {
                TextField("Destination host or IP", text: $editor.destination).nexusInput()
                Picker("Network", selection: $editor.network) {
                    Text("TCP").tag("tcp")
                    Text("UDP").tag("udp")
                }.labelsHidden().pickerStyle(.segmented).frame(width: 108)
                TextField("Port", text: $editor.port).nexusInput().frame(width: 76)
                Button("Inspect") { validate(false, destination: editor.destination) }.disabled(checking || !loaded || editor.destination.isEmpty)
                Button { previewPolicy.shown=true } label: { Image(systemName:"scope").accessibilityLabel("Policy Simulator") }
                    .help("Policy Simulator")
                    .sheet(isPresented:$previewPolicy.shown) { PolicySimulator(model:model,draft:draft,host:editor.destination,port:editor.port,network:editor.network) }
                Text("OFFLINE / DRAFT").font(.caption.monospaced()).foregroundStyle(NexusTheme.accent)
            }
            Text(model.engines["xray"]?.entry != nil ? "Disable Proxy Chain in Overview before applying routing rules." : "PROXY uses your server. DIRECT bypasses it. REJECT blocks the request. Rules apply on the next start.").font(.caption).foregroundStyle(.secondary)
            ScrollView { Text(report).font(.caption.monospaced()).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }.padding(10).frame(height: 65).nexusPanel()
        }.padding(28).onAppear { load(); model.command() }
        .onChange(of: model.ruleRequest) { _, request in
            guard let request else { return }
            model.ruleRequest = nil
            model.station.destination = nil
            guard loaded, !checking else { return }
            if request == .templates { editor.templates = true }
            if request == .validate { validate(false) }
        }.onChange(of: model.configRevision) { _, _ in report = "Active preset changed; reload explicitly to replace draft" }
    }
    private var policyPanel: some View {
        VStack {
            Picker("", selection: $editor.compare) {
                Text("Routing graph").tag(false)
                Text("Last loaded").tag(true)
            }.labelsHidden().pickerStyle(.segmented)
            if editor.compare {
                ScrollView {
                    Text(editor.original).font(NexusTheme.metric).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
                }.frame(maxHeight: .infinity)
            } else {
                VStack(spacing: 6) {
                    Text((editor.destination.isEmpty ? uiText("Destination") : editor.destination) + " · " + editor.network.uppercased() + " " + editor.port).lineLimit(1).truncationMode(.middle)
                    Image(systemName: "arrow.down")
                    Text("Ordered rules").padding(6).nexusPanel()
                    Image(systemName: "arrow.down")
                    Text(editor.decision.isEmpty ? "Inspect draft below" : editor.decision)
                        .bold().foregroundStyle(editor.decision == "REJECT" || editor.decision.hasPrefix("No DNS") ? Color.orange : NexusTheme.accent)
                }.font(NexusTheme.metric).frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(SignalGrid())
            }
        }.padding(12).frame(maxWidth: .infinity).nexusPanel()
    }
    private func importSet(_ action: String) {
        let panel = NSOpenPanel()
        panel.prompt = "Add to draft"
        panel.message = "One match per line, e.g. DOMAIN-SUFFIX,example.org. CIDR requires no-resolve."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        guard let script = Bundle.main.path(forResource: "configui", ofType: "py") else { return }
        let original = draft
        checking = true
        DispatchQueue.global(qos: .userInitiated).async {
            let result = Result {
                try model.invoke("/usr/bin/python3", ["-I", "-B", script, "import-set", action, url.path], input: original)
            }
            DispatchQueue.main.async {
                checking = false
                guard draft == original else { report = "Draft changed. Retry import."; return }
                switch result {
                case .success(let updated):
                    draft = updated + "\n"
                    report = "Local RULE-SET added · " + action + " · draft only"
                case .failure(let error): report = error.localizedDescription
                }
            }
        }
    }

    func load() {
        do { if FileManager.default.fileExists(atPath: file.path) { draft = try String(contentsOf: file, encoding: .utf8) } else { draft = "[Rule]\nFINAL,PROXY\n" }; editor.original = draft; loaded = true; report = "Draft loaded; not validated" } catch { loaded = false; report = error.localizedDescription }
    }
    func validate(_ save: Bool, destination: String? = nil) {
        guard let script = Bundle.main.path(forResource: "configui", ofType: "py") else { report = "Missing config helper"; return }
        editor.decision = ""
        editor.decision = ""
        let text = draft
        let port = editor.port, network = editor.network
        if destination != nil && (UInt16(port) ?? 0) == 0 { report = "Enter a port from 1 to 65535"; return }
        let args = destination.map { ["-I", script, "inspect", $0, port, network] } ?? ["-I", script, save ? "save" : "validate"]
        checking = true
        if save { model.busy = true }
        DispatchQueue.global(qos: .userInitiated).async {
            let result: String
            do { result = try model.invoke("/usr/bin/python3", args, input: text) } catch { result = error.localizedDescription }
            DispatchQueue.main.async {
                checking = false
                if let destination, destination != editor.destination || port != editor.port || network != editor.network {
                    report = "Destination changed · inspect again"
                    return
                }
                report = result
                if destination != nil, let line = result.split(separator: "\n").last, line.hasPrefix("matched: ") {
                    editor.decision = String(line.dropFirst(9).prefix { $0 != "|" }).trimmingCharacters(in: .whitespaces)
                }
                if destination != nil, result.contains("needs DNS:") {
                    let summary = result.components(separatedBy: " |").first ?? ""
                    editor.decision = summary.hasPrefix("No DNS answer: ") ? summary : "DNS required · offline"
                }
                if save { model.refreshConfigs(); model.busy = false }
            }
        }
    }
}
