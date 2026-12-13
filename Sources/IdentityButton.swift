import SwiftUI
import AppKit

private final class IdentityDraft: ObservableObject {
    @Published var onlyLibrary = false
    @Published var deleting = false
    @Published var ids: [String]?
    @Published var selected = ""
    @Published var detach = false
    @Published var detached = false
    @Published var open = false
    @Published var files = [URL]()
    struct Check: Decodable {
        let digest: String
        let protected: Bool?
    }
    @Published var check: Check?
    @Published var working = false
    @Published var saved = false
    @Published var password = "" { didSet { check = nil; error = "" } }
    @Published var error = ""

    func add(_ urls: [URL]) -> Bool {
        guard !working && !saved else { return false }
        check = nil
        guard !urls.isEmpty, urls.allSatisfy({ $0.isFileURL }), files.count + urls.count <= 2 else {
            error = "Choose one bundle or a certificate and key."
            return false
        }
        files += urls
        error = ""
        return true
    }

    func clear() {
        ids = nil
        selected = ""
        detached = false
        saved = false
        files = []
        password = ""
        error = ""
    }
}

struct IdentityButton: View {
    @ObservedObject var model: ControlModel
    let host: String
    let replace: Bool
    var currentID: String? = nil
    var onSaved: (() -> Void)? = nil
    @StateObject private var draft = IdentityDraft()

    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        Button("mTLS…") { draft.open = true }
            .help("Bind a certificate to a TLS profile. Stop Xray and TUN first.")
            .onChange(of: host) { _, _ in draft.open = false; draft.clear() }
            .sheet(isPresented: $draft.open, onDismiss: { if draft.saved && !draft.onlyLibrary { onSaved?() }; draft.clear(); draft.onlyLibrary = false }) {
                VStack(alignment: .leading, spacing: 12) {
                    Label("Client certificate", systemImage: "lock.shield").font(.headline)
                    Text(host).foregroundStyle(.cyan).textSelection(.enabled)
                    if !draft.saved {
                    Picker("Destination", selection: $draft.onlyLibrary) {
                        Text("Profile").tag(false)
                        Text("Keychain").tag(true)
                    }.pickerStyle(.segmented).labelsHidden()
                    .onChange(of: draft.onlyLibrary) { _, _ in draft.selected = ""; draft.error = "" }
                    Text(draft.onlyLibrary ? "Save in Keychain without changing the profile." : "Save in Keychain and use for this profile.")
                        .font(.caption).foregroundStyle(.secondary)
                    if !draft.onlyLibrary { library }
                    if draft.selected.isEmpty {
                    VStack(spacing: 8) {
                        Text("Drop a P12 / PFX or a PEM / DER certificate and key")
                            .multilineTextAlignment(.center)
                        ForEach(draft.files.indices, id: \.self) { i in
                            HStack {
                                Label(draft.files[i].lastPathComponent, systemImage: "doc").lineLimit(1).truncationMode(.middle)
                                Spacer()
                                Button("Remove") { draft.files.remove(at: i); draft.check = nil; draft.error = "" }
                            }
                            .help(draft.files[i].path)
                        }
                        HStack {
                            Button("Choose files…") {
                                let panel = NSOpenPanel()
                                panel.allowsMultipleSelection = true
                                if panel.runModal() == .OK { _ = draft.add(panel.urls) }
                            }
                            Button("Clear") { draft.clear() }
                        }
                    }.padding(14).frame(maxWidth: .infinity).nexusPanel()
                        .dropDestination(for: URL.self) { urls, _ in draft.add(urls) }
                    SecureField("Passphrase (optional)", text: $draft.password).nexusInput()
                    if let checked = draft.check {
                        Label("Certificate read · private key matches", systemImage: "checkmark.circle.fill").foregroundStyle(.mint)
                        Text(checked.protected == false ? "Unencrypted key · passphrase not needed" :
                             checked.protected == nil ? "DER key decoded" :
                             draft.password.isEmpty ? "Opened with an empty passphrase" : "Passphrase accepted")
                        Text(uiText("PEM SHA-256 · ") + checked.digest.prefix(16)).font(.caption.monospaced())
                    } else if !draft.files.isEmpty {
                        Text("Files selected · verify before saving").foregroundStyle(.secondary)
                    }
                    }
                    if !draft.onlyLibrary {
                    if host == model.activeHost {
                        Text("Active profile · Xray will use this certificate on its next start.")
                            .font(.caption).foregroundStyle(.cyan)
                    }
                    Text("New and previous certificates are kept in Keychain. The decrypted key also goes into local profile JSON.")
                        .font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                    }
                    } else if draft.onlyLibrary {
                        Label("Saved in Keychain · profile unchanged", systemImage: "key.fill").foregroundStyle(.mint)
                        Button("Add another") { draft.clear() }
                    } else {
                        Label(draft.detached ? "Certificate detached · TLS retained" : "Certificate bound to this profile", systemImage: "checkmark.circle.fill")
                            .foregroundStyle(.mint)
                        Text("Previous profile archived. Certificates retained in Keychain.")
                    }
                    if !draft.error.isEmpty { Text(uiText(draft.error)).foregroundStyle(.orange).textSelection(.enabled) }
                    HStack {
                        Button(draft.saved ? uiText("Done") : uiText("Cancel")) { draft.open = false }
                        Spacer()
                        if draft.working {
                            ProgressView().controlSize(.small)
                            Text(draft.check == nil ? uiText("Checking…") : "Saving…")
                        } else if !draft.saved {
                            Button(uiText(actionTitle)) {
                                run()
                            }.buttonStyle(CyberButton(kind: .primary)).disabled((draft.files.isEmpty && draft.selected.isEmpty) || model.busy)
                        }
                    }
                }.padding(20).frame(width: 490).background(NexusTheme.canvas)
                    .disabled(draft.working).interactiveDismissDisabled()
            }
    }

    private var actionTitle: String {
        if !draft.selected.isEmpty { return "Use certificate" }
        if draft.check == nil { return "Verify files" }
        return draft.onlyLibrary ? "Add to Keychain" : "Save & activate"
    }

    private var library: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let currentID {
                Text(uiText("Current · ") + currentID.prefix(16)).font(.caption.monospaced())
            }
            HStack {
                Button("Keychain list") { loadLibrary() }
                if !draft.selected.isEmpty {
                    Button("Delete from Keychain…") { draft.deleting = true }
                        .alert(uiText("Delete ") + draft.selected.prefix(16) + uiText(" from Keychain?"), isPresented: $draft.deleting) {
                            Button("Cancel", role: .cancel) {}
                            Button("Delete", role: .destructive) { loadLibrary(remove: draft.selected) }
                        } message: { Text("This removes the library copy permanently. Profiles and archives keep their local copies.") }
                }
                if currentID != nil {
                    Button("Detach…") { draft.detach = true }
                }
            }
            if let ids = draft.ids {
                if ids.isEmpty { Text("No saved GOST2GO certificates").font(.caption) }
                else {
                    Picker("Source", selection: $draft.selected) {
                        Text("Import files").tag("")
                        ForEach(ids, id: \.self) { id in
                            Text(String(id.prefix(16)) + (id == currentID ? " · current" : "")).tag(id).disabled(id == currentID)
                        }
                    }
                    if let currentID, ids.contains(currentID) {
                        Label("Current certificate saved in Keychain", systemImage: "key.fill").foregroundStyle(.mint)
                    }
                }
            }
        }.alert(uiText("Detach certificate from ") + host + "?", isPresented: $draft.detach) {
            Button("Cancel", role: .cancel) {}
            Button("Detach", role: .destructive) { run(detach: true) }
        } message: { Text("TLS stays enabled. The old profile is archived. The certificate and key are kept in Keychain.") }
    }

    private func loadLibrary(remove: String? = nil) {
        draft.working = true
        draft.error = ""
        DispatchQueue.global(qos: .userInitiated).async {
            let result = Result {
                if let remove { try IdentityLibrary.remove(remove) }
                return try IdentityLibrary.list()
            }
            DispatchQueue.main.async {
                draft.working = false
                switch result {
                case .success(let ids): draft.ids = ids; draft.selected = ""
                case .failure(let error): draft.error = error.localizedDescription
                }
            }
        }
    }

    private func run(detach: Bool = false) {
        let selected = draft.selected
        let saving = detach || !selected.isEmpty || draft.check != nil
        let only = draft.onlyLibrary && !detach
        let checkedID = draft.check?.digest
        let resource = saving && !only ? "engine" : "client_identity"
        guard let script = Bundle.main.path(forResource: resource, ofType: "py") else {
            draft.error = "Missing certificate helper"
            return
        }
        var request: [String: Any] = ["files": draft.files.map { $0.path }, "password": draft.password]
        if let check = draft.check { request["digest"] = check.digest }
        if detach || !selected.isEmpty { request = ["detach": detach] }
        if saving, let currentID { request["currentID"] = currentID }
        let base = request
        let args = ["-I", "-B", script] + (saving ? ["xray", "bind-identity", host] : [])
        draft.working = true
        draft.error = ""
        DispatchQueue.global(qos: .userInitiated).async {
            let result = Result {
                var payload = base
                if saving {
                    var identityID = selected
                    if !detach && selected.isEmpty {
                        guard let checkedID, let helper = Bundle.main.path(forResource: "client_identity", ofType: "py")
                        else { throw VaultFailure("Verify files again") }
                        payload["prepare"] = true
                        let input = try JSONSerialization.data(withJSONObject: payload)
                        let prepared = try model.invoke("/usr/bin/python3", ["-I", "-B", helper],
                                                        input: String(decoding: input, as: UTF8.self))
                        try IdentityLibrary.save(Data(prepared.utf8), id: checkedID)
                        if only { return "" }
                        identityID = checkedID
                    }
                    if let currentID {
                        let old = try ProfileVault(home: model.home).exportData(host, protected: false)
                        try IdentityLibrary.save(old, id: currentID)
                    }
                    payload = ["detach": detach]
                    if let currentID { payload["currentID"] = currentID }
                    if !detach {
                        let bytes = try IdentityLibrary.store.get(account: identityID)
                        payload["stored"] = try JSONSerialization.jsonObject(with: bytes)
                        payload["digest"] = identityID
                    }
                }
                let data = try JSONSerialization.data(withJSONObject: payload)
                return try model.invoke("/usr/bin/python3", args, input: String(decoding: data, as: UTF8.self))
            }
            DispatchQueue.main.async {
                draft.working = false
                switch result {
                case .failure(let error):
                    draft.check = nil
                    draft.error = error.localizedDescription
                case .success(let output):
                    if saving {
                        draft.clear()
                        draft.detached = detach
                        draft.saved = true
                        if !only { model.command() }
                    } else {
                        draft.check = try? JSONDecoder().decode(IdentityDraft.Check.self, from: Data(output.utf8))
                        if draft.check == nil { draft.error = "Could not read verification result." }
                    }
                }
            }
        }
    }
}
