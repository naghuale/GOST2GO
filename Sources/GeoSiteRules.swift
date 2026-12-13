import SwiftUI

struct SiteHit: Decodable, Equatable {
    let line:Int
    let category,action:String
    var description:String { "GEOSITE · #\(line) · \(category) · \(action)" }
}

private struct SiteCatalog: Decodable {
    let groups:[String]
    let matches:[String:String]
}

private final class SiteDraft: ObservableObject {
    @Published var catalog: SiteCatalog?
    @Published var query = ""
    @Published var domain = ""
    @Published var searched = ""
    @Published var chosen = ""
    @Published var action = "PROXY"
    @Published var busy = false
    @Published var error = ""

    var visible:[String] {
        guard let catalog else { return [] }
        let names = searched.isEmpty ? catalog.groups : catalog.matches.keys.sorted()
        return query.isEmpty ? names : names.filter { $0.localizedCaseInsensitiveContains(query) }
    }
}

struct GeoSiteRules: View {
    @ObservedObject var model:ControlModel
    let original:String
    let insert:(String)->Void
    @StateObject private var form = SiteDraft()
    @Environment(\.dismiss) private var dismiss
    private var tone:Color {
        form.action == "PROXY" ? NexusTheme.accent : form.action == "DIRECT" ? NexusTheme.signal : NexusTheme.warning
    }

    var body: some View {
        let visible = form.visible
        let selected = visible.contains(form.chosen) ? form.chosen : visible.first ?? ""
        VStack(alignment:.leading,spacing:12) {
            HStack {
                CyberTitle("GEOSITE","globe")
                Spacer()
                CyberBadge("Draft only",.selected)
            }
            HStack(spacing:12) {
                SignalDial(icon:"square.stack.3d.up",active:form.busy)
                VStack(alignment:.leading,spacing:6) {
                    Label("Local domain categories",systemImage:"internaldrive").foregroundStyle(NexusTheme.accent)
                    Text("\(visible.count) / \(form.catalog?.groups.count ?? 0)  ·  geosite.dat").font(NexusTheme.metric)
                }
                Spacer()
                if form.busy { ProgressView().controlSize(.small) }
                else if form.catalog != nil { Label("SHA-256",systemImage:"checkmark.shield").foregroundStyle(NexusTheme.signal) }
            }.padding(10).background(SignalGrid()).nexusPanel()
            HStack {
                TextField("Domain",text:$form.domain).nexusInput().onSubmit { request() }
                    .onChange(of:form.domain) { _,_ in form.searched = ""; form.chosen = "" }
                Button("Find categories") { request() }.disabled(form.domain.isEmpty)
                Button("Clear") { form.domain = ""; form.query = ""; form.error = "" }
            }
            TextField("Filter categories",text:$form.query).nexusInput()
            ScrollView {
                LazyVStack(spacing:2) {
                    ForEach(visible,id:\.self) { code in
                        Button { form.chosen = code } label: {
                            HStack {
                                Image(systemName:code == selected ? "largecircle.fill.circle" : "circle")
                                Text(code).lineLimit(1)
                                Spacer()
                                if !form.searched.isEmpty { Text(form.catalog?.matches[code] ?? "").foregroundStyle(NexusTheme.signal) }
                            }.font(NexusTheme.metric).padding(7).contentShape(Rectangle())
                                .foregroundStyle(code == selected ? tone : NexusTheme.ink)
                                .background(code == selected ? tone.opacity(0.13) : NexusTheme.panel,in:RoundedRectangle(cornerRadius:5))
                        }.buttonStyle(.plain)
                    }
                    if visible.isEmpty && !form.busy { Text("No matching categories").foregroundStyle(.secondary) }
                }
            }.frame(height:168)
            Picker("Route",selection:$form.action) {
                ForEach(["PROXY","DIRECT","REJECT"],id:\.self) { Text($0).tag($0) }
            }.pickerStyle(.segmented)
            if !selected.isEmpty { Text("GEOSITE,\(selected),\(form.action)").font(NexusTheme.metric).foregroundStyle(tone) }
            Text("Local search only. Inserted before FINAL. Earlier rules take priority.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
            if !form.error.isEmpty { Text(uiText(form.error)).foregroundStyle(.orange).font(.caption) }
            HStack {
                Button("Cancel") { dismiss() }
                Spacer()
                Button("Update draft") { request(selected) }.buttonStyle(CyberButton(kind:.primary))
                    .disabled(selected.isEmpty || (!form.domain.isEmpty && form.searched.isEmpty))
            }
        }.disabled(form.busy).padding(18).frame(width:552).background(NexusTheme.canvas)
            .onAppear { request() }
    }

    private func request(_ category:String? = nil) {
        guard !form.busy, let script = Bundle.main.path(forResource:"configui",ofType:"py") else { return }
        let name = form.domain.trimmingCharacters(in:.whitespacesAndNewlines)
        guard name.utf8.count <= 254 else { form.error = "Invalid DNS name"; return }
        let args = category.map { ["site-add",$0,form.action] } ?? ["site-list"]
        let text = category == nil ? name : original
        let client = model
        form.busy = true
        form.error = ""
        Task {
            defer { form.busy = false }
            do {
                let value = try await Task.detached(priority:.utility) {
                    try client.invoke("/usr/bin/python3",["-I","-B",script]+args,input:text)
                }.value
                if category != nil { insert(value+"\n"); return }
                form.catalog = try JSONDecoder().decode(SiteCatalog.self,from:Data(value.utf8))
                form.searched = name
                form.query = ""
                form.chosen = ""
            } catch {
                form.error = category != nil ? "Check the routing draft and GEOSITE database." :
                    name.isEmpty ? "Check the pinned Xray and geosite.dat." : "Check the domain and local database."
            }
        }
    }
}
