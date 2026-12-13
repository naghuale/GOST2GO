import SwiftUI

private final class TemplateSelection: ObservableObject {
    @Published var index = 0
}

struct RuleTemplates: View {
    private let choices = [
        ("ProxyDefault", "Proxy by default", "Direct exceptions only", "shield.fill", Color.cyan, "secure.office.example"),
        ("DirectDefault", "Selective", "Direct outside the list", "arrow.triangle.branch", Color.mint, "video.media.example"),
        ("Ports", "Ports", "TCP and UDP", "network", NexusTheme.accent, "service.example"),
        ("AllowList", "Allowlist", "Block unlisted traffic", "lock.fill", Color.orange, "other.example")
    ]
    @StateObject private var selection = TemplateSelection()
    @Environment(\.dismiss) private var dismiss
    var folder: URL? = Bundle.main.resourceURL
    let apply: (String, String) -> Void

    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        let choice = choices[selection.index]
        let source = folder?.appendingPathComponent(InterfaceLanguage.code + ".lproj/" + choice.0 + ".conf")
        let fallback = folder?.appendingPathComponent("en.lproj/" + choice.0 + ".conf")
        let text = (source.flatMap { try? String(contentsOf: $0, encoding: .utf8) }) ?? fallback.flatMap { try? String(contentsOf: $0, encoding: .utf8) }
        VStack(alignment: .leading, spacing: 14) {
            Label("RULE-SET templates", systemImage: "square.grid.2x2").font(.title2.bold())
            HStack(spacing: 10) {
                ForEach(choices.indices, id: \.self) { i in
                    card(i)
                }
            }
            ScrollView {
                Text(text ?? uiText("Template unavailable")).font(.system(.callout, design: .monospaced))
                    .textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading).padding(14)
            }.id(selection.index).frame(height: 252).nexusPanel()
            Text("This replaces the draft. Saved rules and the current connection stay unchanged.")
                .font(.caption).foregroundStyle(.secondary)
            HStack {
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Spacer()
                Button("Load in editor") { if let text { apply(text, choice.5) } }
                    .buttonStyle(CyberButton(kind: .primary)).disabled(text == nil)
            }
        }.padding(20).frame(width: 660).background(NexusTheme.canvas)
            .foregroundStyle(.white).preferredColorScheme(.dark).tint(.cyan)
    }

    private func card(_ i: Int) -> some View {
        let item = choices[i]
        let selected = selection.index == i
        return Button { selection.index = i } label: {
            VStack(alignment: .leading, spacing: 7) {
                Label(uiText(item.1), systemImage: item.3).foregroundStyle(item.4).font(.headline)
                Text(uiText(item.2)).font(.caption).foregroundStyle(.secondary)
            }.padding(10).frame(maxWidth: .infinity, alignment: .leading)
                .background(item.4.opacity(selected ? 0.14 : 0.035), in: RoundedRectangle(cornerRadius: 10))
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(item.4.opacity(selected ? 0.85 : 0.18)))
        }.buttonStyle(.plain)
    }
}
