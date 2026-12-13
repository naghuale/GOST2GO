import SwiftUI

struct SubscriptionSheet: View {
    @ObservedObject var model:ControlModel
    @ObservedObject var groups:ProfileGroups
    @StateObject private var editor = SubscriptionEditor()
    private var feed: SubscriptionFeed? { groups.feeds[editor.selected] }

    var body: some View {
        VStack(alignment:.leading,spacing:14) {
            HStack {
                Label("Subscriptions",systemImage:"antenna.radiowaves.left.and.right")
                    .font(.title2.bold()).foregroundStyle(NexusTheme.accent)
                ProtocolGuide()
                Spacer()
                if editor.busy { ProgressView().controlSize(.small) }
                Button("Close") { groups.subscribing = false }.disabled(editor.busy)
            }
            if let plan = editor.plan {
                HStack {
                    Label(editor.title,systemImage:"circle.hexagongrid").lineLimit(1)
                    Spacer()
                    Text("\(plan.rows.count)").font(NexusTheme.metric)
                }
                ScrollView {
                    LazyVStack(spacing:3) {
                        ForEach(plan.rows,id:\.endpoint) { row in
                            HStack {
                                Image(systemName:row.status == "Conflict" ? "exclamationmark.triangle.fill" : "circle.circle")
                                Text(row.endpoint).lineLimit(1).truncationMode(.middle).help(row.endpoint)
                                Spacer()
                                if row.status == "Updated" {
                                    Text(row.name).lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary)
                                }
                                Text(uiText(row.status))
                            }.font(.caption.monospaced()).padding(7)
                                .foregroundStyle(tone(row.status)).background(NexusTheme.panel,in:RoundedRectangle(cornerRadius:5))
                        }
                    }
                }.frame(height:230)
                Text("Updates create copies. Removed servers stay in All profiles. Local changes are kept.").font(.caption)
            } else {
                Picker("Subscription",selection:Binding(get:{editor.selected},set:{ value in
                    editor.selected = value
                    editor.reset(groups.feeds[value])
                })) {
                    Text("New subscription").tag("")
                    ForEach(groups.feeds.keys.sorted(),id:\.self) { Text($0).tag($0) }
                }
                if let feed {
                    HStack {
                        Text("Last update")
                        Text(feed.updated,style:.date)
                        Text(feed.updated,style:.time)
                    }.font(.caption.monospaced()).foregroundStyle(NexusTheme.signal)
                } else {
                    TextField("Group name",text:$editor.name).nexusInput()
                }
                Picker("Source",selection:$editor.online) {
                    Text("URI / JSON / Base64").tag(false)
                    Text("HTTPS").tag(true)
                }.pickerStyle(.segmented)
                if editor.online {
                    SecureField("HTTPS subscription URL",text:$editor.address).nexusInput()
                    if feed?.account != nil && editor.address.isEmpty {
                        Label("Using saved link",systemImage:"lock.fill").foregroundStyle(NexusTheme.signal)
                    } else {
                        Toggle("Save link in Keychain",isOn:$editor.remember)
                    }
                    Text("Preview downloads the feed via macOS networking. No redirects.").font(.caption)
                } else {
                    Button { editor.pasted = NSPasteboard.general.string(forType:.string) ?? "" } label: {
                        Label("Paste subscription",systemImage:"doc.on.clipboard")
                    }
                    Text("\(editor.pasted.utf8.count) / 1048576 B").font(NexusTheme.metric)
                }
                Text("Up to 100 profiles. Saved as local JSON. Active profile stays unchanged.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Divider()
            HStack {
                if !editor.busy && !editor.error.isEmpty { Text(uiText(editor.error)).foregroundStyle(.orange).font(.caption) }
                Spacer()
                if editor.plan != nil { Button("Back") { editor.plan = nil } }
                Button(uiText(editor.plan == nil ? "Preview changes" : "Apply changes")) {
                    Task { await editor.process(model,groups) }
                }.buttonStyle(CyberButton(kind:.primary)).disabled(model.busy)
            }
        }.disabled(editor.busy).interactiveDismissDisabled(editor.busy)
            .padding(22).frame(width:580).background(NexusTheme.canvas)
    }

    private func tone(_ status:String) -> Color {
        switch status {
        case "Added": return NexusTheme.signal
        case "Updated": return NexusTheme.accent
        case "Unchanged": return .secondary
        default: return .orange
        }
    }
}
