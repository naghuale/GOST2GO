import SwiftUI

final class ProfileGroups: ObservableObject {
    private let defaults: UserDefaults
    private let key = "ui.profileGroups.v1"
    @Published private(set) var members: [String:Set<String>]
    @Published private var order: [String:[String]]
    @Published private var policies: [String:String]
    private let policyKey = "ui.profileGroups.policy.v1"
    @Published var subscribing = false
    @Published private(set) var feeds: [String:SubscriptionFeed]
    private let feedKey = "ui.subscriptions.v1"
    @Published var current = ""
    @Published var editing = false
    @Published var name = ""
    @Published var deleting = false

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        let saved = defaults.dictionary(forKey: key) as? [String:[String]] ?? [:]
        feeds = (try? JSONDecoder().decode([String:SubscriptionFeed].self,from:defaults.data(forKey:feedKey) ?? Data())) ?? [:]
        order = saved
        policies = defaults.dictionary(forKey: policyKey) as? [String:String] ?? [:]
        members = saved.mapValues { Set($0) }
    }

    var names: [String] { members.keys.sorted() }
    var trimmed: String { name.trimmingCharacters(in: .whitespacesAndNewlines) }
    var valid: Bool {
        !trimmed.isEmpty && trimmed.count <= 32 &&
        !(names + ["All profiles"]).contains { $0.caseInsensitiveCompare(trimmed) == .orderedSame }
    }

    func includes(_ host: String) -> Bool { current.isEmpty || members[current]?.contains(host) == true }
    func visible(_ hosts: [String]) -> [String] { current.isEmpty ? hosts : hosts.filter(includes) }
    var mode: GroupMode {
        get { GroupMode(rawValue: policies[current] ?? "") ?? .urlTest }
        set {
            policies[current] = newValue.rawValue
            defaults.set(policies,forKey:policyKey)
        }
    }

    func ranked(_ hosts: [String]) -> [String] {
        let eligible = Set(hosts)
        return (order[current] ?? []).filter { eligible.contains($0) }
    }

    func move(_ host:String, by offset:Int, among hosts:[String]) {
        let shown = ranked(hosts)
        guard let index = shown.firstIndex(of:host), shown.indices.contains(index + offset),
              var all = order[current], let a = all.firstIndex(of:host),
              let b = all.firstIndex(of:shown[index + offset]) else { return }
        all.swapAt(a,b)
        order[current] = all
        persist()
    }

    private func persist() {
        var updated = [String:[String]]()
        for (group, hosts) in members {
            let retained = (order[group] ?? []).filter(hosts.contains)
            updated[group] = retained + hosts.subtracting(retained).sorted()
        }
        order = updated
        defaults.set(order, forKey:key)
    }

    func create(_ host: String) {
        guard valid else { return }
        members[trimmed] = host.isEmpty ? [] : [host]
        current = trimmed
        persist()
        editing = false
    }

    func toggle(_ host: String, in group: String) {
        guard !host.isEmpty, var set = members[group] else { return }
        if !set.insert(host).inserted { set.remove(host) }
        members[group] = set
        persist()
    }

    func sync(_ group:String, _ plan:SubscriptionPlan, account:String?) {
        let old = feeds[group]?.records ?? [:]
        let managed = Dictionary(old.map { ($0.value.name,$0.key) },uniquingKeysWith:{ first,_ in first })
        var list = [String]()
        for name in order[group] ?? [] {
            if let key = managed[name] {
                if let next = plan.records[key] { list.append(next.name) }
            } else { list.append(name) }
        }
        for row in plan.rows where row.status == "Added" { list.append(row.name) }
        order[group] = list
        members[group] = Set(list)
        feeds[group] = SubscriptionFeed(records:plan.records,account:account,updated:Date())
        defaults.set(try? JSONEncoder().encode(feeds),forKey:feedKey)
        persist()
        current = group
    }

    func removeCurrent() {
        feeds[current] = nil
        defaults.set(try? JSONEncoder().encode(feeds),forKey:feedKey)
        policies[current] = nil
        defaults.set(policies,forKey:policyKey)
        members[current] = nil
        current = ""
        persist()
    }
}

struct GroupMenu: View {
    @ObservedObject var groups: ProfileGroups
    let host: String
    let profiles: [String]
    private var selected: String { profiles.contains(host) ? host : "" }

    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        Menu {
            Picker("Show", selection: $groups.current) {
                Text("All profiles").tag("")
                ForEach(groups.names, id: \.self) { Text($0).tag($0) }
            }
            Divider()
            Button { groups.subscribing = true } label: {
                Label("Subscriptions",systemImage:"antenna.radiowaves.left.and.right")
            }
            Button("New group…") { groups.name = ""; groups.editing = true }
            if !selected.isEmpty && !groups.names.isEmpty {
                Menu(uiText("Membership · ") + selected) {
                    ForEach(groups.names, id: \.self) { group in
                        Toggle(group, isOn: Binding(get: { groups.members[group]?.contains(selected) == true },
                            set: { _ in groups.toggle(selected, in: group) }))
                    }
                }
            }
            if !groups.current.isEmpty {
                Button("Delete group…", role: .destructive) { groups.deleting = true }
            }
        } label: {
            Label(groups.current.isEmpty ? "Groups" : groups.current, systemImage: "folder")
                .lineLimit(1).truncationMode(.tail)
        }.frame(maxWidth: 122)
        .sheet(isPresented: $groups.editing) {
            VStack(alignment: .leading, spacing: 14) {
                Label("New group", systemImage: "folder.badge.plus").font(.headline)
                TextField("Unique name · up to 32 characters", text: $groups.name).nexusInput()
                if !selected.isEmpty { Text(uiText("First member · ") + selected).foregroundStyle(.cyan) }
                HStack {
                    Button("Cancel") { groups.editing = false }.keyboardShortcut(.cancelAction)
                    Spacer()
                    Button("Create") { groups.create(selected) }.disabled(!groups.valid).keyboardShortcut(.defaultAction)
                }
            }.padding(20).frame(width: 380).background(NexusTheme.canvas)
        }
        .alert(uiText("Delete group ") + groups.current + "?", isPresented: $groups.deleting) {
            Button("Cancel", role: .cancel) {}
            Button("Delete group", role: .destructive) { groups.removeCurrent() }
        } message: { Text("All profiles and certificates will be kept.") }
    }
}
