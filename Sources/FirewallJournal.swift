import SwiftUI

struct FirewallEvent:Identifiable {
    enum Reason {
        case capacity,manual,automatic,matched,blocked,expired,identity
        func text(_ ru:Bool)->String {
            switch self {
            case .capacity:return ru ? "Очередь заполнена":"Queue full"
            case .manual:return ru ? "Ответ пользователя":"User decision"
            case .automatic:return ru ? "Тихий режим":"Silent mode"
            case .matched:return ru ? "Совпадение подписей и правила":"Signatures and rule matched"
            case .blocked:return ru ? "Запрещающее правило":"Deny rule"
            case .expired:return ru ? "Закрыт без ответа":"Closed without reply"
            case .identity:return ru ? "Процесс изменился или недоступен":"Process changed or unavailable"
            }
        }
    }
    let id=UUID()
    let time=Date()
    let request:AskRequest
    let allow,silent,tun:Bool
    let reason:Reason
}

struct FirewallJournal:View {
    @ObservedObject var gate:FirstRequest
    @AppStorage("ui.language") private var language="en"
    private var ru:Bool { language=="ru" }
    private func entry(_ event:FirewallEvent)->some View {
        let request=event.request
        let color=event.allow ? NexusTheme.signal : NexusTheme.failure
        return VStack(alignment:.leading,spacing:6) {
            HStack {
                Image(systemName:event.allow ? "checkmark.shield":"nosign").foregroundStyle(color)
                Text(verbatim:request.target.name).font(.headline).lineLimit(1).help(request.target.path)
                Text(verbatim:request.pid>0 ? "PID "+String(request.pid) : "PID —").foregroundStyle(NexusTheme.muted)
                Spacer()
                Text(event.time,style:.time).monospacedDigit()
                Text(event.allow ? (ru ? "Разрешено":"Allow") : (ru ? "Отказ":"Deny")).foregroundStyle(color)
            }
            Text(verbatim:request.target.network+" → "+request.target.address).font(NexusTheme.metric).foregroundStyle(NexusTheme.accent).textSelection(.enabled)
            HStack {
                Text(verbatim:event.tun ? "Full TUN":"SOCKS5")
                Text(event.silent ? (ru ? "Тихий":"Silent") : "ASK")
                Spacer()
                Text(verbatim:event.reason.text(ru))
            }.font(.caption).foregroundStyle(NexusTheme.muted)
        }.padding(10).nexusPanel()
    }
    private var entries:[FirewallEvent] { gate.journal.filter { !gate.blockedOnly || !$0.allow } }
    var body:some View {
        VStack(alignment:.leading,spacing:12) {
            HStack {
                Label(ru ? "Решения ASK":"ASK decisions",systemImage:"list.bullet.rectangle")
                    .font(.title2.bold()).foregroundStyle(NexusTheme.accent)
                Spacer()
                Button(ru ? "Очистить":"Clear") { gate.clearJournal() }.disabled(gate.journal.isEmpty)
                Button(ru ? "Закрыть":"Close") { gate.journalVisible=false }.keyboardShortcut(.cancelAction)
            }
            Toggle(ru ? "Только блокировки":"Blocked only",isOn:$gate.blockedOnly).toggleStyle(.switch)
            Text(ru ? "В памяти хранятся 128 последних решений ASK для TCP, UDP и QUIC." : "The last 128 TCP, UDP and QUIC ASK decisions are held in memory.")
                .font(.caption).foregroundStyle(NexusTheme.muted)
            ScrollView {
                LazyVStack(spacing:8) {
                    if entries.isEmpty { Text(ru ? "Нет решений":"No decisions yet").padding() }
                    ForEach(entries) { item in entry(item) }
                }
            }
        }.padding(18).frame(width:580,height:450).background(NexusTheme.canvas)
        .foregroundStyle(NexusTheme.ink).buttonStyle(CyberButton()).preferredColorScheme(.dark)
    }
}
