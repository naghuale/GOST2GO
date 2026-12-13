import Foundation

enum PulseCategory: String, CaseIterable {
    case info = "INFO", probe = "PROBE", secure = "SECURE", connect = "CONNECT"
    case routing = "ROUTING", telemetry = "TELEMETRY", diagnostic = "DIAGNOSTIC", sync = "SYNC"
}

struct GraphEvent: Identifiable {
    let id = UUID()
    let time = Date()
    let text: String
    let category: PulseCategory
    let failed: Bool
}

struct PulseJournal {
    static let capacity = 80
    private(set) var events = [GraphEvent]()

    mutating func record(_ text:String, _ category:PulseCategory, failed:Bool = false) {
        events.insert(GraphEvent(text:text,category:category,failed:failed),at:0)
        if events.count > Self.capacity { events.removeLast() }
    }

    func visible(_ filter:PulseCategory?, failuresOnly:Bool) -> [GraphEvent] {
        events.filter { (filter == nil || $0.category == filter) && (!failuresOnly || $0.failed) }
    }

    static func export(_ rows:[GraphEvent]) -> String {
        let clock = ISO8601DateFormatter()
        clock.formatOptions = [.withInternetDateTime,.withFractionalSeconds]
        return rows.reversed().map {
            "[\(clock.string(from:$0.time))] [\($0.category.rawValue)] " +
            ($0.failed ? "ERROR · " : "") + $0.text + "\n"
        }.joined()
    }
}
