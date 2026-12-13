import Foundation
import SwiftUI

enum InterfaceLanguage {
    static var code:String { UserDefaults.standard.string(forKey:"ui.language") == "ru" ? "ru" : "en" }
    static var locale:Locale { Locale(identifier:code) }
    static let russian:Bundle? = Bundle.main.path(forResource:"ru",ofType:"lproj").flatMap(Bundle.init(path:))
}

// Only pass interface keys, never profile names or untrusted helper output.
func uiText(_ key:String) -> String {
    guard InterfaceLanguage.code == "ru" else { return key }
    return InterfaceLanguage.russian?.localizedString(forKey:key,value:key,table:nil) ?? key
}

private final class CatEvents: ObservableObject {
    @Published var hover: Double?
    @Published var choice: Double?
}

struct LanguageSwitch: View {
    @StateObject private var events = CatEvents()
    @AppStorage("ui.language") private var language = "en"
    @Environment(\.accessibilityReduceMotion) private var reduced
    @Environment(\.scenePhase) private var scene

    private func select(_ code:String) {
        events.choice = ProcessInfo.processInfo.systemUptime
        language = code
    }

    var body: some View {
        let moving = !reduced && scene == .active
        ZStack {
            TimelineView(.animation(minimumInterval:1.0/24,paused:!moving)) { _ in
                CatScene(pose:CatPose(now:ProcessInfo.processInfo.systemUptime,
                                      hover:events.hover,choice:events.choice,moving:moving))
            }
            LanguageStars(language:language,select:select)
        }.frame(width:174,height:142)
            .contentShape(Rectangle())
            .onHover { inside in
                if inside && moving { events.hover = ProcessInfo.processInfo.systemUptime }
            }
    }
}

struct LanguageStars: View {
    let language:String
    let select:(String)->Void
    var body: some View {
        HStack(spacing:0) {
            LanguageStar(code:"EN",selected:language != "ru") { select("en") }
            Spacer(minLength:0)
            LanguageStar(code:"RU",selected:language == "ru") { select("ru") }
        }.frame(width:174).position(x:87,y:59)
    }
}

private struct LanguageStar: View {
    let code:String
    let selected:Bool
    let choose:()->Void
    @StateObject private var pointer = NeonState()
    @Environment(\.accessibilityReduceMotion) private var reduced
    var body: some View {
        let lit = selected || pointer.hover
        let cyan = NexusTheme.accent
        let tint = selected ? cyan : pointer.hover ? Color.teal : NexusTheme.muted
        Button(action:choose) {
            ZStack {
                Circle().stroke(tint.opacity(lit ? 0.63 : 0.2),style:StrokeStyle(lineWidth:1,dash:[14,3,2,4]))
                    .frame(width:51,height:51)
                if selected {
                    Ellipse().stroke(cyan.opacity(0.65),lineWidth:0.8)
                        .frame(width:61,height:13).rotationEffect(.degrees(-14))
                }
                Image(systemName:"star.fill").resizable()
                    .foregroundStyle(LinearGradient(colors:lit ? [tint,Color(red:0.015,green:0.34,blue:0.48),.blue] : [NexusTheme.muted.opacity(0.42),NexusTheme.panel],startPoint:.top,endPoint:.bottom))
                    .frame(width:45,height:43)
                    .shadow(color:tint.opacity(lit ? 0.8 : 0),radius:pointer.hover ? 10 : 5)
                Image(systemName:"star").resizable().frame(width:45,height:43)
                    .foregroundStyle(lit ? Color.white.opacity(0.84) : tint.opacity(0.6))
                Text(verbatim:code).font(.system(size:12,weight:.heavy,design:.rounded))
                    .foregroundStyle(lit ? Color.white : NexusTheme.ink)
                    .shadow(color:.black.opacity(0.7),radius:1).offset(y:1)
            }.scaleEffect(pointer.hover && !reduced ? 1.07 : 1)
                .frame(width:48,height:54).contentShape(Rectangle())
        }.buttonStyle(.plain)
            .onHover { pointer.hover = $0 }
            .animation(reduced ? nil : NexusTheme.quick,value:pointer.hover)
            .animation(reduced ? nil : NexusTheme.quick,value:selected)
            .accessibilityLabel(code == "EN" ? "English" : "Russian")
            .accessibilityAddTraits(selected ? .isSelected : [])
    }
}
