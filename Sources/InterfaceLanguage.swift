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

struct LanguagePicker: View {
    @AppStorage("ui.language") private var language = "en"
    var body: some View {
        HStack(spacing:8) {
            Image(systemName:"globe").foregroundStyle(NexusTheme.accent)
            Picker("Language",selection:$language) {
                Text(verbatim:"English").tag("en")
                Text(verbatim:"Русский").tag("ru")
            }.labelsHidden().frame(width:116)
        }.accessibilityLabel("Language")
    }
}
