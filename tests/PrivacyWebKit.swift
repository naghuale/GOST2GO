import AppKit

#if PRIVACY_ICE_FIXTURE
@main enum PrivacyWebKit {
    @MainActor static func main() {
        precondition(getuid() != 0)
        let app=NSApplication.shared
        app.setActivationPolicy(.accessory)
        app.finishLaunching()
        Task { @MainActor in
            let sample=await PrivacyICE().collect()
            if sample.mapped==["198.51.100.11"] { exit(11) }
            if sample.mapped==["198.51.100.12"] { exit(12) }
            exit(sample.mapped.isEmpty ? 3 : 4)
        }
        app.run()
    }
}
#endif
