import SwiftUI
import UniformTypeIdentifiers
import ServiceManagement

@MainActor final class DesktopOptions:ObservableObject {
    @Published var login=SMAppService.mainApp.status
    @Published var loginError=false
    @Published var busy=false
    @Published var message=""
    @Published var offer:ReleaseFeed.Offer?
    @Published var repo=UserDefaults.standard.string(forKey:"updates.repo") ?? "" {
        didSet { invalidate(); UserDefaults.standard.set(repo,forKey:"updates.repo") }
    }
    @Published var previews=UserDefaults.standard.object(forKey:"updates.preview") as? Bool ?? true {
        didSet { invalidate(); UserDefaults.standard.set(previews,forKey:"updates.preview") }
    }
    private func invalidate(){ offer=nil; message="" }
    func setLogin(_ enabled:Bool) {
        do {
            if enabled { try SMAppService.mainApp.register() }
            else { try SMAppService.mainApp.unregister() }
            loginError=false
        } catch { loginError=true }
        login=SMAppService.mainApp.status
    }
    func check() async {
        guard !busy,let feed=ReleaseFeed(repo) else{return}
        invalidate()
        busy=true
        defer { busy=false }
        do {
            let raw=try await ReleaseTransport().fetch(feed.requestURL,maxBytes:4194304)
            offer=try feed.latest(raw,current:NexusTheme.version,includePreview:previews)
            message=offer == nil ? "No newer compatible release found" : "Release available"
        } catch { message="Check failed. Verify the public repository and connection." }
    }
    func download() async {
        guard !busy,let offer,let url=offer.zip else{return}
        busy=true
        defer { busy=false }
        do {
            let data=try await ReleaseTransport().fetch(url,maxBytes:offer.size)
            guard offer.verified(data) else {message="Archive checksum mismatch";return}
            let panel=NSSavePanel()
            panel.nameFieldStringValue=url.lastPathComponent
            panel.allowedContentTypes=[.zip]
            guard panel.runModal() == .OK,let destination=panel.url else{return}
            try data.write(to:destination,options:.withoutOverwriting)
            message="Checksum verified. Review the release before installation."
            NSWorkspace.shared.activateFileViewerSelecting([destination])
        } catch {message="Download failed. Choose an unused filename."}
    }
}

struct DesktopSettings:View {
    @EnvironmentObject private var options:DesktopOptions
    var body:some View {
        VStack(alignment:.leading,spacing:18) {
            Label("macOS",systemImage:"menubar.rectangle").font(.title2.bold()).foregroundStyle(NexusTheme.accent)
            HStack {
                Toggle("Open GOST2GO at login",isOn:Binding(
                    get:{options.login == .enabled || options.login == .requiresApproval},
                    set:{options.setLogin($0)})).toggleStyle(.switch)
                Spacer()
                Button("Login Items"){SMAppService.openSystemSettingsLoginItems()}
            }
            Text("Launches the app only. Proxy and TUN are not started automatically.").foregroundStyle(.secondary)
            if options.login == .requiresApproval {
                Text("Allow GOST2GO in Login Items.").foregroundStyle(.orange)
            } else if options.loginError || options.login == .notFound {
                Text("Registration unavailable. Move GOST2GO to Applications and retry.").foregroundStyle(.orange)
            }
        }.padding(18).nexusPanel()
        .onReceive(NotificationCenter.default.publisher(for:NSApplication.didBecomeActiveNotification)){ _ in
            options.login=SMAppService.mainApp.status
        }
        VStack(alignment:.leading,spacing:14) {
            HStack {
                Label("GitHub Releases",systemImage:"arrow.down.circle").font(.title2.bold()).foregroundStyle(NexusTheme.accent)
                Spacer()
                Text(NexusTheme.version).font(NexusTheme.metric)
            }
            Text("Use a trusted public repository. Checks are manual.")
            HStack {
                Text(verbatim:"github.com/").font(NexusTheme.metric)
                TextField("owner/repository",text:$options.repo).nexusInput().disabled(options.busy)
                Button("Check for updates"){Task{await options.check()}}
                    .buttonStyle(CyberButton(kind:.primary)).disabled(options.busy || ReleaseFeed(options.repo)==nil)
            }
            Toggle("Include prereleases",isOn:$options.previews).disabled(options.busy)
            if options.busy {ProgressView().controlSize(.small)}
            if !options.message.isEmpty {Text(uiText(options.message)).fixedSize(horizontal:false,vertical:true)}
            if let offer=options.offer {
                HStack {
                    Text(offer.version.label).font(NexusTheme.metric).foregroundStyle(NexusTheme.accent)
                    Link("Release notes",destination:offer.page)
                    Spacer()
                    if offer.zip != nil {
                        Button("Download ZIP"){Task{await options.download()}}.disabled(options.busy)
                    }
                }
                Text("Only download releases you trust. SHA-256 checks file integrity. Installation is manual.")
                    .foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
            }
        }.padding(18).nexusPanel()
    }
}
