import SwiftUI
import AppKit
import WebKit

struct RouteMap: NSViewRepresentable {
    func makeCoordinator() -> SimulatorAsk { SimulatorAsk() }
    static func dismantleNSView(_ view:WKWebView,coordinator:SimulatorAsk) {
        view.configuration.userContentController.removeScriptMessageHandler(forName:"simAsk")
        coordinator.dismiss()
    }
    func makeNSView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.userContentController.add(context.coordinator,name:"simAsk")
        config.preferences.javaScriptCanOpenWindowsAutomatically = false
        let browser = WKWebView(frame: .zero, configuration: config)
        if let page = Bundle.main.url(forResource: InterfaceLanguage.code == "ru" ? "GOST2GO" : "RoutesEN", withExtension: "html") {
            browser.loadFileURL(page, allowingReadAccessTo: page)
        }
        return browser
    }
    func updateNSView(_ view: WKWebView, context: Context) {}
}

import Combine
final class Model: ObservableObject {
    @Published var output = "No check yet"
    @Published var running = false
    @Published var success = false
    @Published var confirmed = false
}
struct Diagnostics: View {
    @ObservedObject var model: Model
    let cyan = Color(red:0.26,green:0.91,blue:0.95)
    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        VStack(alignment:.leading, spacing:20) {
            HStack {
                Image(systemName:"point.3.connected.trianglepath.dotted").foregroundStyle(cyan)
                Text("GOST2GO").bold()
                Spacer()
                Text("DIAGNOSTICS   /   01").font(.system(.caption,design:.monospaced)).foregroundStyle(cyan)
            }.font(.title2)
            Divider()
            Text("utun interface test").font(.title.bold())
            Text("Create a temporary interface without an IP address, read its name and close it. Routes and DNS remain unchanged. No traffic is captured.").foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
            VStack(alignment:.leading,spacing:12) {
                Label(model.running ? uiText("Checking…") : model.success ? uiText("Interface created and removed") : uiText("Result"),systemImage:model.success ? "checkmark.circle" : "terminal").foregroundStyle(model.success ? Color.mint : cyan)
                ScrollView { Text(model.output).textSelection(.enabled).frame(maxWidth:.infinity,alignment:.leading) }.frame(height:90)
            }.font(.system(.body,design:.monospaced)).padding().background(Color.black.opacity(0.35),in:RoundedRectangle(cornerRadius:10))
            HStack {
                Button("Check without sudo"){run(false)}
                Spacer()
                Button("Check as administrator…"){model.confirmed=true}.buttonStyle(.borderedProminent).tint(.teal)
            }.disabled(model.running).controlSize(.large)
            Text("Local build  •  VPN remains disconnected").font(.caption).foregroundStyle(.secondary)
        }.padding(28).frame(width:660).background(Color(red:0.05,green:0.10,blue:0.14)).preferredColorScheme(.dark)
        .alert("Run utun-probe as administrator?",isPresented:$model.confirmed){
            Button("Cancel",role:.cancel){}
            Button("Continue"){run(true)}
        } message:{Text("macOS will ask for permission for this check only. No service is installed.")}
    }
    func run(_ admin:Bool) {
        guard let url=Bundle.main.url(forAuxiliaryExecutable:"utun-probe") else {model.output="utun-probe missing";return}
        model.success=false
        model.running=true
        DispatchQueue.global(qos:.userInitiated).async {
            let proc=Process(), pipe=Pipe()
            proc.standardOutput=pipe
            proc.standardError=pipe
            if admin {
                proc.executableURL=URL(fileURLWithPath:"/usr/bin/osascript")
                proc.arguments=["-e","on run argv","-e","do shell script (quoted form of (item 1 of argv)) with administrator privileges","-e","end run",url.path]
            } else {proc.executableURL=url}
            do {
                try proc.run()
                let result=String(decoding:pipe.fileHandleForReading.readDataToEndOfFile(),as:UTF8.self)
                proc.waitUntilExit()
                let ok=proc.terminationStatus==0 && result.contains("closed and removed")
                DispatchQueue.main.async {model.output=result;model.success=ok;model.running=false}
            } catch {
                DispatchQueue.main.async {model.output=error.localizedDescription;model.running=false}
            }
        }
    }
}

@main struct Client: App {
    let model = Model()
    @StateObject private var controls = ControlModel()
    @StateObject private var desktop = DesktopOptions()
    let live=LiveData()
    let trust = TrustModel()
    var body: some Scene {
        Window("GOST2GO",id:"routes") {
            WorkspaceShell(controls: controls, live: live, trust: trust, diagnostics: model)
                .environmentObject(desktop)
                .frame(minWidth: 940, minHeight: 610)
        }.defaultSize(width: 1280, height: 800)
        MenuBarExtra("GOST2GO",systemImage:controls.engines["xray"]?.active == true ? "bolt.fill" : "bolt") {
            StatusPanel(model:controls,proxy:controls.systemProxy)
        }.menuBarExtraStyle(.window)
    }
}
