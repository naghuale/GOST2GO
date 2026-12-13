import AppKit
import SwiftUI
import WebKit

private struct AskCard: View {
    let app:String
    let target:String
    let decide:(String)->Void
    var body: some View {
        VStack(alignment:.leading,spacing:14) {
            HStack {
                Label("ASK",systemImage:"exclamationmark.triangle").foregroundStyle(NexusTheme.warning)
                Spacer()
                Text(uiText("Simulator")).foregroundStyle(NexusTheme.accent)
            }.font(.headline.monospaced())
            Text(uiText("First request")).font(.title2.bold())
            HStack {
                Image(systemName:"terminal").foregroundStyle(NexusTheme.accent)
                Text(verbatim:app)
            }
            HStack {
                Image(systemName:"globe").foregroundStyle(NexusTheme.accent)
                Text(verbatim:target)
            }
            Text(uiText("Demo only · no changes to network rules")).font(.caption).foregroundStyle(NexusTheme.muted)
            HStack {
                Button(uiText("Block")){ decide("deny") }.foregroundStyle(.red)
                Button(uiText("Allow")){ decide("allow") }
                Spacer()
                Button(uiText("Rule…")){ decide("rule") }
                Button(uiText("Later")){ decide("later") }
            }.buttonStyle(CyberButton())
        }.padding(20).frame(width:430).background(NexusTheme.canvas)
            .foregroundStyle(NexusTheme.ink).preferredColorScheme(.dark)
    }
}

@MainActor final class SimulatorAsk: NSObject, WKScriptMessageHandler {
    private var panel:NSPanel?
    private var generation=0
    func dismiss() {
        generation += 1
        panel?.orderOut(nil)
        panel=nil
    }

    func userContentController(_ userContentController:WKUserContentController,didReceive message:WKScriptMessage) {
        guard message.frameInfo.isMainFrame, let web=message.webView,
              let url=web.url, url.isFileURL,
              ["GOST2GO","RoutesEN"].contains(where:{ Bundle.main.url(forResource:$0,withExtension:"html") == url }),
              let payload=message.body as? [String:String] else { return }
        dismiss()
        guard let app=payload["app"],let target=payload["target"] else { return }
        let current=generation
        let card=AskCard(app:app,target:target) { [weak self,weak web] button in
            guard let self, self.generation==current,let web,web.url==url else { return }
            self.dismiss()
            if button=="rule" {
                web.window?.deminiaturize(nil)
                web.window?.makeKeyAndOrderFront(nil)
                NSApp.activate(ignoringOtherApps:true)
            }
            guard ["rule","allow","deny"].contains(button) else { return }
            web.evaluateJavaScript("if (pending) document.getElementById('\(button)').click()")
        }
        let host=NSHostingView(rootView:card.environment(\.locale,InterfaceLanguage.locale))
        let window=NSPanel(contentRect:NSRect(origin:.zero,size:host.fittingSize),
                           styleMask:[.nonactivatingPanel,.fullSizeContentView,.titled],backing:.buffered,defer:false)
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent=true
        window.isMovableByWindowBackground=true
        window.contentView=host
        window.isReleasedWhenClosed=false
        window.hidesOnDeactivate=false
        window.level = .floating
        window.collectionBehavior=[.canJoinAllSpaces,.fullScreenAuxiliary]
        window.identifier=NSUserInterfaceItemIdentifier("GOST2GO.Ask")
        if let frame=(NSScreen.main ?? web.window?.screen)?.visibleFrame {
            window.setFrameTopLeftPoint(NSPoint(x:frame.maxX-window.frame.width-18,y:frame.maxY-18))
        }
        panel=window
        window.orderFrontRegardless()
    }
}
