import AppKit
import SwiftUI

@main enum DesktopPreview {
    @MainActor static func main() throws {
        _=NSApplication.shared
        precondition(Bundle.main.bundleIdentifier=="local.gost2go.recovery-preview")
        NSApp.setActivationPolicy(.accessory)
        NSApp.appearance=NSAppearance(named:.darkAqua)
        NSApp.finishLaunching()
        UserDefaults.standard.set("ru",forKey:"ui.language")
        let m=ControlModel()
        m.profiles=["primary.test","backup.test"]
        m.activeHost=m.profiles[0]
        m.engines["xray"]=EngineState(pin:"fixture",active:false)
        m.connection.finish(active:false,failed:false,refresh:true)
        m.status="Xray stopped"
        let menu=StatusPanel(model:m,proxy:m.systemProxy)
        precondition(menu.profileAction("backup.test")=="choose")
        m.engines["xray"]?.active=true
        precondition(menu.profileAction("backup.test")=="switch-profile")
        m.tun=true
        precondition(menu.profileAction("backup.test")==nil)
        m.tun=false
        m.engines["xray"]?.active=false
        print("PASS 3 profile selection decisions without engine calls")
        let o=DesktopOptions()
        o.repo="fixture/client"
        func shot<V:View>(_ root:V,_ name:String,_ width:CGFloat) throws {
            let view=NSHostingView(rootView:root.frame(width:width).background(NexusTheme.canvas)
                .environment(\.locale,Locale(identifier:"ru")).environment(\.colorScheme,.dark)
                .foregroundColor(NexusTheme.ink).tint(NexusTheme.accent).buttonStyle(CyberButton()))
            let win=NSWindow(contentRect:NSRect(x:0,y:0,width:width,height:500),styleMask:[.titled],backing:.buffered,defer:false)
            win.contentView=view
            win.setContentSize(view.fittingSize)
            win.orderFront(nil)
            RunLoop.main.run(until:Date().addingTimeInterval(0.6))
            view.layoutSubtreeIfNeeded()
            let image=view.bitmapImageRepForCachingDisplay(in:view.bounds)!
            view.cacheDisplay(in:view.bounds,to:image)
            try image.representation(using:.png,properties:[:])!.write(to:URL(fileURLWithPath:"build/"+name+".png"))
            win.orderOut(nil)
        }
        try shot(StatusPanel(model:m,proxy:m.systemProxy),"StatusPanel",392)
        try shot(VStack(spacing:16){DesktopSettings()}.environmentObject(o).padding(20),"AppSettings",760)
    }
}
