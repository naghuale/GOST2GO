import AppKit
import SwiftUI
import Combine

@main enum FlowPreview {
    static var ticks = [Double]()
    static func tick() { ticks.append(ProcessInfo.processInfo.systemUptime) }
    @MainActor static func main() throws {
        precondition(Bundle.main.bundleIdentifier == "local.gost2go.flow-preview")
        _ = NSApplication.shared
        NSApp.setActivationPolicy(.accessory)
        NSApp.finishLaunching()
        UserDefaults.standard.set("en",forKey:"ui.language")
        var count = 0
        let meter = Telemetry { _,_ in
            count += 1
            if count == 4 { try? await Task.sleep(for:.milliseconds(4600)); return nil }
            let bytes = [0,100,100,2000000,0,3000000,5000000,8000000][min(count,7)] + max(0,count-7)*2000000
            return Data("{\"rx\":\(bytes),\"tx\":0,\"session\":\"local\",\"canProbe\":false}".utf8)
        }
        var motion = FlowMotion()
        motion.set(1,at:1)
        motion.set(0,at:2)
        precondition(abs(motion.frame(at:2.8).power-0.5)<0.0001)
        precondition(motion.frame(at:3.61).power==0)
        let old = motion.frame(at:3)
        motion.set(0.7,at:3)
        precondition(motion.frame(at:3)==old)
        let model = ControlModel()
        model.engines["xray"] = EngineState(pin:"fixture",active:true)
        let live = LiveData()
        var snap = Snapshot()
        snap.session = "fixture"
        for i in 0..<250 {
            snap.ids.append(String(i))
            snap.rows.append(["12:00:00","accepted","tcp","demo.test","443","PROXY"])
        }
        live.accept(snap)
        let begin = ProcessInfo.processInfo.systemUptime
        for _ in 0..<100 { live.accept(snap) }
        print("100 identical snapshots, ms",1000*(ProcessInfo.processInfo.systemUptime-begin))
        let view = NSHostingView(rootView:LiveView(data:live,controls:model,meter:meter)
            .frame(width:1024,height:650).padding().background(NexusTheme.canvas)
            .environment(\.scenePhase,.active).environment(\.locale,Locale(identifier:"en"))
            .environment(\.colorScheme,.dark).foregroundColor(NexusTheme.ink).tint(NexusTheme.accent))
        let win = NSWindow(contentRect:NSRect(x:0,y:0,width:1056,height:682),styleMask:[.titled],backing:.buffered,defer:false)
        win.contentView=view
        win.orderFrontRegardless()
        var seen = [FlowState]()
        let sub = meter.$flow.sink { seen.append($0) }
        let task = Task { await meter.poll(model,enabled:true) }
        var shots = Set<String>()
        let start = ProcessInfo.processInfo.systemUptime
        while ProcessInfo.processInfo.systemUptime-start < 15.6 {
            RunLoop.main.run(until:Date().addingTimeInterval(0.1))
            if shots.insert(meter.flow.rawValue).inserted {
                let image = view.bitmapImageRepForCachingDisplay(in:view.bounds)!
                view.cacheDisplay(in:view.bounds,to:image)
                try image.representation(using:.png,properties:[:])!.write(to:URL(fileURLWithPath:"build/flow-\(shots.count).png"))
                print(shots.count,meter.flow.rawValue)
            }
        }
        sub.cancel()
        win.orderOut(nil)
        win.contentView=nil
        let active = ticks.filter { (4.4...5.8).contains($0-start) }
        let gaps = zip(active,active.dropFirst()).map { $1-$0 }
        print("active timeline ticks",active.count,"max gap ms",(gaps.max() ?? 0)*1000)
        let fade = ticks.filter { (10.1...11.45).contains($0-start) }
        print("decay ticks",fade.count)
        precondition(seen.contains(.idle) && seen.contains(.stale) && seen.contains(.failed) && seen.last == .active)
        func measure<V:View>(_ label:String,_ root:V) throws {
            let surface=NSHostingView(rootView:root.frame(width:1024,height:650).padding().background(NexusTheme.canvas)
                .environment(\.scenePhase,.active).environment(\.locale,Locale(identifier:"en"))
                .environment(\.colorScheme,.dark).foregroundColor(NexusTheme.ink).tint(NexusTheme.accent))
            win.contentView=surface
            win.orderFrontRegardless()
            RunLoop.main.run(until:Date().addingTimeInterval(0.3))
            ticks.removeAll()
            RunLoop.main.run(until:Date().addingTimeInterval(1.6))
            let gaps=zip(ticks,ticks.dropFirst()).map { $1-$0 }
            print(label,ticks.count,"ticks, max gap ms",(gaps.max() ?? 0)*1000)
            let image=surface.bitmapImageRepForCachingDisplay(in:surface.bounds)!
            surface.cacheDisplay(in:surface.bounds,to:image)
            try image.representation(using:.png,properties:[:])!.write(to:URL(fileURLWithPath:"build/flow-"+label+".png"))
            win.orderOut(nil)
            win.contentView=nil
        }
        model.profiles=["primary.test","backup.test","other.test"]
        model.activeHost=model.profiles[0]
        model.connection.finish(active:true,failed:false,refresh:true)
        try measure("overview",OverviewView(model:model,meter:meter))
        model.engines["xray"]?.entry="backup.test"
        try measure("chain",OverviewView(model:model,meter:meter))
        UserDefaults.standard.set(false,forKey:"ui.profiles.list")
        try measure("profiles",ProfilesView(model:model))
        try measure("route",RouteBeam(count:5,index:1,appCount:5,appIndex:1,offset:0,row:live.logRows[0],color:.cyan,pulse:Date()))
        let history=ServiceHistory()
        history.traces[0].last=ServiceSample(pid:4,start:1,time:1,cpu:1,rss:1,threads:1)
        model.tun=true
        try measure("services",ServiceGraph(graph:GraphState(),history:history,controls:model,meter:meter))
        try measure("instrument",CoreOrbit(icon:"cpu",tint:.cyan,live:true,cpu:0.1))
        task.cancel()
        var step=0
        let drop = Telemetry { _,_ in
            step += 1
            let bytes=step == 1 ? 0 : 2400000
            return Data("{\"rx\":\(bytes),\"tx\":\(bytes/3),\"session\":\"lab\",\"canProbe\":false}".utf8)
        }
        model.engines["xray"]?.entry=nil
        model.tun=false
        let both=VStack {
            OverviewView(model:model,meter:drop)
            TrafficPulse(meter:drop,exit:"lab.test",active:true,routed:false).padding(.horizontal,20)
        }.frame(width:1024,height:820).background(NexusTheme.canvas)
            .environment(\.scenePhase,.active).environment(\.locale,Locale(identifier:"en"))
            .environment(\.colorScheme,.dark).foregroundColor(NexusTheme.ink).tint(NexusTheme.accent)
        let stack=NSHostingView(rootView:both)
        win.setContentSize(NSSize(width:1024,height:820))
        win.contentView=stack
        win.orderFrontRegardless()
        let poll=Task { await drop.poll(model,enabled:true) }
        var previous=1.0
        for (index,delay) in [3.7,0.5,0.6,0.9].enumerated() {
            RunLoop.main.run(until:Date().addingTimeInterval(delay))
            let power=drop.motion.frame(at:Date.timeIntervalSinceReferenceDate).power
            print("Overview + Traffic",drop.speed,"power",power)
            precondition(power < previous)
            if index>0 { precondition(drop.flow == .idle && drop.speed=="↓ 0 B/s   ↑ 0 B/s") }
            if index==3 { precondition(power==0 && !drop.fading) }
            previous=power
            let rep=stack.bitmapImageRepForCachingDisplay(in:stack.bounds)!
            stack.cacheDisplay(in:stack.bounds,to:rep)
            try rep.representation(using:.png,properties:[:])!.write(to:URL(fileURLWithPath:"build/drop-"+String(index)+".png"))
        }
        poll.cancel()
        win.orderOut(nil)
    }
}
