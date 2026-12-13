import Foundation

@main enum RateWindow {
    static func main() {
        var rates = Rates()
        func sample(_ second: UInt64,_ rx: UInt64,_ tx: UInt64) {
            rates.record(Reading(session:"fixture",time:second*1_000_000_000,rx:rx,tx:tx,canProbe:false))
        }
        sample(0,0,0)
        sample(2,40,60)
        let peak = rates.current!
        precondition(peak.rx==20 && peak.tx==30)
        sample(4,40,60)
        precondition(rates.current?.rx==0 && rates.current?.tx==0)
        precondition(rates.last?.rx==40 && rates.last?.tx==60)
        for i in 1...60 {
            let time = 2+Double(i)/30
            let dx = peak.position(at:time-1.0/30)-peak.position(at:time)
            precondition(abs(dx-1.0/3600)<1e-12)
        }
        sample(7,70,120)
        precondition(rates.current?.rx==10 && rates.current?.tx==20)
        for i in 8...200 { sample(UInt64(i),70,120) }
        precondition(rates.history.first?.recorded==79)
        sample(201,0,0)
        precondition(rates.current == nil && !rates.history.isEmpty)
        sample(203,20,20)
        let gap = Speed.frame(rates.history,at:204)
        precondition(gap.points.last?.recorded == 200)
        sample(205,60,80)
        for i in 0...30 {
            let frame = Speed.frame(rates.history,at:205.5+Double(i)/15)
            precondition(frame.points.last?.position(at:frame.time) == 1)
            precondition(abs(frame.points.last!.rx - (10+Double(i)/3))<1e-8)
        }
        rates.interrupt()
        precondition(rates.current == nil && rates.last == nil)
        sample(207,20000,20000)
        precondition(rates.current == nil)
        print("PASS idle totals, constant scrolling, irregular samples, window clipping and reset")
    }
}
