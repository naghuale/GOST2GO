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
        var smart = Rates()
        func reading(_ ms: UInt64, _ pid: String, _ total: UInt64, _ relay: UInt64, _ epoch: String = "a") -> Reading {
            Reading(session:pid,time:ms*1_000_000,rx:total,tx:total,canProbe:false,
                    relay:.init(epoch:epoch,rx:relay,tx:relay))
        }
        smart.record(reading(0,"1",900,100))
        smart.record(reading(500,"1",1000,150))
        let segment = smart.current!.segment
        smart.record(reading(1000,"2",210,200))
        precondition(smart.current?.rx == 100 && smart.current?.segment == segment)
        smart.record(nil)
        precondition(smart.current == nil)
        smart.record(reading(2000,"3",310,300))
        precondition(smart.current?.tx == 100 && smart.current?.segment == segment)
        smart.record(reading(2500,"4",410,400,"b"))
        precondition(smart.current == nil)
        smart.record(reading(5000,"5",510,500,"b"))
        precondition(smart.current == nil)
        var guarded = Rates()
        guarded.record(reading(0,"A",500,100))
        guarded.record(reading(2000,"A",700,300))
        let original = guarded.current!.segment
        guarded.record(nil)
        guarded.record(reading(6000,"B",910,700))
        precondition(guarded.current?.segment == original && guarded.current?.rx == 100)
        guarded.interrupt()
        guarded.record(reading(8000,"C",1000,900))
        precondition(guarded.current?.segment == original && guarded.current?.tx == 100)
        guarded.record(nil)
        guarded.record(reading(14000,"D",1200,1100))
        precondition(guarded.current == nil)
        guarded.record(nil)
        guarded.record(reading(18000,"E",1300,100,"new"))
        precondition(guarded.current == nil)
        for i in 1...600 { smart.record(reading(5000+UInt64(i)*250,"5",510,500,"b")) }
        precondition(smart.history.last!.recorded-smart.history.first!.recorded >= Speed.window)
        print("PASS idle totals, constant scrolling, irregular samples, window clipping and reset")
    }
}
