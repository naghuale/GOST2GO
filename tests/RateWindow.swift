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
        precondition(rates.history.isEmpty)
        print("PASS idle totals, constant scrolling, irregular samples, window clipping and reset")
    }
}
