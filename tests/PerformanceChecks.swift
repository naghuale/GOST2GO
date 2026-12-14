import Foundation

@main struct PerformanceChecks {
    static func main() {
        var trend = ServiceTrend()
        func record(_ i: UInt64, _ energy: UInt64?, start: UInt64 = 1) {
            trend.record(ServiceSample(pid: 8, start: start, time: Double(i)*2,
                cpu: i*1_000_000_000, rss: 32*1048576, threads: 2, energyNJ: energy))
        }
        for i in UInt64(0)...35 { record(i, (i+1)*20_000_000) }
        trend.capture()
        precondition(trend.metrics.allSatisfy { $0.count == 30 })
        precondition(trend.reference == [50,32,10])
        record(36,nil)
        record(37,100)
        precondition(trend.power.isEmpty && trend.points.last == 50)
        record(38,50)
        precondition(trend.power.isEmpty)
        record(39,70,start: 2)
        precondition(trend.reference == nil && trend.points.isEmpty && trend.last != nil)
        record(40,90,start: 2)
        record(45,110,start: 2)
        precondition(trend.metrics.allSatisfy { $0.isEmpty })
        trend.record(nil)
        precondition(trend.last == nil)
        let first = ServiceSample.read(getpid())!
        var sum = 0.0
        for i in 1...1_000_000 { sum += sqrt(Double(i)) }
        let second = ServiceSample.read(getpid())!
        trend.record(first)
        trend.record(second)
        precondition(sum > 0 && trend.points.last! > 0 && trend.memory.last! > 0)
        print("PASS self CPU, RSS, energy mW",trend.power.last as Any)
    }
}
