import Foundation

@main enum FirewallSmart {
    static func main() {
        let keys = ["a.test", "b.test"]
        let t = ContinuousClock.now
        var policy = SmartPolicy()
        let summaries = [560,30].map { latency in
            SpeedSummary([SpeedSample(date: Date(), mbps: latency == 30 ? 100 : 2,
                                      ms: latency, failure: nil)])
        }
        precondition(policy.evaluate(keys, keys:keys, summaries:summaries, now:t).state == .confirming)
        let decision = policy.evaluate(keys, keys:keys, summaries:summaries, now:t.advanced(by:.seconds(300)))
        precondition(decision.state == .switchNow)
        print(decision.hosts[1])
    }
}
