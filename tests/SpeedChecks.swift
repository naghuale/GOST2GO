// Compile with ProfileChecks.swift and SpeedHistory.swift only. No Keychain access.
import Foundation

struct ProfileVault {
    let home: URL
    func exportData(_ name:String, protected:Bool) throws -> Data { fatalError("unexpected external probe") }
}

@main enum SpeedChecks {
    @MainActor static func main() async throws {
        let suite = UUID().uuidString
        let store = UserDefaults(suiteName:suite)!
        defer { store.removePersistentDomain(forName:suite) }
        let home = FileManager.default.temporaryDirectory.appendingPathComponent(suite)
        try FileManager.default.createDirectory(at:home.appendingPathComponent("profiles"),withIntermediateDirectories:true)
        defer { try? FileManager.default.removeItem(at:home) }
        let checks = ProfileChecks()
        checks.history = SpeedHistory(defaults:store)
        let clean = SpeedSample(date:Date(),mbps:50,ms:25,failure:nil,upload:30,jitter:1,udpSent:12,udpReceived:12)
        var impaired = clean
        impaired.udpReceived = 10
        impaired.jitter = 24
        impaired.upload = 5
        precondition(abs(impaired.loss! - 100/6.0) < 0.001)
        precondition(SpeedSummary.shouldSwitch(current:SpeedSummary([impaired]).score!,alternative:SpeedSummary([clean]).score!))
        precondition(!SpeedSummary.shouldSwitch(current:90,alternative:100))
        impaired.udpReceived = 0
        precondition(impaired.loss == nil)
        let old = try JSONDecoder().decode(SpeedSample.self,from:Data(#"{"date":0,"mbps":42,"ms":70}"#.utf8))
        precondition(old.valid && old.upload == nil && old.loss == nil)
        let fast = ProfileMeasurement(ms:120,ip:nil,error:nil,mbps:90)
        let slow = ProfileMeasurement(ms:120,ip:nil,error:nil,mbps:20)
        let lowDelay = ProfileMeasurement(ms:10,ip:nil,error:nil,mbps:80)
        func pick(_ rows:[ProfileMeasurement], mode:GroupMode = .smart, incumbent:String? = nil) async -> String? {
            await withCheckedContinuation { continuation in
                checks.runGroup(rows.indices.map { String($0) },mode:mode,home:home,incumbent:incumbent,measure:{ name,_,_ in
                    rows[Int(name)!]
                }) { continuation.resume(returning:$0) }
            }
        }
        let bySpeed = await pick([slow,fast])
        precondition(bySpeed == "1")
        let variable = await pick([lowDelay,fast])
        precondition(variable == "1") // Variation offsets the lower TTFB.
        checks.history.clear(SpeedHistory.key(home:home,name:"0",protected:false))
        let byDelay = await pick([lowDelay,fast])
        precondition(byDelay == "0")
        let failed = await pick([.failed("timeout"),.failed("tls")])
        precondition(failed == nil)
        let key = SpeedHistory.key(home:home,name:"1",protected:false)
        let copy = SpeedHistory(defaults:store)
        precondition(copy[key].count == 4 && SpeedSummary(copy[key]).score == nil)
        checks.history.clear(key)
        let stable = await pick([fast,slow])
        precondition(stable == "1")
        let sample = SpeedSample(date:Date(),mbps:50,ms:100,failure:nil)
        for _ in 0..<32 { checks.history.record(sample,for:key) }
        checks.history.record(SpeedSample(date:Date(),mbps:nil,ms:nil,failure:"access"),for:key)
        let saved = SpeedHistory(defaults:store)[key]
        precondition(saved.count == 30 && SpeedSummary(saved).attempts == 10 && saved.first!.valid)
        precondition(SpeedSummary(saved,now:Date().addingTimeInterval(604801)).score == nil)
        try Data().write(to:home.appendingPathComponent("profiles/1.json"))
        precondition(SpeedHistory.key(home:home,name:"1",protected:false) != key)
        checks.history.clear(key)
        precondition(SpeedHistory(defaults:store)[key].isEmpty)
        checks.history.clear(SpeedHistory.key(home:home,name:"0",protected:false))
        let close = ProfileMeasurement(ms:120,ip:nil,error:nil,mbps:86)
        let retained = await pick([close,fast],incumbent:"0")
        precondition(retained == "0")
        let switched = await pick([.failed("timeout"),fast],incumbent:"0")
        precondition(switched == "1")
        let urls = [ProfileMeasurement(ms:140,ip:"127.0.0.1",error:nil),ProfileMeasurement(ms:10,ip:"127.0.0.1",error:nil)]
        let fallback = await pick(urls,mode:.fallback)
        let urlTest = await pick(urls,mode:.urlTest)
        precondition(fallback == "0" && urlTest == "1")
        print("PASS Smart speed, latency, failures, stability, history, revision, URL Test and Fallback")
    }
}
