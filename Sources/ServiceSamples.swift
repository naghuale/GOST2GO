import Foundation
import Darwin

struct ServiceSample {
    let pid: Int32
    let start: UInt64
    let time: Double
    let cpu: UInt64
    let rss: UInt64
    let threads: Int32
    var energyNJ: UInt64?

    private static func energy(_ pid: Int32) -> UInt64? {
        var usage = rusage_info_v6()
        let status = withUnsafeMutablePointer(to: &usage) {
            $0.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) {
                proc_pid_rusage(pid, RUSAGE_INFO_V6, $0)
            }
        }
        // Some systems return a permanent zero for unsupported accounting.
        return status == 0 && usage.ri_energy_nj > 0 ? usage.ri_energy_nj : nil
    }

    static func read(_ pid: Int32, expected: String? = nil) -> Self? {
        var info = proc_taskallinfo()
        let size = Int32(MemoryLayout<proc_taskallinfo>.size)
        guard pid > 1, proc_pidinfo(pid, PROC_PIDTASKALLINFO, 0, &info, size) == size else { return nil }
        if let expected {
            var path = [CChar](repeating: 0, count: 4096)
            guard proc_pidpath(pid, &path, 4096) > 0, String(cString: path) == expected else { return nil }
        }
        let task = info.ptinfo
        // Darwin task CPU counters use Mach ticks, not nanoseconds on Apple Silicon.
        var scale = mach_timebase_info_data_t()
        guard mach_timebase_info(&scale) == KERN_SUCCESS, scale.denom > 0 else { return nil }
        let ticks = task.pti_total_user + task.pti_total_system
        let ns = UInt64(Double(ticks) * Double(scale.numer) / Double(scale.denom))
        return Self(pid: pid, start: info.pbsd.pbi_start_tvsec * 1_000_000 + info.pbsd.pbi_start_tvusec,
                    time: ProcessInfo.processInfo.systemUptime, cpu: ns,
                    rss: task.pti_resident_size, threads: task.pti_threadnum, energyNJ: energy(pid))
    }

    static func core(_ name: String, home: URL, pin: String, previous: ServiceSample?) -> Self? {
        guard pin.range(of: #"^[0-9]+\.[0-9]+\.[0-9]+$"#, options: .regularExpression) != nil else { return nil }
        let folder = home.appendingPathComponent(name)
        let path = folder.appendingPathComponent(pin).appendingPathComponent(name).path
        func sampleCore(_ pid: Int32) -> Self? {
            if let sample = read(pid, expected: path) { return sample }
            guard name == "xray", pin == "26.11.9" else { return nil }
            return read(pid, expected: path + "-mtls")
        }
        if let previous, let sample = sampleCore(previous.pid), sample.start == previous.start {
            return sample
        }
        struct Record: Decodable { let pid: Int32 }
        if let data = try? Data(contentsOf: folder.appendingPathComponent("process.json")),
           let record = try? JSONDecoder().decode(Record.self, from: data),
           let sample = sampleCore(record.pid) { return sample }

        // Restrict lookup to our own launch agent. Never match other clients by binary name.
        let job = Process(), pipe = Pipe()
        job.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        job.arguments = ["list", "local.gost2go." + name]
        job.standardOutput = pipe
        job.standardError = FileHandle.nullDevice
        do { try job.run() } catch { return nil }
        let output = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        job.waitUntilExit()
        guard job.terminationStatus == 0 else { return nil }
        for line in output.split(separator: "\n") {
            let parts = line.split(whereSeparator: { $0.isWhitespace })
            if parts.count == 3, parts[0] == "\"PID\"", let pid = Int32(parts[2].dropLast()) {
                return sampleCore(pid)
            }
        }
        return nil
    }
}

struct ServiceTrend {
    var last: ServiceSample?
    var points = [Double]()
    var memory = [Double]()
    var power = [Double]()
    var reference: [Double?]?

    var metrics: [[Double]] { [points, memory, power] }

    mutating func capture() {
        reference = metrics.map { values -> Double? in
            let window = values.suffix(5)
            return window.count == 5 ? window.reduce(0,+) / 5 : nil
        }
    }

    mutating func record(_ sample: ServiceSample?) {
        defer { last = sample }
        guard let sample, let last, last.pid == sample.pid, last.start == sample.start,
              sample.time > last.time, sample.time - last.time < 8, sample.cpu >= last.cpu else {
            self = ServiceTrend()
            return
        }
        points.append(Double(sample.cpu - last.cpu) / (sample.time - last.time) / 10_000_000)
        memory.append(Double(sample.rss) / 1048576)
        if let end = sample.energyNJ, let begin = last.energyNJ, end >= begin {
            // nJ per second to mW. Never bridge unavailable intervals.
            power.append(Double(end - begin) / (sample.time - last.time) / 1e6)
        } else { power.removeAll() }
        if points.count > 30 { points.removeFirst(); memory.removeFirst() }
        if power.count > 30 { power.removeFirst() }
    }
}
