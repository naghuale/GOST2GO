import SwiftUI

struct SpeedPanel: View {
    @ObservedObject var model: ControlModel
    @ObservedObject var checks: ProfileChecks
    let names: [String]
    @Binding var selected: String
    @Environment(\.dismiss) private var dismiss

    private var protected: Bool { model.protectedProfiles.contains(selected) }

    var body: some View {
        let key = SpeedHistory.key(home:model.home,name:selected,protected:protected)
        let samples = checks.history[key]
        let stats = SpeedSummary(samples)
        VStack(alignment:.leading,spacing:10) {
            HStack {
                Label(uiText("Speed Test"),systemImage:"speedometer")
                    .font(.title2.bold()).foregroundStyle(NexusTheme.accent)
                Spacer()
                Picker("Profile",selection:$selected) {
                    ForEach(names,id:\.self) { name in Text(verbatim:model.displayName(name)).tag(name) }
                }.frame(width:330).disabled(checks.running)
            }
            if let bridge = model.bridges[selected] {
                BridgeRow(model:model,bridge:bridge,id:selected)
            }
            let recent = samples.prefix(16).reversed()
            VStack(spacing:10) {
                HStack(spacing:10) {
                    TelemetryTile(title:"Download speed",symbol:"arrow.down.to.line",
                        value:samples.first?.mbps.map { String(format:"%.2f",$0) } ?? "—",
                        unit:"Mbps",tone:NexusTheme.accent,points:recent.map(\.mbps))
                    TelemetryTile(title:"Upload speed",symbol:"arrow.up.to.line",
                        value:samples.first?.upload.map { String(format:"%.2f",$0) } ?? "—",
                        unit:"Mbps",tone:NexusTheme.signal,points:recent.map(\.upload))
                }
                HStack(spacing:10) {
                    TelemetryTile(title:"First byte",symbol:"waveform.path.ecg",
                        value:samples.first?.ms.map { String($0) } ?? "—",
                        unit:"ms",tone:NexusTheme.signal,points:recent.map { $0.ms.map { Double($0) } })
                    TelemetryTile(title:"UDP jitter",symbol:"waveform",
                        value:samples.first?.jitter.map { String(format:"%.2f",$0) } ?? "—",
                        unit:"ms",tone:NexusTheme.accent,points:recent.map(\.jitter))
                }
                HStack(spacing:10) {
                    TelemetryTile(title:"UDP loss",symbol:"point.3.connected.trianglepath.dotted",
                        value:samples.first?.loss.map { String(format:"%.1f%%",$0) } ?? "—",
                        unit:"\(samples.first?.udpReceived ?? 0)/\(samples.first?.udpSent ?? 0) RX",
                        tone:(samples.first?.loss ?? 0) > 0 ? .orange : NexusTheme.signal,points:recent.map(\.loss))
                    TelemetryTile(title:"Success rate",symbol:"checkmark.circle",
                        value:stats.attempts > 0 ? String(format:"%.0f%%",stats.availability*100) : "—",
                        unit:"\(stats.successes)/\(stats.attempts)",tone:NexusTheme.signal,
                        points:[],ratio:stats.attempts > 0 ? stats.availability : nil)
                }
            }
            HStack {
                Label(uiText("History") + " · \(samples.count)/30",systemImage:"waveform.path.ecg")
                Spacer()
                Text("Smart · " + (stats.score.map { String(format:"%.1f / 100",$0) } ?? "—"))
                    .font(NexusTheme.metric).foregroundStyle(NexusTheme.accent)
                Spacer()
                Button(uiText("Clear history")) { checks.history.clear(key) }
                    .disabled(samples.isEmpty || checks.running)
            }
            HStack {
                Text(uiText("Time"))
                Spacer()
                ForEach(["↓ Mbps","↑ Mbps","TTFB","Jitter","Loss"],id:\.self) { label in
                    Text(uiText(label)).frame(width:label == "Loss" ? 66 : label == "TTFB" ? 76 : label == "Jitter" ? 82 : 90,alignment:.trailing)
                }
            }.font(.caption.monospaced()).foregroundStyle(NexusTheme.accent).padding(.horizontal,10)
            ScrollView {
                if samples.isEmpty { Text(uiText("No speed tests yet")).foregroundStyle(.secondary).padding(40) }
                ForEach(Array(samples.enumerated()),id:\.offset) { _,sample in
                    HStack {
                        Text(sample.date,format:.dateTime.month().day().hour().minute().second()).frame(width:164,alignment:.leading)
                        if let rate = sample.mbps, let ms = sample.ms {
                            Spacer()
                            Text(String(format:"↓ %.2f",rate)).frame(width:90,alignment:.trailing)
                            Text(sample.upload.map { String(format:"↑ %.2f",$0) } ?? "↑ —")
                                .foregroundStyle(sample.uploadFailed == true ? Color.orange : NexusTheme.signal)
                                .frame(width:90,alignment:.trailing)
                            Text("\(ms) ms").frame(width:76,alignment:.trailing)
                            Text(sample.jitter.map { String(format:"%.2f ms",$0) } ?? "—").frame(width:82,alignment:.trailing)
                            Text(sample.loss.map { String(format:"%.1f%%",$0) } ?? "—").frame(width:66,alignment:.trailing)
                        } else {
                            Spacer()
                            Text(uiText(ProfileMeasurement.failed(sample.failure ?? "").label)).foregroundStyle(.orange)
                        }
                    }.font(.system(size:12,design:.monospaced)).frame(height:21)
                }
            }.frame(maxWidth:.infinity).frame(height:137).padding(10).nexusPanel()
            if samples.first?.uploadFailed == true {
                Text(uiText("Upload failed")).font(.caption).foregroundStyle(.orange)
            }
            Text(uiText("Cloudflare sees the exit IP. Each test uses 4 MiB down, 1 MiB up and up to 12 STUN probes via Xray. No UDP replies or unsupported UDP shows —. Disable TUN and automatic selection for manual tests.")).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
            HStack {
                if checks.running {
                    ProgressView().controlSize(.small)
                    Text(uiText("Testing…"))
                    Spacer()
                    Button("Cancel") { checks.cancel() }.disabled(checks.stopping)
                } else {
                    if let result = checks.results[selected], !result.passed, samples.first?.failure != result.error {
                        Text(uiText(result.label)).foregroundStyle(.orange)
                    }
                    Spacer()
                    Button("Done") { dismiss() }
                    Button(uiText("Run speed test")) {
                        checks.speedTest(selected,protected:protected,home:model.home)
                    }.buttonStyle(CyberButton(kind:.primary))
                        .disabled(model.busy || model.tun || model.fallback != nil || !model.profiles.contains(selected))
                }
            }.frame(height:30)
        }.padding(22).frame(width:694).background(NexusTheme.canvas)
            .interactiveDismissDisabled(checks.running)
            .onDisappear { if checks.running { checks.cancel() } }
    }
}
