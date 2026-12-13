import Foundation
import Security
import SwiftUI

final class TrustModel: ObservableObject {
    @Published var url = ""
    @Published var report = "No check yet"
    @Published var busy = false
    @Published var certificateAccepted: Bool?
    @Published var validity:CertificateWindow?
    private var probe: TrustProbe?
    @Published var stages: [Double?]?
    @Published var measuredHost: String?
    private(set) var timingHistory: [[Double?]] = []
    private var lastTarget: URL?
    private(set) var plainHTTP = false
    func inspect(measure: Bool = false) {
        guard !busy else { return }
        plainHTTP = false
        stages = nil
        measuredHost = nil
        validity = nil
        certificateAccepted = nil
        guard let address=URL(string:url), let host=address.host, !host.isEmpty,
              address.user==nil,address.password==nil,["http","https"].contains(address.scheme?.lowercased() ?? "") else {
            report=uiText("Enter an HTTP or HTTPS address without credentials");return
        }
        guard address.scheme?.lowercased()=="https" else {
            plainHTTP = true
            report=uiText("HTTP · no TLS. No request sent.");return
        }
        var c=URLComponents()
        c.scheme="https";c.host=host;c.port=address.port;c.path="/"
        guard let target=c.url else {report=uiText("Check the address");return}
        busy=true
        report=uiText("Connecting to ")+host
        let p=TrustProbe()
        probe=p
        p.measure = measure
        p.run(target){[weak self] result, accepted, validity, stages in
            DispatchQueue.main.async {
                guard let self else { return }
                if let stages {
                    if self.lastTarget != target { self.timingHistory.removeAll() }
                    self.lastTarget = target
                    self.timingHistory = Array(self.timingHistory.suffix(15)) + [stages]
                }
                self.stages = stages
                self.measuredHost = host
                self.validity = validity
                self.certificateAccepted = accepted
                self.report = result
                self.busy = false
                self.probe = nil
            }
        }
    }
}

final class TrustProbe: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private var result:String?
    private var accepted:Bool?
    private var validity:CertificateWindow?
    var measure = false
    private var stages: [Double?]?
    private var done:((String,Bool?,CertificateWindow?,[Double?]?)->Void)?
    func run(_ url:URL, _ callback:@escaping(String,Bool?,CertificateWindow?,[Double?]?)->Void) {
        done=callback
        let cfg=URLSessionConfiguration.ephemeral
        cfg.urlCache=nil
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.httpShouldSetCookies=false
        cfg.urlCredentialStorage=nil
        cfg.timeoutIntervalForResource=15
        let session=URLSession(configuration:cfg,delegate:self,delegateQueue:nil)
        var r=URLRequest(url:url)
        r.httpMethod="HEAD"
        session.dataTask(with:r).resume()
        session.finishTasksAndInvalidate()
    }
    func urlSession(_ session:URLSession,didReceive challenge:URLAuthenticationChallenge,completionHandler:@escaping(URLSession.AuthChallengeDisposition,URLCredential?)->Void) {
        guard let trust=challenge.protectionSpace.serverTrust else { completionHandler(.cancelAuthenticationChallenge,nil);return }
        var error:CFError?
        let valid=SecTrustEvaluateWithError(trust,&error)
        accepted = valid
        let leaf=(SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first
        validity = leaf.flatMap { CertificateWindow($0) }
        let same=leaf.map{SecCertificateCopyNormalizedIssuerSequence($0) == SecCertificateCopyNormalizedSubjectSequence($0)} ?? false
        let warning=same ? uiText(" · Issuer matches subject, possibly self-signed"):""
        result=(valid ? uiText("Certificate accepted by macOS"):uiText("Certificate rejected · ")+((error as Error?)?.localizedDescription ?? uiText("Trust error")))+warning
        if valid && measure { completionHandler(.performDefaultHandling,nil) }
        else { completionHandler(.cancelAuthenticationChallenge,nil) }
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
        guard measure, let t = metrics.transactionMetrics.last, t.resourceFetchType == .networkLoad else { return }
        func span(_ a: Date?, _ b: Date?) -> Double? {
            guard let a, let b, b >= a else { return nil }
            return b.timeIntervalSince(a) * 1000
        }
        let fresh = !t.isReusedConnection
        let tcp = fresh && !(t.networkProtocolName?.hasPrefix("h3") ?? false)
            ? span(t.connectStartDate,t.secureConnectionStartDate) : nil
        let tls = fresh ? span(t.secureConnectionStartDate,t.secureConnectionEndDate) : nil
        stages = [tcp,tls,span(t.fetchStartDate,t.responseStartDate)]
    }
    func urlSession(_ session:URLSession,task:URLSessionTask,willPerformHTTPRedirection response:HTTPURLResponse,newRequest request:URLRequest,completionHandler:@escaping(URLRequest?)->Void) {completionHandler(nil)}
    func urlSession(_ session:URLSession,task:URLSessionTask,didCompleteWithError error:Error?) {
        let trust = result ?? (uiText("Trust unknown · ") + (error?.localizedDescription ?? uiText("No certificate data")))
        var summary = trust
        if measure, let http = task.response as? HTTPURLResponse {
            summary += " · HTTP " + String(http.statusCode)
        } else if measure, accepted == true, let error {
            summary += " · " + error.localizedDescription
        }
        done?(summary, accepted, validity, measure ? stages : nil)
        done=nil
    }
}
struct TrustView: View {
    @ObservedObject var model:TrustModel
    @Environment(\.locale) private var interfaceLocale
    var body: some View {
        let _ = interfaceLocale
        VStack(alignment:.leading,spacing:20){
            Text("Connection security").font(.title.bold())
            Text("This check uses macOS network settings. Other apps may receive a different certificate. The original path, query and cookies are omitted.")
            HStack {
                TextField("https://example.org",text:$model.url).disabled(model.busy)
                Button(uiText("Measure HTTPS")){model.inspect(measure:true)}.disabled(model.busy)
                Button("Check address"){model.inspect()}.disabled(model.busy)
            }.controlSize(.large)
            Text(uiText("Measure HTTPS sends HEAD / via macOS without following redirects.")).font(.caption).foregroundStyle(.secondary)
            if let times = model.stages {
                TimingStrip(labels:["TCP", "TLS", "First byte"], values:times, caption:uiText("macOS · TCP and TLS durations · first byte from start") + " · " + (model.measuredHost ?? ""),history:model.timingHistory)
            }
            if let cert = model.validity { CyberBadge(cert.label,cert.tone) }
            let mark: TLSMark = model.plainHTTP ? .plain : model.certificateAccepted.map { $0 ? .accepted : .rejected } ?? .unknown
            HStack(spacing:10) {
                InstrumentIcon(symbol:mark.symbol,tint:mark.tone,size:30)
                Text(uiText(model.report)).textSelection(.enabled).font(.headline)
            }
            Divider()
            VStack(alignment:.leading,spacing:9) {
                ForEach(TLSMark.allCases,id:\.self) { state in
                    HStack(spacing:10) {
                        InstrumentIcon(symbol:state.symbol,tint:state.tone,size:17)
                        Text(uiText(state.legend)).foregroundStyle(NexusTheme.ink.opacity(0.82))
                    }
                }
            }
            Spacer()
        }.padding(30)
    }
}
