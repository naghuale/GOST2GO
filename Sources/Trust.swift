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
    func inspect() {
        validity = nil
        certificateAccepted = nil
        guard let address=URL(string:url), let host=address.host, !host.isEmpty,
              address.user==nil,address.password==nil,["http","https"].contains(address.scheme?.lowercased() ?? "") else {
            report=uiText("Enter an HTTP or HTTPS address without credentials");return
        }
        guard address.scheme?.lowercased()=="https" else {
            report=uiText("🔓 HTTP · no TLS. No request sent.");return
        }
        var c=URLComponents()
        c.scheme="https";c.host=host;c.port=address.port;c.path="/"
        guard let target=c.url else {report=uiText("Check the address");return}
        busy=true
        report=uiText("Connecting to ")+host
        let p=TrustProbe()
        probe=p
        p.run(target){[weak self] result, accepted, validity in
            DispatchQueue.main.async {self?.validity=validity; self?.certificateAccepted=accepted; self?.report=result; self?.busy=false; self?.probe=nil}
        }
    }
}

final class TrustProbe: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private var result:String?
    private var accepted:Bool?
    private var validity:CertificateWindow?
    private var done:((String,Bool?,CertificateWindow?)->Void)?
    func run(_ url:URL, _ callback:@escaping(String,Bool?,CertificateWindow?)->Void) {
        done=callback
        let cfg=URLSessionConfiguration.ephemeral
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
        result=(valid ? uiText("🔒 Certificate accepted by macOS"):uiText("⚠️ Certificate rejected · ")+((error as Error?)?.localizedDescription ?? uiText("Trust error")))+warning
        completionHandler(.cancelAuthenticationChallenge,nil)
    }
    func urlSession(_ session:URLSession,task:URLSessionTask,willPerformHTTPRedirection response:HTTPURLResponse,newRequest request:URLRequest,completionHandler:@escaping(URLRequest?)->Void) {completionHandler(nil)}
    func urlSession(_ session:URLSession,task:URLSessionTask,didCompleteWithError error:Error?) {
        done?(result ?? (uiText("◌ Trust unknown · ")+(error?.localizedDescription ?? uiText("No certificate data"))), accepted, validity)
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
                TextField("https://example.org",text:$model.url)
                Button("Check address"){model.inspect()}.disabled(model.busy)
            }.controlSize(.large)
            if let cert = model.validity { CyberBadge(cert.label,cert.tone) }
            Text(uiText(model.report)).textSelection(.enabled).font(.headline)
            Divider()
            Text("🔓 HTTP — unencrypted request\n🔒 TLS — certificate accepted by macOS\n⚠️ TLS — certificate validation failed\n◌ TLS — trust unknown")
                .lineSpacing(10).foregroundStyle(.secondary)
            Spacer()
        }.padding(30)
    }
}
