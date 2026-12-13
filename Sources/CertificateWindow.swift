import Foundation
import Security

struct CertificateWindow: Equatable {
    let start:Date
    let end:Date

    init(start:Date,end:Date) {
        self.start = start
        self.end = end
    }

    init?(_ cert:SecCertificate) {
        if #available(macOS 15, *) {
            guard let from = SecCertificateCopyNotValidBeforeDate(cert),
                  let to = SecCertificateCopyNotValidAfterDate(cert) else { return nil }
            self.init(start:from as Date,end:to as Date)
        } else {
            guard let fields = SecCertificateCopyValues(cert,nil,nil) as? [String:Any] else { return nil }
            func date(_ oid:CFString) -> Date? {
                let item = fields[oid as String] as? [String:Any]
                let value = item?[kSecPropertyKeyValue as String]
                if let date = value as? Date { return date }
                return (value as? NSNumber).map { Date(timeIntervalSinceReferenceDate:$0.doubleValue) }
            }
            guard let from = date(kSecOIDX509V1ValidityNotBefore),
                  let to = date(kSecOIDX509V1ValidityNotAfter) else { return nil }
            self.init(start:from,end:to)
        }
    }

    static func leaf(_ blocks:[String]?) -> Self? {
        guard let raw = blocks?.joined(separator:"\n").components(separatedBy:"-----BEGIN CERTIFICATE-----").dropFirst().first,
              let base64 = raw.components(separatedBy:"-----END CERTIFICATE-----").first,
              let data = Data(base64Encoded:base64,options:.ignoreUnknownCharacters),
              let cert = SecCertificateCreateWithData(nil,data as CFData) else { return nil }
        return Self(cert)
    }

    enum Risk { case normal, soon, urgent, expired, future }
    func risk(at now:Date = Date()) -> Risk {
        if now < start { return .future }
        let seconds = end.timeIntervalSince(now)
        if seconds <= 0 { return .expired }
        if seconds <= 7*86400 { return .urgent }
        if seconds <= 30*86400 { return .soon }
        return .normal
    }

    var label:String {
        let ru = UserDefaults.standard.string(forKey:"ui.language") == "ru"
        let style = Date.FormatStyle(date:.abbreviated,time:.shortened).locale(Locale(identifier:ru ? "ru" : "en"))
        let date = end.formatted(style)
        switch risk() {
        case .expired: return (ru ? "Истёк · " : "Expired · ") + date
        case .future: return (ru ? "Действует с " : "Not valid until ") + start.formatted(style)
        case .normal: return (ru ? "Действует до " : "Valid until ") + date
        case .urgent,.soon:
            let days = max(1,Int(ceil(end.timeIntervalSinceNow/86400)))
            return (ru ? "Осталось \(days) дн." : "Expires in \(days) d") + " · " + date
        }
    }
}
