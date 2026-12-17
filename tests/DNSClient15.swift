// Disposable arm64 fixture. No provider registration or entitlement changes.
import Darwin
import Network
import NetworkExtension
import Foundation

// Compile-time surface only. Do not equate metadata with a verified DNS client.
final class MetadataProbe: NEDNSProxyProvider {
    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        let _: Data? = flow.metaData.sourceAppAuditToken
        let _: String = flow.metaData.sourceAppSigningIdentifier
        return false
    }
}

let name = CommandLine.arguments[1]
let target = CommandLine.arguments[2]
guard target == "2001:db8:1::42", name.hasSuffix(".test") else { exit(2) }
print("ready")
fflush(stdout)
guard readLine() == "go" else { exit(2) }
var hints = addrinfo()
hints.ai_family = AF_INET6
hints.ai_socktype = SOCK_STREAM
var results: UnsafeMutablePointer<addrinfo>?
guard getaddrinfo(name+".", "443", &hints, &results) == 0, let result = results else {
    print("blocked")
    exit(0)
}
var numeric = [CChar](repeating: 0, count: Int(NI_MAXHOST))
guard getnameinfo(result.pointee.ai_addr, result.pointee.ai_addrlen, &numeric,
                  socklen_t(numeric.count), nil, 0, NI_NUMERICHOST) == 0,
      String(cString: numeric) == target else { exit(3) }
freeaddrinfo(result)
print("resolved")
fflush(stdout)
let tls = NWProtocolTLS.Options()
sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, name)
let client = NWConnection(host: NWEndpoint.Host(target), port: 443,
                          using: NWParameters(tls: tls, tcp: NWProtocolTCP.Options()))
let done = DispatchSemaphore(value: 0)
client.stateUpdateHandler = { state in
    if case .failed = state { done.signal() }
}
client.start(queue: .global())
_ = done.wait(timeout: .now()+1)
client.cancel()
