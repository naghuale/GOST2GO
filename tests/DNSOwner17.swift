// Disposable unprivileged stand-in for the app. No DNS privileges or API calls.
import Foundation
guard getuid() >= 501 else { exit(2) }
print(ProcessInfo.processInfo.processIdentifier)
fflush(stdout)
_ = readLine()
