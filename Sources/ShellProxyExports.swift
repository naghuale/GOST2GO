import Foundation

enum ShellProxyExports {
    static let httpAndHTTPS = """
    export http_proxy="http://127.0.0.1:19080"
    export https_proxy="http://127.0.0.1:19080"
    export HTTPS_PROXY="$https_proxy"
    export no_proxy="localhost,127.0.0.1,::1"
    export NO_PROXY="$no_proxy"
    """

    static let socks = """
    export all_proxy="socks5h://127.0.0.1:19081"
    export ALL_PROXY="$all_proxy"
    export no_proxy="localhost,127.0.0.1,::1"
    export NO_PROXY="$no_proxy"
    """
}
