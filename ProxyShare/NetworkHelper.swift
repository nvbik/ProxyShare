import Foundation
import Darwin

struct InterfaceAddress: Equatable {
    let ip: String
    let interfaceName: String
    let label: String
}

enum NetworkHelper {
    /// Returns the best IP address for sharing proxy over Personal Hotspot or Wi-Fi.
    /// Priority: bridge100 (Personal Hotspot) -> en0 (Wi-Fi) -> 127.0.0.1 (Localhost).
    static func preferredShareAddress() -> InterfaceAddress {
        let all = allIPv4Addresses()

        // 1. Personal Hotspot (Điểm truy cập cá nhân) usually uses bridge100 (172.20.10.1)
        if let hotspot = all.first(where: { $0.interfaceName.hasPrefix("bridge") }) {
            return InterfaceAddress(
                ip: hotspot.ip,
                interfaceName: hotspot.interfaceName,
                label: "Điểm truy cập cá nhân"
            )
        }

        // 2. Wi-Fi (en0)
        if let wifi = all.first(where: { $0.interfaceName == "en0" }) {
            return InterfaceAddress(
                ip: wifi.ip,
                interfaceName: wifi.interfaceName,
                label: "Wi-Fi"
            )
        }

        // 3. Fallback when Hotspot/Wi-Fi is not active yet
        return InterfaceAddress(ip: "127.0.0.1", interfaceName: "lo0", label: "Cục bộ")
    }

    static func allIPv4Addresses() -> [InterfaceAddress] {
        var results: [InterfaceAddress] = []
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let firstAddr = ifaddr else {
            return results
        }
        defer { freeifaddrs(ifaddr) }

        var ptr: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let current = ptr {
            let flags = Int32(current.pointee.ifa_flags)
            let isUp = (flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING)
            let isLoopback = (flags & IFF_LOOPBACK) != 0

            if isUp && !isLoopback, let addr = current.pointee.ifa_addr, addr.pointee.sa_family == UInt8(AF_INET) {
                let name = String(cString: current.pointee.ifa_name)
                var hostname = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                let res = getnameinfo(
                    addr,
                    socklen_t(addr.pointee.sa_len),
                    &hostname,
                    socklen_t(hostname.count),
                    nil,
                    0,
                    NI_NUMERICHOST
                )
                if res == 0 {
                    let ip = String(cString: hostname)
                    let label: String
                    if name.hasPrefix("bridge") {
                        label = "Điểm truy cập cá nhân"
                    } else if name == "en0" {
                        label = "Wi-Fi"
                    } else if name.hasPrefix("pdp_ip") {
                        label = "Di động 4G/5G"
                    } else {
                        label = name
                    }
                    results.append(InterfaceAddress(ip: ip, interfaceName: name, label: label))
                }
            }
            ptr = current.pointee.ifa_next
        }
        return results
    }
}
