import Foundation
import Darwin

/// Dual-protocol (HTTP + SOCKS5) proxy server using a POSIX BSD TCP socket bound to 0.0.0.0:<port>.
/// Using BSD sockets instead of NWListener ensures incoming connections from Personal Hotspot
/// (bridge100 / 172.20.10.x) and Wi-Fi (en0) are accepted reliably inside NEPacketTunnelProvider.
final class ProxyServer {
    private let config: ProxyConfig
    private let acceptQueue = DispatchQueue(label: "com.proxyshare.server.accept", qos: .userInitiated)
    private let statsQueue = DispatchQueue(label: "com.proxyshare.stats")

    private var serverFD: Int32 = -1
    private var isRunningFlag = false
    private var mitmPool: MITMServerPool?

    private var activeConnections: Int = 0
    private var totalConnections: Int = 0
    private var bytesIn: UInt64 = 0
    private var bytesOut: UInt64 = 0
    private var recentLogs: [String] = []
    private let maxLogs = 60

    init(config: ProxyConfig) {
        self.config = config
    }

    func start(completion: @escaping (Error?) -> Void) {
        let port = config.port
        guard port > 0 else {
            completion(NSError(domain: "ProxyServer", code: -1, userInfo: [NSLocalizedDescriptionKey: "Cổng không hợp lệ"]))
            return
        }

        if config.httpsDecryptEnabled && !config.rootCAKeyBase64.isEmpty {
            self.mitmPool = MITMServerPool(
                rootCAKeyBase64: config.rootCAKeyBase64,
                onLog: { [weak self] entry in self?.appendLog(entry) },
                onBytes: { [weak self] inBytes, outBytes in self?.recordBytes(inBytes: inBytes, outBytes: outBytes) }
            )
        }

        let fd = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else {
            let err = errno
            completion(NSError(domain: NSPOSIXErrorDomain, code: Int(err), userInfo: [
                NSLocalizedDescriptionKey: "Không thể tạo socket TCP (errno \(err))"
            ]))
            return
        }

        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &yes, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: INADDR_ANY.bigEndian)

        let bindResult = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }

        guard bindResult == 0 else {
            let err = errno
            Darwin.close(fd)
            completion(NSError(domain: NSPOSIXErrorDomain, code: Int(err), userInfo: [
                NSLocalizedDescriptionKey: "Không thể mở cổng \(port) (errno \(err))"
            ]))
            return
        }

        guard Darwin.listen(fd, 128) == 0 else {
            let err = errno
            Darwin.close(fd)
            completion(NSError(domain: NSPOSIXErrorDomain, code: Int(err), userInfo: [
                NSLocalizedDescriptionKey: "Không thể lắng nghe cổng \(port) (errno \(err))"
            ]))
            return
        }

        self.serverFD = fd
        self.isRunningFlag = true
        self.appendLog("[SYSTEM] Socket 0.0.0.0:\(port) sẵn sàng (HTTP + SOCKS5)")

        acceptQueue.async { [weak self] in
            self?.acceptLoop(listenFD: fd)
        }

        completion(nil)
    }

    func stop() {
        isRunningFlag = false
        let fd = serverFD
        serverFD = -1
        if fd >= 0 {
            Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
        mitmPool?.stopAll()
        mitmPool = nil
    }

    func currentStats() -> TunnelStatusPayload {
        statsQueue.sync {
            TunnelStatusPayload(
                isRunning: isRunningFlag && serverFD >= 0,
                listeningPort: config.port,
                activeConnections: activeConnections,
                totalConnections: totalConnections,
                bytesIn: bytesIn,
                bytesOut: bytesOut,
                recentLogs: recentLogs
            )
        }
    }

    private func acceptLoop(listenFD: Int32) {
        while isRunningFlag {
            var clientAddr = sockaddr_in()
            var clientLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr -> Int32 in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.accept(listenFD, sockPtr, &clientLen)
                }
            }

            if clientFD < 0 {
                if !isRunningFlag { break }
                let err = errno
                if err == EINTR { continue }
                if err == EBADF || err == EINVAL { break }
                usleep(50_000)
                continue
            }

            var yes: Int32 = 1
            setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
            setsockopt(clientFD, IPPROTO_TCP, TCP_NODELAY, &yes, socklen_t(MemoryLayout<Int32>.size))

            handleClient(fd: clientFD)
        }
    }

    private func handleClient(fd: Int32) {
        statsQueue.async {
            self.activeConnections += 1
            self.totalConnections += 1
        }

        let handler = ProxyConnection(
            clientFD: fd,
            config: config,
            mitmPool: mitmPool,
            onLog: { [weak self] entry in self?.appendLog(entry) },
            onBytes: { [weak self] inBytes, outBytes in self?.recordBytes(inBytes: inBytes, outBytes: outBytes) },
            onClose: { [weak self] in
                self?.statsQueue.async {
                    guard let self else { return }
                    self.activeConnections = max(0, self.activeConnections - 1)
                }
            }
        )
        handler.start()
    }

    private func appendLog(_ message: String) {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        let line = "[\(formatter.string(from: Date()))] \(message)"
        statsQueue.async {
            self.recentLogs.append(line)
            if self.recentLogs.count > self.maxLogs {
                self.recentLogs.removeFirst(self.recentLogs.count - self.maxLogs)
            }
        }
    }

    private func recordBytes(inBytes: UInt64, outBytes: UInt64) {
        statsQueue.async {
            self.bytesIn &+= inBytes
            self.bytesOut &+= outBytes
        }
    }
}
