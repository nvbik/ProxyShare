import Foundation
import Network

/// Dual-protocol (HTTP + SOCKS5) proxy listener bound to all interfaces (Hotspot, Wi-Fi, Loopback).
final class ProxyServer {
    private let config: ProxyConfig
    private let queue = DispatchQueue(label: "com.proxyshare.server")
    private let statsQueue = DispatchQueue(label: "com.proxyshare.stats")

    private var listener: NWListener?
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
        guard let port = NWEndpoint.Port(rawValue: config.port) else {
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

        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true

        do {
            let listener = try NWListener(using: params, on: port)
            self.listener = listener

            var didComplete = false
            listener.stateUpdateHandler = { [weak self] state in
                switch state {
                case .ready:
                    if !didComplete {
                        didComplete = true
                        self?.appendLog("[SYSTEM] Proxy lắng nghe cổng \(port.rawValue) (HTTP + SOCKS5)")
                        completion(nil)
                    }
                case .failed(let error):
                    if !didComplete {
                        didComplete = true
                        completion(error)
                    }
                default:
                    break
                }
            }

            listener.newConnectionHandler = { [weak self] conn in
                self?.accept(conn)
            }

            listener.start(queue: queue)
        } catch {
            completion(error)
        }
    }

    func stop() {
        listener?.cancel()
        listener = nil
        mitmPool?.stopAll()
        mitmPool = nil
    }

    func currentStats() -> TunnelStatusPayload {
        statsQueue.sync {
            TunnelStatusPayload(
                isRunning: listener != nil,
                listeningPort: config.port,
                activeConnections: activeConnections,
                totalConnections: totalConnections,
                bytesIn: bytesIn,
                bytesOut: bytesOut,
                recentLogs: recentLogs
            )
        }
    }

    private func accept(_ connection: NWConnection) {
        statsQueue.async {
            self.activeConnections += 1
            self.totalConnections += 1
        }

        let handler = ProxyConnection(
            client: connection,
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
