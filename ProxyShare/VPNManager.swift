import Foundation
import NetworkExtension
import Network
import Combine

@MainActor
final class VPNManager: ObservableObject {
    @Published var config: ProxyConfig
    @Published var vpnStatus: NEVPNStatus = .disconnected
    @Published var localServerRunning: Bool = false
    @Published var shareAddress: InterfaceAddress = NetworkHelper.preferredShareAddress()
    @Published var tunnelStats: TunnelStatusPayload?
    @Published var lastErrorMessage: String?
    @Published var ipcStatusMessage: String?
    @Published var selfTestResult: String?
    @Published var isTransitioning: Bool = false

    private var manager: NETunnelProviderManager?
    private var localServer: ProxyServer?
    private let keepAlive = BackgroundKeepAlive()
    private var statusObserver: NSObjectProtocol?
    private var pollTimer: Timer?
    private var localNetworkProbe: NWConnection?

    var isShareEnabled: Bool {
        if config.useVPNExtension {
            return vpnStatus == .connected || vpnStatus == .connecting || vpnStatus == .reasserting
        } else {
            return localServerRunning
        }
    }

    var isActivelyRunning: Bool {
        if config.useVPNExtension {
            return vpnStatus == .connected
        } else {
            return localServerRunning
        }
    }

    init() {
        var loaded = ProxyConfig.load()
        if loaded.rootCACertBase64.isEmpty || loaded.rootCAKeyBase64.isEmpty {
            if let ca = try? CertificateAuthority.generateRootCA() {
                loaded.rootCACertBase64 = ca.certDER.base64EncodedString()
                loaded.rootCAKeyBase64 = ca.privateKeyRaw.base64EncodedString()
                loaded.save()
            }
        }
        self.config = loaded

        triggerLocalNetworkPermission()

        Task {
            await loadVPNManager()
        }
        startObservers()
    }

    deinit {
        if let obs = statusObserver {
            NotificationCenter.default.removeObserver(obs)
        }
        pollTimer?.invalidate()
        localNetworkProbe?.cancel()
    }

    func triggerLocalNetworkPermission() {
        let conn = NWConnection(host: "224.0.0.251", port: 5353, using: .udp)
        self.localNetworkProbe = conn
        conn.start(queue: .global(qos: .utility))
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 1.5) {
            conn.cancel()
        }
    }

    private func startObservers() {
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.syncStatusFromManager()
            }
        }

        pollTimer = Timer.scheduledTimer(withTimeInterval: 1.5, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.refreshIP()
                if self.isActivelyRunning {
                    self.requestTunnelStats()
                }
            }
        }
    }

    func refreshIP() {
        shareAddress = NetworkHelper.preferredShareAddress()
    }

    func saveConfig(restartIfRunning: Bool = false) {
        config.save()
        if restartIfRunning && isActivelyRunning {
            Task {
                await restartSharing()
            }
        }
    }

    func switchMode(useVPNExtension: Bool) {
        let wasRunning = isShareEnabled
        stopAllSharing()
        config.useVPNExtension = useVPNExtension
        config.save()
        if wasRunning {
            Task {
                try? await Task.sleep(nanoseconds: 300_000_000)
                setShareEnabled(true)
            }
        }
    }

    func regenerateRootCA() {
        do {
            let ca = try CertificateAuthority.generateRootCA()
            config.rootCACertBase64 = ca.certDER.base64EncodedString()
            config.rootCAKeyBase64 = ca.privateKeyRaw.base64EncodedString()
            config.save()
            lastErrorMessage = nil
            if isActivelyRunning && config.httpsDecryptEnabled {
                Task { await restartSharing() }
            }
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    func currentRootCABundle() -> RootCABundle? {
        guard let certData = Data(base64Encoded: config.rootCACertBase64),
              let keyData = Data(base64Encoded: config.rootCAKeyBase64),
              !certData.isEmpty, !keyData.isEmpty else {
            return nil
        }
        return RootCABundle(certDER: certData, privateKeyRaw: keyData)
    }

    func loadVPNManager() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first {
                self.manager = existing
            } else {
                self.manager = NETunnelProviderManager()
            }
            syncStatusFromManager()
        } catch {
            lastErrorMessage = "Không thể tải cấu hình VPN: \(error.localizedDescription)"
        }
    }

    private func syncStatusFromManager() {
        guard let mgr = manager else { return }
        vpnStatus = mgr.connection.status
        if vpnStatus == .connected || vpnStatus == .disconnected {
            isTransitioning = false
        }
        if vpnStatus == .disconnected && config.useVPNExtension {
            tunnelStats = nil
        }
    }

    func setShareEnabled(_ enabled: Bool) {
        if enabled {
            triggerLocalNetworkPermission()
            if config.useVPNExtension {
                Task { await startTunnel() }
            } else {
                startLocalProxyServer()
            }
        } else {
            stopAllSharing()
        }
    }

    func stopAllSharing() {
        localServer?.stop()
        localServer = nil
        localServerRunning = false
        keepAlive.stop()
        if vpnStatus != .disconnected {
            manager?.connection.stopVPNTunnel()
        }
        tunnelStats = nil
        isTransitioning = false
    }

    func restartSharing() async {
        stopAllSharing()
        try? await Task.sleep(nanoseconds: 400_000_000)
        setShareEnabled(true)
    }

    // MARK: - Direct Main App Mode (Recommended for iOS Personal Hotspot)

    private func startLocalProxyServer() {
        isTransitioning = true
        lastErrorMessage = nil
        ipcStatusMessage = nil
        config.save()

        localServer?.stop()
        let server = ProxyServer(config: config)
        self.localServer = server
        server.start { [weak self] error in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.isTransitioning = false
                if let error {
                    self.localServer = nil
                    self.localServerRunning = false
                    self.lastErrorMessage = "Không thể mở cổng proxy: \(error.localizedDescription)"
                } else {
                    self.localServerRunning = true
                    self.keepAlive.start()
                    self.tunnelStats = server.currentStats()
                }
            }
        }
    }

    // MARK: - VPN Extension Mode

    func startTunnel() async {
        isTransitioning = true
        lastErrorMessage = nil
        ipcStatusMessage = nil
        config.save()

        do {
            let mgr = manager ?? NETunnelProviderManager()
            let proto = NETunnelProviderProtocol()
            let appBundleID = Bundle.main.bundleIdentifier ?? "com.proxyshare.app"
            proto.providerBundleIdentifier = "\(appBundleID).tunnel"
            proto.serverAddress = "127.0.0.1:\(config.port)"
            proto.providerConfiguration = config.toProviderConfiguration()
            proto.disconnectOnSleep = false
            proto.includeAllNetworks = false
            proto.excludeLocalNetworks = true

            mgr.protocolConfiguration = proto
            mgr.localizedDescription = "Chia sẻ Proxy"
            mgr.isEnabled = true

            try await mgr.saveToPreferences()
            try await mgr.loadFromPreferences()
            self.manager = mgr

            try (mgr.connection as? NETunnelProviderSession)?.startVPNTunnel()
            syncStatusFromManager()
        } catch {
            isTransitioning = false
            lastErrorMessage = "Không thể bật VPN: \(error.localizedDescription)"
        }
    }

    func requestTunnelStats() {
        if !config.useVPNExtension {
            if let server = localServer {
                tunnelStats = server.currentStats()
                ipcStatusMessage = nil
            }
            return
        }

        guard let session = manager?.connection as? NETunnelProviderSession,
              vpnStatus == .connected else {
            ipcStatusMessage = "VPN chưa kết nối."
            return
        }
        let msg = Data("stats".utf8)
        do {
            try session.sendProviderMessage(msg) { [weak self] responseData in
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    guard let data = responseData else {
                        self.ipcStatusMessage = "Extension VPN không trả về dữ liệu (hãy thử tắt chế độ VPN Extension để chạy trực tiếp trong app)."
                        return
                    }
                    if let payload = try? JSONDecoder().decode(TunnelStatusPayload.self, from: data) {
                        self.tunnelStats = payload
                        self.ipcStatusMessage = nil
                    } else {
                        self.ipcStatusMessage = "Không đọc được dữ liệu thống kê từ Extension."
                    }
                }
            }
        } catch {
            ipcStatusMessage = "Lỗi IPC: \(error.localizedDescription)"
        }
    }

    // MARK: - Local Self-Test

    func runSelfTest() {
        let port = config.port
        let host = shareAddress.ip
        selfTestResult = "Đang kiểm tra \(host):\(String(port))..."

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            let result = Self.probeProxy(host: host, port: port, config: self.config)
            Task { @MainActor [weak self] in
                self?.selfTestResult = result
                self?.requestTunnelStats()
            }
        }
    }

    private nonisolated static func probeProxy(host: String, port: UInt16, config: ProxyConfig) -> String {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { return "Lỗi tạo socket kiểm tra" }
        defer { Darwin.close(fd) }

        var tv = timeval(tv_sec: 4, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        inet_pton(AF_INET, host, &addr.sin_addr)

        let res = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard res == 0 else {
            return "Không kết nối được tới \(host):\(port) (errno \(errno))"
        }

        var req = "GET http://captive.apple.com/hotspot-detect.html HTTP/1.1\r\nHost: captive.apple.com\r\n"
        if config.authEnabled {
            let creds = Data("\(config.username):\(config.password)".utf8).base64EncodedString()
            req += "Proxy-Authorization: Basic \(creds)\r\n"
        }
        req += "Connection: close\r\n\r\n"

        let reqData = Data(req.utf8)
        _ = reqData.withUnsafeBytes { buf in
            Darwin.send(fd, buf.baseAddress, reqData.count, 0)
        }

        var respBuf = [UInt8](repeating: 0, count: 512)
        let n = Darwin.recv(fd, &respBuf, respBuf.count, 0)
        if n > 0, let text = String(bytes: respBuf[0..<n], encoding: .utf8),
           let firstLine = text.components(separatedBy: "\r\n").first {
            return "Thành công! (\(host):\(port) -> \(firstLine))"
        }
        return "Đã mở cổng \(host):\(port) nhưng không nhận được phản hồi HTTP (errno \(errno))"
    }
}
