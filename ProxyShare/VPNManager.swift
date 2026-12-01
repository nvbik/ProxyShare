import Foundation
import NetworkExtension
import Network
import Combine

@MainActor
final class VPNManager: ObservableObject {
    @Published var config: ProxyConfig
    @Published var vpnStatus: NEVPNStatus = .disconnected
    @Published var shareAddress: InterfaceAddress = NetworkHelper.preferredShareAddress()
    @Published var tunnelStats: TunnelStatusPayload?
    @Published var lastErrorMessage: String?
    @Published var isTransitioning: Bool = false

    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    private var pollTimer: Timer?
    private var localNetworkProbe: NWConnection?

    var isShareEnabled: Bool {
        vpnStatus == .connected || vpnStatus == .connecting || vpnStatus == .reasserting
    }

    init() {
        var loaded = ProxyConfig.load()
        // Ensure a Root CA exists right away so the user can export it before turning on HTTPS decryption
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

    /// Triggers the iOS Local Network privacy permission dialog from the main app,
    /// since Network Extensions cannot display the permission prompt themselves.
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

        pollTimer = Timer.scheduledTimer(withTimeInterval: 2.5, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.refreshIP()
                if self.vpnStatus == .connected {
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
        if restartIfRunning && vpnStatus == .connected {
            Task {
                await restartTunnel()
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
            if vpnStatus == .connected && config.httpsDecryptEnabled {
                Task { await restartTunnel() }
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
        if vpnStatus == .disconnected {
            tunnelStats = nil
        }
    }

    func setShareEnabled(_ enabled: Bool) {
        if enabled {
            triggerLocalNetworkPermission()
            Task { await startTunnel() }
        } else {
            stopTunnel()
        }
    }

    func startTunnel() async {
        isTransitioning = true
        lastErrorMessage = nil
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

    func stopTunnel() {
        isTransitioning = true
        manager?.connection.stopVPNTunnel()
        syncStatusFromManager()
    }

    func restartTunnel() async {
        manager?.connection.stopVPNTunnel()
        try? await Task.sleep(nanoseconds: 500_000_000)
        await startTunnel()
    }

    func requestTunnelStats() {
        guard let session = manager?.connection as? NETunnelProviderSession,
              vpnStatus == .connected else { return }
        let msg = Data("stats".utf8)
        do {
            try session.sendProviderMessage(msg) { [weak self] responseData in
                guard let data = responseData,
                      let payload = try? JSONDecoder().decode(TunnelStatusPayload.self, from: data) else {
                    return
                }
                Task { @MainActor [weak self] in
                    self?.tunnelStats = payload
                }
            }
        } catch {
            // Ignore transient IPC errors
        }
    }
}
