import Foundation
import NetworkExtension

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var proxyServer: ProxyServer?

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let proto = protocolConfiguration as? NETunnelProviderProtocol
        let config = ProxyConfig.from(providerConfiguration: proto?.providerConfiguration)

        // Configure a minimal dummy-route tunnel (198.18.0.1/32 only).
        // This keeps the VPN active in the background while leaving iPhone's 4G cellular
        // and Personal Hotspot (bridge100) traffic completely unobstructed.
        let networkSettings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4Settings = NEIPv4Settings(addresses: ["198.18.0.1"], subnetMasks: ["255.255.255.0"])
        ipv4Settings.includedRoutes = [
            NEIPv4Route(destinationAddress: "198.18.0.1", subnetMask: "255.255.255.255")
        ]
        networkSettings.ipv4Settings = ipv4Settings
        networkSettings.mtu = 1500

        setTunnelNetworkSettings(networkSettings) { [weak self] error in
            if let error {
                completionHandler(error)
                return
            }

            let server = ProxyServer(config: config)
            self?.proxyServer = server
            server.start { startError in
                if let startError {
                    completionHandler(startError)
                    return
                }
                self?.drainPacketFlow()
                completionHandler(nil)
            }
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        proxyServer?.stop()
        proxyServer = nil
        completionHandler()
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        let command = String(data: messageData, encoding: .utf8)
        if command == "stats", let server = proxyServer {
            let payload = server.currentStats()
            let data = try? JSONEncoder().encode(payload)
            completionHandler?(data)
        } else {
            completionHandler?(nil)
        }
    }

    private func drainPacketFlow() {
        packetFlow.readPackets { [weak self] _, _ in
            guard self?.proxyServer != nil else { return }
            self?.drainPacketFlow()
        }
    }
}
