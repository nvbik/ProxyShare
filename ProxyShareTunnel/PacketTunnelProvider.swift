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

        // Minimal dummy-route tunnel (198.18.0.1/32 only) + explicitly exclude LAN & Hotspot subnets
        // so iPhone's 4G cellular and Personal Hotspot (bridge100 / 172.20.10.x) stay 100% direct.
        let networkSettings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4Settings = NEIPv4Settings(addresses: ["198.18.0.1"], subnetMasks: ["255.255.255.0"])
        ipv4Settings.includedRoutes = [
            NEIPv4Route(destinationAddress: "198.18.0.1", subnetMask: "255.255.255.255")
        ]
        ipv4Settings.excludedRoutes = [
            NEIPv4Route(destinationAddress: "172.20.10.0", subnetMask: "255.255.255.0"),
            NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
            NEIPv4Route(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
            NEIPv4Route(destinationAddress: "169.254.0.0", subnetMask: "255.255.0.0")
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
