import Foundation
import Network

/// Handles a single incoming TCP client connection on the shared proxy port.
/// Automatically detects SOCKS5 (first byte 0x05) vs HTTP/HTTPS Proxy.
final class ProxyConnection {
    private let client: NWConnection
    private let config: ProxyConfig
    private let mitmPool: MITMServerPool?
    private let queue = DispatchQueue(label: "com.proxyshare.conn.\(UUID().uuidString)")
    private let onClose: () -> Void
    private let onLog: (String) -> Void
    private let onBytes: (UInt64, UInt64) -> Void

    private var remote: NWConnection?
    private var isClosed = false
    private var httpBuffer = Data()

    init(
        client: NWConnection,
        config: ProxyConfig,
        mitmPool: MITMServerPool?,
        onLog: @escaping (String) -> Void,
        onBytes: @escaping (UInt64, UInt64) -> Void,
        onClose: @escaping () -> Void
    ) {
        self.client = client
        self.config = config
        self.mitmPool = mitmPool
        self.onLog = onLog
        self.onBytes = onBytes
        self.onClose = onClose
    }

    func start() {
        client.stateUpdateHandler = { [weak self] state in
            if case .failed = state { self?.close() }
            if case .cancelled = state { self?.close() }
        }
        client.start(queue: queue)
        readProtocolPeek()
    }

    func close() {
        queue.async { [weak self] in
            guard let self, !self.isClosed else { return }
            self.isClosed = true
            self.client.cancel()
            self.remote?.cancel()
            self.remote = nil
            self.onClose()
        }
    }

    private func readProtocolPeek() {
        client.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            guard let data = data, !data.isEmpty, error == nil else {
                self.close()
                return
            }
            if data[0] == 0x05 {
                self.handleSOCKS5Greeting(data)
            } else {
                self.httpBuffer.append(data)
                self.processHTTPHeaderBuffer()
            }
            if isComplete && self.remote == nil && self.httpBuffer.isEmpty {
                self.close()
            }
        }
    }

    // MARK: - SOCKS5 (RFC 1928 & RFC 1929)

    private func handleSOCKS5Greeting(_ data: Data) {
        guard data.count >= 2 else { close(); return }
        let nMethods = Int(data[1])
        guard data.count >= 2 + nMethods else { close(); return }
        let methods = Array(data[2..<(2 + nMethods)])

        if config.authEnabled {
            if methods.contains(0x02) {
                sendClient(Data([0x05, 0x02])) { [weak self] in
                    self?.readSOCKS5Auth()
                }
            } else {
                sendClient(Data([0x05, 0xFF])) { [weak self] in self?.close() }
            }
        } else {
            if methods.contains(0x00) {
                sendClient(Data([0x05, 0x00])) { [weak self] in
                    self?.readSOCKS5Request()
                }
            } else {
                sendClient(Data([0x05, 0xFF])) { [weak self] in self?.close() }
            }
        }
    }

    private func readSOCKS5Auth() {
        client.receive(minimumIncompleteLength: 2, maximumLength: 1024) { [weak self] data, _, _, error in
            guard let self, let data = data, data.count >= 2, error == nil else {
                self?.close()
                return
            }
            guard data[0] == 0x01 else { self.close(); return }
            let uLen = Int(data[1])
            guard data.count >= 2 + uLen + 1 else { self.close(); return }
            let userData = data[2..<(2 + uLen)]
            let pLen = Int(data[2 + uLen])
            guard data.count >= 2 + uLen + 1 + pLen else { self.close(); return }
            let passData = data[(3 + uLen)..<(3 + uLen + pLen)]

            let user = String(data: userData, encoding: .utf8) ?? ""
            let pass = String(data: passData, encoding: .utf8) ?? ""

            if user == self.config.username && pass == self.config.password {
                self.sendClient(Data([0x01, 0x00])) { [weak self] in
                    self?.readSOCKS5Request()
                }
            } else {
                self.sendClient(Data([0x01, 0x01])) { [weak self] in self?.close() }
            }
        }
    }

    private func readSOCKS5Request() {
        client.receive(minimumIncompleteLength: 7, maximumLength: 1024) { [weak self] data, _, _, error in
            guard let self, let data = data, data.count >= 7, error == nil else {
                self?.close()
                return
            }
            guard data[0] == 0x05, data[1] == 0x01 else {
                // Only CONNECT (0x01) supported
                self.sendClient(Data([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])) { [weak self] in self?.close() }
                return
            }

            let atyp = data[3]
            let host: String
            let portOffset: Int

            switch atyp {
            case 0x01: // IPv4
                guard data.count >= 10 else { self.close(); return }
                host = "\(data[4]).\(data[5]).\(data[6]).\(data[7])"
                portOffset = 8
            case 0x03: // Domain
                let len = Int(data[4])
                guard data.count >= 5 + len + 2 else { self.close(); return }
                guard let domain = String(data: data[5..<(5 + len)], encoding: .utf8) else {
                    self.close()
                    return
                }
                host = domain
                portOffset = 5 + len
            case 0x04: // IPv6
                guard data.count >= 22 else { self.close(); return }
                var parts: [String] = []
                for i in stride(from: 4, to: 20, by: 2) {
                    let word = (UInt16(data[i]) << 8) | UInt16(data[i + 1])
                    parts.append(String(format: "%x", word))
                }
                host = parts.joined(separator: ":")
                portOffset = 20
            default:
                self.sendClient(Data([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])) { [weak self] in self?.close() }
                return
            }

            let port = (UInt16(data[portOffset]) << 8) | UInt16(data[portOffset + 1])
            let successReply = Data([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])

            if self.config.httpsDecryptEnabled && port == 443, let mitmPool = self.mitmPool {
                self.sendClient(successReply) { [weak self] in
                    self?.bridgeToMITM(host: host, port: port, mitmPool: mitmPool)
                }
            } else {
                self.onLog("[SOCKS5] \(host):\(port)")
                self.connectDirect(host: host, port: port, initialClientReply: successReply, initialRemotePayload: nil)
            }
        }
    }

    // MARK: - HTTP / HTTPS Proxy

    private func processHTTPHeaderBuffer() {
        let delimiter = Data("\r\n\r\n".utf8)
        guard let range = httpBuffer.range(of: delimiter) else {
            if httpBuffer.count > 32768 {
                close()
                return
            }
            client.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] data, _, _, error in
                guard let self, let data = data, !data.isEmpty, error == nil else {
                    self?.close()
                    return
                }
                self.httpBuffer.append(data)
                self.processHTTPHeaderBuffer()
            }
            return
        }

        let headerData = httpBuffer.subdata(in: 0..<range.lowerBound)
        let trailingData = httpBuffer.subdata(in: range.upperBound..<httpBuffer.count)
        httpBuffer.removeAll(keepingCapacity: false)

        guard let headerString = String(data: headerData, encoding: .utf8) else {
            close()
            return
        }
        let lines = headerString.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else { close(); return }
        let parts = requestLine.split(separator: " ", maxSplits: 2)
        guard parts.count == 3 else { close(); return }

        let method = String(parts[0])
        let target = String(parts[1])
        let version = String(parts[2])

        // Check Proxy-Authorization if enabled
        if config.authEnabled {
            if !verifyHTTPProxyAuth(headerLines: lines) {
                let resp = Data("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"ProxyShare\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8)
                sendClient(resp) { [weak self] in self?.close() }
                return
            }
        }

        if method.uppercased() == "CONNECT" {
            let (host, port) = parseHostPort(target, defaultPort: 443)
            let okResp = Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)

            if config.httpsDecryptEnabled && port == 443, let mitmPool = mitmPool {
                sendClient(okResp) { [weak self] in
                    self?.bridgeToMITM(host: host, port: port, mitmPool: mitmPool)
                }
            } else {
                onLog("[CONNECT] \(host):\(port)")
                connectDirect(host: host, port: port, initialClientReply: okResp, initialRemotePayload: nil)
            }
        } else {
            // Standard HTTP Proxy request
            guard let url = URL(string: target), let host = url.host else {
                close()
                return
            }
            let port = UInt16(url.port ?? 80)
            var path = url.path.isEmpty ? "/" : url.path
            if let query = url.query {
                path += "?\(query)"
            }

            var outHeaders = ["\(method) \(path) \(version)"]
            for line in lines.dropFirst() {
                let lower = line.lowercased()
                if lower.hasPrefix("proxy-authorization:") || lower.hasPrefix("proxy-connection:") {
                    continue
                }
                outHeaders.append(line)
            }
            var outbound = Data((outHeaders.joined(separator: "\r\n") + "\r\n\r\n").utf8)
            outbound.append(trailingData)

            onLog("[HTTP] \(method) http://\(host)\(path)")
            connectDirect(host: host, port: port, initialClientReply: nil, initialRemotePayload: outbound)
        }
    }

    private func verifyHTTPProxyAuth(headerLines: [String]) -> Bool {
        for line in headerLines.dropFirst() {
            if line.lowercased().hasPrefix("proxy-authorization:") {
                let value = line.dropFirst("proxy-authorization:".count).trimmingCharacters(in: .whitespaces)
                guard value.lowercased().hasPrefix("basic ") else { return false }
                let token = String(value.dropFirst(6)).trimmingCharacters(in: .whitespaces)
                guard let decoded = Data(base64Encoded: token),
                      let creds = String(data: decoded, encoding: .utf8) else {
                    return false
                }
                return creds == "\(config.username):\(config.password)"
            }
        }
        return false
    }

    private func parseHostPort(_ authority: String, defaultPort: UInt16) -> (String, UInt16) {
        if authority.hasPrefix("["), let closeBracket = authority.firstIndex(of: "]") {
            let host = String(authority[authority.index(after: authority.startIndex)..<closeBracket])
            let remainder = authority[authority.index(after: closeBracket)...]
            if remainder.hasPrefix(":"), let p = UInt16(remainder.dropFirst()) {
                return (host, p)
            }
            return (host, defaultPort)
        }
        if let colon = authority.lastIndex(of: ":"), let p = UInt16(authority[authority.index(after: colon)...]) {
            return (String(authority[..<colon]), p)
        }
        return (authority, defaultPort)
    }

    // MARK: - Connection & Relay

    private func bridgeToMITM(host: String, port: UInt16, mitmPool: MITMServerPool) {
        mitmPool.loopbackPort(for: host, targetPort: port) { [weak self] localPort in
            guard let self else { return }
            guard let localPort else {
                // Fallback to direct tunnel if MITM cert setup fails
                self.onLog("[TLS-Bypass] \(host):\(port)")
                self.connectDirect(host: host, port: port, initialClientReply: nil, initialRemotePayload: nil)
                return
            }
            self.connectDirect(host: "127.0.0.1", port: localPort.rawValue, initialClientReply: nil, initialRemotePayload: nil)
        }
    }

    private func connectDirect(
        host: String,
        port: UInt16,
        initialClientReply: Data?,
        initialRemotePayload: Data?
    ) {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            close()
            return
        }
        let remoteConn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
        self.remote = remoteConn

        remoteConn.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                if let reply = initialClientReply {
                    self.sendClient(reply) { [weak self] in
                        self?.startBidirectionalRelay(initialRemotePayload: initialRemotePayload)
                    }
                } else {
                    self.startBidirectionalRelay(initialRemotePayload: initialRemotePayload)
                }
            case .failed, .cancelled:
                self.close()
            default:
                break
            }
        }
        remoteConn.start(queue: queue)
    }

    private func startBidirectionalRelay(initialRemotePayload: Data?) {
        guard let remote = self.remote else { close(); return }

        if let payload = initialRemotePayload, !payload.isEmpty {
            onBytes(UInt64(payload.count), 0)
            remote.send(content: payload, completion: .contentProcessed { [weak self] err in
                if err != nil { self?.close() }
            })
        }

        pump(from: client, to: remote, isInbound: true)
        pump(from: remote, to: client, isInbound: false)
    }

    private func pump(from src: NWConnection, to dst: NWConnection, isInbound: Bool) {
        src.receive(minimumIncompleteLength: 1, maximumLength: 32768) { [weak self] data, _, isComplete, error in
            guard let self, !self.isClosed else { return }
            if let data = data, !data.isEmpty {
                if isInbound {
                    self.onBytes(UInt64(data.count), 0)
                } else {
                    self.onBytes(0, UInt64(data.count))
                }
                dst.send(content: data, completion: .contentProcessed { [weak self] sendErr in
                    if sendErr != nil {
                        self?.close()
                    } else if isComplete {
                        self?.close()
                    } else {
                        self?.pump(from: src, to: dst, isInbound: isInbound)
                    }
                })
            } else if isComplete || error != nil {
                self.close()
            }
        }
    }

    private func sendClient(_ data: Data, then: @escaping () -> Void) {
        client.send(content: data, completion: .contentProcessed { [weak self] error in
            if error != nil {
                self?.close()
            } else {
                then()
            }
        })
    }
}
