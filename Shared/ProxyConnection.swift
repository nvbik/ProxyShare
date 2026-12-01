import Foundation
import Darwin
import Network

/// Handles a single accepted POSIX TCP client socket for SOCKS5 (RFC 1928/1929),
/// HTTP Proxy, HTTP CONNECT, and optional HTTPS MITM decryption.
final class ProxyConnection {
    private var clientFD: Int32
    private let config: ProxyConfig
    private let mitmPool: MITMServerPool?
    private let onLog: (String) -> Void
    private let onBytes: (UInt64, UInt64) -> Void
    private let onClose: () -> Void

    private let closeLock = NSLock()
    private var isClosed = false
    private var remote: NWConnection?
    private let nwQueue = DispatchQueue(label: "com.proxyshare.nw.\(UUID().uuidString)")

    init(
        clientFD: Int32,
        config: ProxyConfig,
        mitmPool: MITMServerPool?,
        onLog: @escaping (String) -> Void,
        onBytes: @escaping (UInt64, UInt64) -> Void,
        onClose: @escaping () -> Void
    ) {
        self.clientFD = clientFD
        self.config = config
        self.mitmPool = mitmPool
        self.onLog = onLog
        self.onBytes = onBytes
        self.onClose = onClose
    }

    func start() {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.runHandshake()
        }
    }

    func close() {
        closeLock.lock()
        if isClosed {
            closeLock.unlock()
            return
        }
        isClosed = true
        let fd = clientFD
        clientFD = -1
        let remoteConn = remote
        remote = nil
        closeLock.unlock()

        if fd >= 0 {
            Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
        remoteConn?.cancel()
        onClose()
    }

    // MARK: - Protocol Detection

    private func runHandshake() {
        guard let firstChunk = readChunk(maxBytes: 8192), !firstChunk.isEmpty else {
            close()
            return
        }

        if firstChunk[0] == 0x05 {
            handleSOCKS5(initialData: firstChunk)
        } else {
            handleHTTP(initialData: firstChunk)
        }
    }

    // MARK: - SOCKS5 (RFC 1928 & RFC 1929)

    private func handleSOCKS5(initialData: Data) {
        var greeting = initialData
        while greeting.count < 2 {
            guard let more = readChunk(maxBytes: 256), !more.isEmpty else { close(); return }
            greeting.append(more)
        }
        let nMethods = Int(greeting[1])
        while greeting.count < 2 + nMethods {
            guard let more = readChunk(maxBytes: 256), !more.isEmpty else { close(); return }
            greeting.append(more)
        }
        let methods = Array(greeting[2..<(2 + nMethods)])

        if config.authEnabled {
            guard methods.contains(0x02) else {
                _ = writeAll(Data([0x05, 0xFF]))
                close()
                return
            }
            guard writeAll(Data([0x05, 0x02])) else { close(); return }

            guard let authHeader = readExact(2), authHeader[0] == 0x01 else { close(); return }
            let uLen = Int(authHeader[1])
            guard let userData = readExact(uLen),
                  let pLenByte = readExact(1) else { close(); return }
            let pLen = Int(pLenByte[0])
            guard let passData = readExact(pLen) else { close(); return }

            let user = String(data: userData, encoding: .utf8) ?? ""
            let pass = String(data: passData, encoding: .utf8) ?? ""
            guard user == config.username && pass == config.password else {
                _ = writeAll(Data([0x01, 0x01]))
                close()
                return
            }
            guard writeAll(Data([0x01, 0x00])) else { close(); return }
        } else {
            guard methods.contains(0x00) else {
                _ = writeAll(Data([0x05, 0xFF]))
                close()
                return
            }
            guard writeAll(Data([0x05, 0x00])) else { close(); return }
        }

        guard let reqHead = readExact(4), reqHead[0] == 0x05 else { close(); return }
        guard reqHead[1] == 0x01 else {
            _ = writeAll(Data([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            close()
            return
        }

        let atyp = reqHead[3]
        let host: String
        switch atyp {
        case 0x01:
            guard let addrBytes = readExact(4) else { close(); return }
            host = "\(addrBytes[0]).\(addrBytes[1]).\(addrBytes[2]).\(addrBytes[3])"
        case 0x03:
            guard let lenByte = readExact(1),
                  let domBytes = readExact(Int(lenByte[0])),
                  let domain = String(data: domBytes, encoding: .utf8) else { close(); return }
            host = domain
        case 0x04:
            guard let addrBytes = readExact(16) else { close(); return }
            var parts: [String] = []
            for i in stride(from: 0, to: 16, by: 2) {
                let word = (UInt16(addrBytes[i]) << 8) | UInt16(addrBytes[i + 1])
                parts.append(String(format: "%x", word))
            }
            host = parts.joined(separator: ":")
        default:
            _ = writeAll(Data([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            close()
            return
        }

        guard let portBytes = readExact(2) else { close(); return }
        let port = (UInt16(portBytes[0]) << 8) | UInt16(portBytes[1])
        let okReply = Data([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])

        if config.httpsDecryptEnabled && port == 443, let mitmPool = mitmPool {
            guard writeAll(okReply) else { close(); return }
            bridgeToMITM(host: host, port: port, mitmPool: mitmPool)
        } else {
            onLog("[SOCKS5] \(host):\(port)")
            connectOutbound(host: host, port: port, clientReplyOnReady: okReply, initialRemotePayload: nil)
        }
    }

    // MARK: - HTTP / HTTPS Proxy

    private func handleHTTP(initialData: Data) {
        var buffer = initialData
        let delimiter = Data("\r\n\r\n".utf8)
        while buffer.range(of: delimiter) == nil {
            if buffer.count > 32768 { close(); return }
            guard let more = readChunk(maxBytes: 8192), !more.isEmpty else { close(); return }
            buffer.append(more)
        }

        guard let range = buffer.range(of: delimiter) else { close(); return }
        let headerData = buffer.subdata(in: 0..<range.lowerBound)
        let trailingData = buffer.subdata(in: range.upperBound..<buffer.count)

        guard let headerStr = String(data: headerData, encoding: .utf8) else { close(); return }
        let lines = headerStr.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else { close(); return }
        let parts = requestLine.split(separator: " ", maxSplits: 2)
        guard parts.count == 3 else { close(); return }

        let method = String(parts[0])
        let target = String(parts[1])
        let version = String(parts[2])

        if config.authEnabled && !verifyHTTPProxyAuth(headerLines: lines) {
            let resp = Data("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"ProxyShare\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8)
            _ = writeAll(resp)
            close()
            return
        }

        if method.uppercased() == "CONNECT" {
            let (host, port) = parseHostPort(target, defaultPort: 443)
            let okResp = Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)

            if config.httpsDecryptEnabled && port == 443, let mitmPool = mitmPool {
                guard writeAll(okResp) else { close(); return }
                bridgeToMITM(host: host, port: port, mitmPool: mitmPool)
            } else {
                onLog("[CONNECT] \(host):\(port)")
                connectOutbound(host: host, port: port, clientReplyOnReady: okResp, initialRemotePayload: nil)
            }
        } else {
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
                if lower.hasPrefix("proxy-authorization:")
                    || lower.hasPrefix("proxy-connection:")
                    || lower.hasPrefix("connection:") {
                    continue
                }
                outHeaders.append(line)
            }
            outHeaders.append("Connection: close")

            var outbound = Data((outHeaders.joined(separator: "\r\n") + "\r\n\r\n").utf8)
            outbound.append(trailingData)

            onLog("[HTTP] \(method) http://\(host)\(path)")
            connectOutbound(host: host, port: port, clientReplyOnReady: nil, initialRemotePayload: outbound)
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

    // MARK: - Outbound Connection & Bidirectional Relay

    private func bridgeToMITM(host: String, port: UInt16, mitmPool: MITMServerPool) {
        mitmPool.loopbackPort(for: host, targetPort: port) { [weak self] localPort in
            guard let self else { return }
            guard let localPort else {
                self.onLog("[TLS-Bypass] \(host):\(port)")
                self.connectOutbound(host: host, port: port, clientReplyOnReady: nil, initialRemotePayload: nil)
                return
            }
            self.connectOutbound(host: "127.0.0.1", port: localPort.rawValue, clientReplyOnReady: nil, initialRemotePayload: nil)
        }
    }

    private func connectOutbound(
        host: String,
        port: UInt16,
        clientReplyOnReady: Data?,
        initialRemotePayload: Data?
    ) {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            close()
            return
        }
        let remoteConn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
        closeLock.lock()
        if isClosed {
            closeLock.unlock()
            remoteConn.cancel()
            return
        }
        self.remote = remoteConn
        closeLock.unlock()

        remoteConn.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                if let reply = clientReplyOnReady {
                    guard self.writeAll(reply) else {
                        self.close()
                        return
                    }
                }
                if let payload = initialRemotePayload, !payload.isEmpty {
                    self.onBytes(UInt64(payload.count), 0)
                    remoteConn.send(content: payload, completion: .contentProcessed { [weak self] err in
                        if err != nil { self?.close() }
                    })
                }
                self.startRelay(remoteConn: remoteConn)
            case .waiting(let err):
                self.onLog("[WAIT] \(host):\(port) - \(err.localizedDescription)")
            case .failed(let err):
                self.onLog("[ERR] \(host):\(port) - \(err.localizedDescription)")
                self.close()
            case .cancelled:
                self.close()
            default:
                break
            }
        }
        remoteConn.start(queue: nwQueue)
    }

    private func startRelay(remoteConn: NWConnection) {
        pumpRemoteToClient(remoteConn: remoteConn)

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            let sem = DispatchSemaphore(value: 0)
            while true {
                guard let data = self.readChunk(maxBytes: 32768), !data.isEmpty else {
                    self.close()
                    return
                }
                self.onBytes(UInt64(data.count), 0)
                var sendFailed = false
                remoteConn.send(content: data, completion: .contentProcessed { err in
                    if err != nil { sendFailed = true }
                    sem.signal()
                })
                sem.wait()
                if sendFailed {
                    self.close()
                    return
                }
            }
        }
    }

    private func pumpRemoteToClient(remoteConn: NWConnection) {
        remoteConn.receive(minimumIncompleteLength: 1, maximumLength: 32768) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data = data, !data.isEmpty {
                self.onBytes(0, UInt64(data.count))
                guard self.writeAll(data) else {
                    self.close()
                    return
                }
                if isComplete {
                    self.close()
                } else {
                    self.pumpRemoteToClient(remoteConn: remoteConn)
                }
            } else if isComplete || error != nil {
                self.close()
            }
        }
    }

    // MARK: - POSIX Socket I/O

    private func currentFD() -> Int32 {
        closeLock.lock()
        let fd = clientFD
        closeLock.unlock()
        return fd
    }

    private func readChunk(maxBytes: Int) -> Data? {
        let fd = currentFD()
        guard fd >= 0 else { return nil }
        var buf = [UInt8](repeating: 0, count: maxBytes)
        while true {
            let n = Darwin.recv(fd, &buf, buf.count, 0)
            if n > 0 {
                return Data(bytes: buf, count: n)
            } else if n == 0 {
                return nil
            } else {
                if errno == EINTR { continue }
                return nil
            }
        }
    }

    private func readExact(_ count: Int) -> Data? {
        var result = Data()
        result.reserveCapacity(count)
        while result.count < count {
            guard let chunk = readChunk(maxBytes: count - result.count), !chunk.isEmpty else {
                return nil
            }
            result.append(chunk)
        }
        return result
    }

    private func writeAll(_ data: Data) -> Bool {
        let fd = currentFD()
        guard fd >= 0 else { return false }
        return data.withUnsafeBytes { rawBuf -> Bool in
            guard let base = rawBuf.baseAddress else { return true }
            var totalSent = 0
            while totalSent < data.count {
                let n = Darwin.send(fd, base.advanced(by: totalSent), data.count - totalSent, 0)
                if n > 0 {
                    totalSent += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    return false
                }
            }
            return true
        }
    }
}
