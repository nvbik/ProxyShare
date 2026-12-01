import Foundation
import Network
import Security

/// Manages dynamic leaf X.509 certificates and a bounded LRU pool of local loopback TLS listeners
/// for HTTPS MITM decryption inside the NetworkExtension (staying well within iOS's 50 MB RAM cap).
final class MITMServerPool {
    private struct CachedListener {
        let host: String
        let targetPort: UInt16
        let listener: NWListener
        let localPort: NWEndpoint.Port
        let certLabel: String
        var lastUsed: Date
    }

    private let queue = DispatchQueue(label: "com.proxyshare.mitm.pool")
    private let caPrivateKey: SecKey
    private let leafPrivateKey: SecKey
    private let leafPublicKeyX963: Data
    private let maxCachedHosts = 18
    private let leafKeyTag = "com.proxyshare.mitm.leafkey.v1".data(using: .utf8)!

    private var cache: [String: CachedListener] = [:]
    private let onLog: (String) -> Void
    private let onBytes: (UInt64, UInt64) -> Void

    init?(
        rootCAKeyBase64: String,
        onLog: @escaping (String) -> Void,
        onBytes: @escaping (UInt64, UInt64) -> Void
    ) {
        guard let rawKey = Data(base64Encoded: rootCAKeyBase64),
              let caKey = try? CertificateAuthority.importPrivateKeyRaw(rawKey),
              let leafKey = try? CertificateAuthority.generateP256KeyPair(),
              let leafPub = try? CertificateAuthority.exportPublicKeyX963(leafKey) else {
            return nil
        }

        self.caPrivateKey = caKey
        self.leafPrivateKey = leafKey
        self.leafPublicKeyX963 = leafPub
        self.onLog = onLog
        self.onBytes = onBytes

        storeLeafKeyInKeychain(leafKey)
    }

    deinit {
        stopAll()
    }

    func stopAll() {
        queue.sync {
            for (_, item) in cache {
                item.listener.cancel()
                deleteCertificateFromKeychain(label: item.certLabel)
            }
            cache.removeAll()
            deleteLeafKeyFromKeychain()
        }
    }

    /// Returns a ready loopback port on 127.0.0.1 whose NWListener terminates TLS for `host`
    /// using a freshly minted leaf certificate signed by our Root CA, and forwards decrypted HTTP to `host:targetPort`.
    func loopbackPort(
        for host: String,
        targetPort: UInt16,
        completion: @escaping (NWEndpoint.Port?) -> Void
    ) {
        queue.async { [weak self] in
            guard let self else {
                completion(nil)
                return
            }

            let cacheKey = "\(host):\(targetPort)"
            if var existing = self.cache[cacheKey] {
                existing.lastUsed = Date()
                self.cache[cacheKey] = existing
                completion(existing.localPort)
                return
            }

            self.evictIfNeeded()

            let certLabel = "com.proxyshare.mitm.cert.\(host)"
            guard let identity = self.makeLeafIdentity(for: host, label: certLabel),
                  let secIdentity = sec_identity_create(identity) else {
                completion(nil)
                return
            }

            let tlsOptions = NWProtocolTLS.Options()
            sec_protocol_options_set_local_identity(tlsOptions.securityProtocolOptions, secIdentity)
            sec_protocol_options_set_min_tls_protocol_version(tlsOptions.securityProtocolOptions, .TLSv12)
            sec_protocol_options_add_tls_application_protocol(tlsOptions.securityProtocolOptions, "http/1.1")

            let params = NWParameters(tls: tlsOptions)
            params.allowLocalEndpointReuse = true
            params.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: .any)

            guard let listener = try? NWListener(using: params) else {
                self.deleteCertificateFromKeychain(label: certLabel)
                completion(nil)
                return
            }

            var completed = false
            listener.stateUpdateHandler = { [weak self] state in
                guard let self else { return }
                switch state {
                case .ready:
                    if !completed, let port = listener.port {
                        completed = true
                        let entry = CachedListener(
                            host: host,
                            targetPort: targetPort,
                            listener: listener,
                            localPort: port,
                            certLabel: certLabel,
                            lastUsed: Date()
                        )
                        self.cache[cacheKey] = entry
                        completion(port)
                    }
                case .failed, .cancelled:
                    if !completed {
                        completed = true
                        completion(nil)
                    }
                    self.cache.removeValue(forKey: cacheKey)
                default:
                    break
                }
            }

            listener.newConnectionHandler = { [weak self] decryptedClientConn in
                self?.handleDecryptedConnection(decryptedClientConn, targetHost: host, targetPort: targetPort)
            }

            listener.start(queue: self.queue)
        }
    }

    // MARK: - Decrypted TLS Forwarding

    private func handleDecryptedConnection(
        _ clientConn: NWConnection,
        targetHost: String,
        targetPort: UInt16
    ) {
        let upstreamTLS = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(upstreamTLS.securityProtocolOptions, targetHost)
        sec_protocol_options_add_tls_application_protocol(upstreamTLS.securityProtocolOptions, "http/1.1")

        let upstreamParams = NWParameters(tls: upstreamTLS)
        guard let nwPort = NWEndpoint.Port(rawValue: targetPort) else {
            clientConn.cancel()
            return
        }
        let upstreamConn = NWConnection(host: NWEndpoint.Host(targetHost), port: nwPort, using: upstreamParams)

        let connQueue = DispatchQueue(label: "com.proxyshare.mitm.conn.\(UUID().uuidString)")
        clientConn.start(queue: connQueue)
        upstreamConn.start(queue: connQueue)

        var loggedFirstRequest = false

        func pumpClientToUpstream() {
            clientConn.receive(minimumIncompleteLength: 1, maximumLength: 32768) { [weak self] data, _, isComplete, error in
                if let data = data, !data.isEmpty {
                    self?.onBytes(UInt64(data.count), 0)
                    if !loggedFirstRequest {
                        loggedFirstRequest = true
                        if let line = Self.extractRequestLine(from: data) {
                            self?.onLog("[HTTPS] \(line) (\(targetHost))")
                        } else {
                            self?.onLog("[HTTPS] \(targetHost):\(targetPort)")
                        }
                    }
                    upstreamConn.send(content: data, completion: .contentProcessed { sendErr in
                        if sendErr != nil {
                            clientConn.cancel()
                            upstreamConn.cancel()
                        } else if !isComplete {
                            pumpClientToUpstream()
                        } else {
                            upstreamConn.send(content: nil, isComplete: true, completion: .idempotent)
                        }
                    })
                } else if isComplete || error != nil {
                    upstreamConn.cancel()
                    clientConn.cancel()
                }
            }
        }

        func pumpUpstreamToClient() {
            upstreamConn.receive(minimumIncompleteLength: 1, maximumLength: 32768) { [weak self] data, _, isComplete, error in
                if let data = data, !data.isEmpty {
                    self?.onBytes(0, UInt64(data.count))
                    clientConn.send(content: data, completion: .contentProcessed { sendErr in
                        if sendErr != nil {
                            clientConn.cancel()
                            upstreamConn.cancel()
                        } else if !isComplete {
                            pumpUpstreamToClient()
                        } else {
                            clientConn.send(content: nil, isComplete: true, completion: .idempotent)
                        }
                    })
                } else if isComplete || error != nil {
                    clientConn.cancel()
                    upstreamConn.cancel()
                }
            }
        }

        pumpClientToUpstream()
        pumpUpstreamToClient()
    }

    private static func extractRequestLine(from data: Data) -> String? {
        guard let str = String(data: data.prefix(256), encoding: .utf8),
              let firstLine = str.components(separatedBy: "\r\n").first,
              !firstLine.isEmpty else {
            return nil
        }
        let parts = firstLine.split(separator: " ")
        guard parts.count >= 2 else { return nil }
        return "\(parts[0]) \(parts[1])"
    }

    // MARK: - Keychain Identity Management

    private func evictIfNeeded() {
        while cache.count >= maxCachedHosts {
            if let oldest = cache.min(by: { $0.value.lastUsed < $1.value.lastUsed }) {
                oldest.value.listener.cancel()
                deleteCertificateFromKeychain(label: oldest.value.certLabel)
                cache.removeValue(forKey: oldest.key)
            } else {
                break
            }
        }
    }

    private func storeLeafKeyInKeychain(_ key: SecKey) {
        deleteLeafKeyFromKeychain()
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecValueRef as String: key,
            kSecAttrApplicationTag as String: leafKeyTag,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        SecItemAdd(query as CFDictionary, nil)
    }

    private func deleteLeafKeyFromKeychain() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: leafKeyTag
        ]
        SecItemDelete(query as CFDictionary)
    }

    private func deleteCertificateFromKeychain(label: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecAttrLabel as String: label
        ]
        SecItemDelete(query as CFDictionary)
    }

    private func makeLeafIdentity(for host: String, label: String) -> SecIdentity? {
        guard let certDER = try? CertificateAuthority.generateLeafCertificate(
            for: host,
            leafPublicKeyX963: leafPublicKeyX963,
            caPrivateKey: caPrivateKey
        ),
        let cert = SecCertificateCreateWithData(nil, certDER as CFData) else {
            return nil
        }

        deleteCertificateFromKeychain(label: label)
        let addCertQuery: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecValueRef as String: cert,
            kSecAttrLabel as String: label,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        let addStatus = SecItemAdd(addCertQuery as CFDictionary, nil)
        guard addStatus == errSecSuccess || addStatus == errSecDuplicateItem else {
            return nil
        }

        let idQuery: [String: Any] = [
            kSecClass as String: kSecClassIdentity,
            kSecReturnRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(idQuery as CFDictionary, &result)
        guard status == errSecSuccess, let identities = result as? [SecIdentity] else {
            return nil
        }

        for identity in identities {
            var idCert: SecCertificate?
            if SecIdentityCopyCertificate(identity, &idCert) == errSecSuccess,
               let idCert = idCert,
               (SecCertificateCopyData(idCert) as Data) == certDER {
                return identity
            }
        }
        return nil
    }
}
