import Foundation
import Security

/// Pure-Swift ECDSA P-256 X.509 v3 Root CA & Leaf Certificate Generator.
/// Zero external dependencies; compatible with iOS 15+ and Apple TLS requirements.
enum CertificateAuthorityError: Error, LocalizedError {
    case keyGenerationFailed(String)
    case keyExportFailed
    case keyImportFailed
    case signingFailed(String)
    case certificateCreationFailed

    var errorDescription: String? {
        switch self {
        case .keyGenerationFailed(let msg): return "Không thể tạo khóa CA: \(msg)"
        case .keyExportFailed: return "Không thể xuất khóa CA."
        case .keyImportFailed: return "Không thể nạp khóa CA."
        case .signingFailed(let msg): return "Không thể ký chứng chỉ: \(msg)"
        case .certificateCreationFailed: return "Dữ liệu chứng chỉ X.509 không hợp lệ."
        }
    }
}

struct RootCABundle {
    let certDER: Data
    let privateKeyRaw: Data

    var certPEM: String {
        let b64 = certDER.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN CERTIFICATE-----\n\(b64)\n-----END CERTIFICATE-----\n"
    }

    /// Generates an iOS `.mobileconfig` profile containing the Root CA certificate
    /// so other Apple devices can install it directly from Files / AirDrop / Safari.
    func mobileConfigData(displayName: String = "ProxyShare Root CA") -> Data {
        let certB64 = certDER.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        let payloadUUID = UUID().uuidString
        let certUUID = UUID().uuidString
        let xml = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>PayloadContent</key>
            <array>
                <dict>
                    <key>PayloadCertificateFileName</key>
                    <string>ProxyShareRootCA.cer</string>
                    <key>PayloadContent</key>
                    <data>
        \(certB64)
                    </data>
                    <key>PayloadDescription</key>
                    <string>Chứng chỉ gốc để giải mã HTTPS cho ProxyShare</string>
                    <key>PayloadDisplayName</key>
                    <string>\(displayName)</string>
                    <key>PayloadIdentifier</key>
                    <string>com.proxyshare.rootca.cert.\(certUUID)</string>
                    <key>PayloadType</key>
                    <string>com.apple.security.root</string>
                    <key>PayloadUUID</key>
                    <string>\(certUUID)</string>
                    <key>PayloadVersion</key>
                    <integer>1</integer>
                </dict>
            </array>
            <key>PayloadDescription</key>
            <string>Cài đặt chứng chỉ gốc ProxyShare để sử dụng tính năng Giải mã HTTPS.</string>
            <key>PayloadDisplayName</key>
            <string>\(displayName)</string>
            <key>PayloadIdentifier</key>
            <string>com.proxyshare.rootca.profile.\(payloadUUID)</string>
            <key>PayloadRemovalDisallowed</key>
            <false/>
            <key>PayloadType</key>
            <string>Configuration</string>
            <key>PayloadUUID</key>
            <string>\(payloadUUID)</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
        </dict>
        </plist>
        """
        return Data(xml.utf8)
    }
}

final class CertificateAuthority {
    static let rootCommonName = "ProxyShare Root CA"
    static let organizationName = "ProxyShare"

    // MARK: - Key Generation & Import

    static func generateP256KeyPair() throws -> SecKey {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256
        ]
        var error: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            let err = error?.takeRetainedValue() as Error?
            let msg = err?.localizedDescription ?? "Unknown error"
            throw CertificateAuthorityError.keyGenerationFailed(msg)
        }
        return privateKey
    }

    static func exportPrivateKeyRaw(_ key: SecKey) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let data = SecKeyCopyExternalRepresentation(key, &error) as Data? else {
            throw CertificateAuthorityError.keyExportFailed
        }
        return data
    }

    static func importPrivateKeyRaw(_ raw: Data) throws -> SecKey {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits as String: 256
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(raw as CFData, attributes as CFDictionary, &error) else {
            throw CertificateAuthorityError.keyImportFailed
        }
        return key
    }

    static func exportPublicKeyX963(_ privateKey: SecKey) throws -> Data {
        guard let pubKey = SecKeyCopyPublicKey(privateKey) else {
            throw CertificateAuthorityError.keyExportFailed
        }
        var error: Unmanaged<CFError>?
        guard let data = SecKeyCopyExternalRepresentation(pubKey, &error) as Data? else {
            throw CertificateAuthorityError.keyExportFailed
        }
        return data
    }

    // MARK: - Root CA Generation

    static func generateRootCA() throws -> RootCABundle {
        let caKey = try generateP256KeyPair()
        let caKeyRaw = try exportPrivateKeyRaw(caKey)
        let pubKeyX963 = try exportPublicKeyX963(caKey)

        let now = Date()
        let notBefore = now.addingTimeInterval(-3600)
        let notAfter = now.addingTimeInterval(3650 * 24 * 3600) // 10 years

        let subject = ASN1.name(commonName: rootCommonName, organization: organizationName)
        let spki = ASN1.ecPublicKeySPKI(x963PublicKey: pubKeyX963)

        // BasicConstraints: cA = TRUE (critical)
        let basicConstraintsVal = ASN1.sequence([ASN1.boolean(true)])
        let basicConstraintsExt = ASN1.extensionItem(oid: OID.basicConstraints, critical: true, value: basicConstraintsVal)

        // KeyUsage: keyCertSign (bit 5) | cRLSign (bit 6) => 0x06, unusedBits = 1
        let keyUsageVal = ASN1.bitString(Data([0x06]), unusedBits: 1)
        let keyUsageExt = ASN1.extensionItem(oid: OID.keyUsage, critical: true, value: keyUsageVal)

        let extensions = ASN1.contextExplicit(tag: 3, content: ASN1.sequence([basicConstraintsExt, keyUsageExt]))

        let tbs = ASN1.sequence([
            ASN1.contextExplicit(tag: 0, content: ASN1.integer(Data([0x02]))), // v3
            ASN1.integer(randomSerialNumber()),
            ASN1.ecdsaSHA256AlgorithmIdentifier(),
            subject, // issuer
            ASN1.validity(notBefore: notBefore, notAfter: notAfter),
            subject, // subject
            spki,
            extensions
        ])

        let signature = try signECDSASHA256(data: tbs, privateKey: caKey)
        let certDER = ASN1.sequence([
            tbs,
            ASN1.ecdsaSHA256AlgorithmIdentifier(),
            ASN1.bitString(signature, unusedBits: 0)
        ])

        guard SecCertificateCreateWithData(nil, certDER as CFData) != nil else {
            throw CertificateAuthorityError.certificateCreationFailed
        }

        return RootCABundle(certDER: certDER, privateKeyRaw: caKeyRaw)
    }

    // MARK: - Leaf Certificate Generation (for HTTPS MITM)

    static func generateLeafCertificate(
        for host: String,
        leafPublicKeyX963: Data,
        caPrivateKey: SecKey
    ) throws -> Data {
        let now = Date()
        let notBefore = now.addingTimeInterval(-86400)
        let notAfter = now.addingTimeInterval(365 * 24 * 3600) // 365 days (< 825-day Apple limit)

        let issuer = ASN1.name(commonName: rootCommonName, organization: organizationName)
        let subject = ASN1.name(commonName: host, organization: organizationName)
        let spki = ASN1.ecPublicKeySPKI(x963PublicKey: leafPublicKeyX963)

        // BasicConstraints: cA = FALSE
        let basicConstraintsExt = ASN1.extensionItem(
            oid: OID.basicConstraints,
            critical: true,
            value: ASN1.sequence([])
        )

        // KeyUsage: digitalSignature (bit 0 => 0x80, unusedBits = 7)
        let keyUsageExt = ASN1.extensionItem(
            oid: OID.keyUsage,
            critical: true,
            value: ASN1.bitString(Data([0x80]), unusedBits: 7)
        )

        // ExtendedKeyUsage: id-kp-serverAuth
        let ekuExt = ASN1.extensionItem(
            oid: OID.extKeyUsage,
            critical: false,
            value: ASN1.sequence([ASN1.oid(OID.serverAuth)])
        )

        // SubjectAltName: IP or DNS
        let sanEntry: Data
        if let ipBytes = parseIPv4(host) {
            sanEntry = ASN1.tlv(tag: 0x87, content: ipBytes) // iPAddress [7]
        } else {
            sanEntry = ASN1.tlv(tag: 0x82, content: Data(host.utf8)) // dNSName [2]
        }
        let sanExt = ASN1.extensionItem(
            oid: OID.subjectAltName,
            critical: false,
            value: ASN1.sequence([sanEntry])
        )

        let extensions = ASN1.contextExplicit(
            tag: 3,
            content: ASN1.sequence([basicConstraintsExt, keyUsageExt, ekuExt, sanExt])
        )

        let tbs = ASN1.sequence([
            ASN1.contextExplicit(tag: 0, content: ASN1.integer(Data([0x02]))), // v3
            ASN1.integer(randomSerialNumber()),
            ASN1.ecdsaSHA256AlgorithmIdentifier(),
            issuer,
            ASN1.validity(notBefore: notBefore, notAfter: notAfter),
            subject,
            spki,
            extensions
        ])

        let signature = try signECDSASHA256(data: tbs, privateKey: caPrivateKey)
        let certDER = ASN1.sequence([
            tbs,
            ASN1.ecdsaSHA256AlgorithmIdentifier(),
            ASN1.bitString(signature, unusedBits: 0)
        ])

        guard SecCertificateCreateWithData(nil, certDER as CFData) != nil else {
            throw CertificateAuthorityError.certificateCreationFailed
        }
        return certDER
    }

    // MARK: - Helpers

    private static func signECDSASHA256(data: Data, privateKey: SecKey) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let sig = SecKeyCreateSignature(
            privateKey,
            .ecdsaSignatureMessageX962SHA256,
            data as CFData,
            &error
        ) as Data? else {
            let err = error?.takeRetainedValue() as Error?
            let msg = err?.localizedDescription ?? "Unknown error"
            throw CertificateAuthorityError.signingFailed(msg)
        }
        return sig
    }

    private static func randomSerialNumber() -> Data {
        var bytes = [UInt8](repeating: 0, count: 16)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        bytes[0] = (bytes[0] & 0x7F) | 0x01 // Ensure positive non-zero serial
        return Data(bytes)
    }

    private static func parseIPv4(_ string: String) -> Data? {
        let parts = string.split(separator: ".")
        guard parts.count == 4 else { return nil }
        var bytes = [UInt8]()
        for part in parts {
            guard let val = UInt8(part) else { return nil }
            bytes.append(val)
        }
        return Data(bytes)
    }
}

// MARK: - Minimal ASN.1 DER Builder

private enum OID {
    static let ecdsaWithSHA256: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02] // 1.2.840.10045.4.3.2
    static let ecPublicKey: [UInt8]     = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]       // 1.2.840.10045.2.1
    static let prime256v1: [UInt8]      = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07] // 1.2.840.10045.3.1.7
    static let commonName: [UInt8]      = [0x55, 0x04, 0x03]                               // 2.5.4.3
    static let organization: [UInt8]    = [0x55, 0x04, 0x0A]                               // 2.5.4.10
    static let basicConstraints: [UInt8] = [0x55, 0x1D, 0x13]                              // 2.5.29.19
    static let keyUsage: [UInt8]        = [0x55, 0x1D, 0x0F]                               // 2.5.29.15
    static let subjectAltName: [UInt8]  = [0x55, 0x1D, 0x11]                               // 2.5.29.17
    static let extKeyUsage: [UInt8]     = [0x55, 0x1D, 0x25]                               // 2.5.29.37
    static let serverAuth: [UInt8]      = [0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01] // 1.3.6.1.5.5.7.3.1
}

private enum ASN1 {
    static func length(_ len: Int) -> Data {
        if len < 128 {
            return Data([UInt8(len)])
        }
        var bytes = [UInt8]()
        var value = len
        while value > 0 {
            bytes.insert(UInt8(value & 0xFF), at: 0)
            value >>= 8
        }
        var result = Data([0x80 | UInt8(bytes.count)])
        result.append(contentsOf: bytes)
        return result
    }

    static func tlv(tag: UInt8, content: Data) -> Data {
        var out = Data([tag])
        out.append(length(content.count))
        out.append(content)
        return out
    }

    static func sequence(_ items: [Data]) -> Data {
        var body = Data()
        for item in items { body.append(item) }
        return tlv(tag: 0x30, content: body)
    }

    static func set(_ items: [Data]) -> Data {
        var body = Data()
        for item in items { body.append(item) }
        return tlv(tag: 0x31, content: body)
    }

    static func boolean(_ value: Bool) -> Data {
        return tlv(tag: 0x01, content: Data([value ? 0xFF : 0x00]))
    }

    static func integer(_ raw: Data) -> Data {
        var bytes = [UInt8](raw)
        while bytes.count > 1 && bytes[0] == 0x00 && (bytes[1] & 0x80) == 0 {
            bytes.removeFirst()
        }
        if let first = bytes.first, (first & 0x80) != 0 {
            bytes.insert(0x00, at: 0)
        }
        return tlv(tag: 0x02, content: Data(bytes))
    }

    static func bitString(_ data: Data, unusedBits: UInt8) -> Data {
        var content = Data([unusedBits])
        content.append(data)
        return tlv(tag: 0x03, content: content)
    }

    static func octetString(_ data: Data) -> Data {
        return tlv(tag: 0x04, content: data)
    }

    static func oid(_ encodedBytes: [UInt8]) -> Data {
        return tlv(tag: 0x06, content: Data(encodedBytes))
    }

    static func utf8String(_ string: String) -> Data {
        return tlv(tag: 0x0C, content: Data(string.utf8))
    }

    static func utcTime(_ date: Date) -> Data {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "yyMMddHHmmss'Z'"
        return tlv(tag: 0x17, content: Data(formatter.string(from: date).utf8))
    }

    static func contextExplicit(tag: UInt8, content: Data) -> Data {
        return tlv(tag: 0xA0 | tag, content: content)
    }

    static func ecdsaSHA256AlgorithmIdentifier() -> Data {
        // RFC 5758: ECDSA-with-SHA256 MUST omit parameters
        return sequence([oid(OID.ecdsaWithSHA256)])
    }

    static func ecPublicKeySPKI(x963PublicKey: Data) -> Data {
        let alg = sequence([oid(OID.ecPublicKey), oid(OID.prime256v1)])
        return sequence([alg, bitString(x963PublicKey, unusedBits: 0)])
    }

    static func name(commonName: String, organization: String) -> Data {
        let oRDN = set([sequence([oid(OID.organization), utf8String(organization)])])
        let cnRDN = set([sequence([oid(OID.commonName), utf8String(commonName)])])
        return sequence([oRDN, cnRDN])
    }

    static func validity(notBefore: Date, notAfter: Date) -> Data {
        return sequence([utcTime(notBefore), utcTime(notAfter)])
    }

    static func extensionItem(oid oidBytes: [UInt8], critical: Bool, value: Data) -> Data {
        var parts = [oid(oidBytes)]
        if critical {
            parts.append(boolean(true))
        }
        parts.append(octetString(value))
        return sequence(parts)
    }
}
