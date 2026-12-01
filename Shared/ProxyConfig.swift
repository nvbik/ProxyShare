import Foundation

struct ProxyConfig: Codable, Equatable {
    var port: UInt16 = 1082
    var authEnabled: Bool = false
    var username: String = "proxy"
    var password: String = "123456"
    var httpsDecryptEnabled: Bool = false
    var rootCACertBase64: String = ""
    var rootCAKeyBase64: String = ""

    static let userDefaultsKey = "com.proxyshare.config.v1"

    func toProviderConfiguration() -> [String: Any] {
        var dict: [String: Any] = [
            "port": Int(port),
            "authEnabled": authEnabled,
            "username": username,
            "password": password,
            "httpsDecryptEnabled": httpsDecryptEnabled,
            "rootCACertBase64": rootCACertBase64,
            "rootCAKeyBase64": rootCAKeyBase64
        ]
        dict["version"] = 1
        return dict
    }

    static func from(providerConfiguration: [String: Any]?) -> ProxyConfig {
        var config = ProxyConfig()
        guard let dict = providerConfiguration else { return config }
        if let p = dict["port"] as? Int, p > 0, p <= 65535 {
            config.port = UInt16(p)
        }
        config.authEnabled = (dict["authEnabled"] as? Bool) ?? false
        config.username = (dict["username"] as? String) ?? ""
        config.password = (dict["password"] as? String) ?? ""
        config.httpsDecryptEnabled = (dict["httpsDecryptEnabled"] as? Bool) ?? false
        config.rootCACertBase64 = (dict["rootCACertBase64"] as? String) ?? ""
        config.rootCAKeyBase64 = (dict["rootCAKeyBase64"] as? String) ?? ""
        return config
    }

    static func load() -> ProxyConfig {
        guard let data = UserDefaults.standard.data(forKey: userDefaultsKey),
              let decoded = try? JSONDecoder().decode(ProxyConfig.self, from: data) else {
            return ProxyConfig()
        }
        return decoded
    }

    func save() {
        if let data = try? JSONEncoder().encode(self) {
            UserDefaults.standard.set(data, forKey: ProxyConfig.userDefaultsKey)
        }
    }
}

struct TunnelStatusPayload: Codable {
    var isRunning: Bool
    var listeningPort: UInt16
    var activeConnections: Int
    var totalConnections: Int
    var bytesIn: UInt64
    var bytesOut: UInt64
    var recentLogs: [String]
}
