import ISO_8824

extension IETF.RFC.`5958`.OneAsymmetricKey {
    @frozen public enum Version: Hashable, Sendable, CaseIterable {
        case v1
        case v2
    }
}

extension IETF.RFC.`5958`.OneAsymmetricKey.Version {
    public var number: Int {
        switch self {
        case .v1: 0
        case .v2: 1
        }
    }

    init(_ number: Int) throws(ISO.`8824`.Error) {
        guard let version = Self.allCases.first(where: { $0.number == number }) else {
            throw ISO.`8824`.Error.invalidASN1Object(reason: "OneAsymmetricKey has version 0 (v1) or 1 (v2), not \(number)")
        }
        self = version
    }
}
