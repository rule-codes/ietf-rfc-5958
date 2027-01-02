internal import CPU
public import IETF_RFC_5280
public import ISO_8824_1

extension IETF.RFC.`5958` {
    @frozen public struct OneAsymmetricKey: Hashable {
        public var version: IETF.RFC.`5958`.OneAsymmetricKey.Version = .v1

        public var privateKeyAlgorithm: IETF.RFC.`5280`.AlgorithmIdentifier

        public var privateKey: [UInt8]

        public var attributes: [IETF.RFC.`5280`.Attribute]?

        public var publicKey: ISO.`8824`.`1`.BitString?

        public init(
            version: IETF.RFC.`5958`.OneAsymmetricKey.Version = .v1,
            privateKeyAlgorithm: IETF.RFC.`5280`.AlgorithmIdentifier,
            privateKey: [UInt8],
            attributes: [IETF.RFC.`5280`.Attribute]? = nil,
            publicKey: ISO.`8824`.`1`.BitString? = nil
        ) {
            CPU.Secret.mark(privateKey.span.bytes)
            self.version = version
            self.privateKeyAlgorithm = privateKeyAlgorithm
            self.privateKey = privateKey
            self.attributes = attributes
            self.publicKey = publicKey
        }
    }
}
