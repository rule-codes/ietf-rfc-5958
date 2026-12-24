public import IETF_RFC_5280
public import ISO_8824_1
import Product_Macro

extension IETF.RFC.`5958` {
    @Memberwise
    @frozen public struct OneAsymmetricKey: Hashable {
        public var version: IETF.RFC.`5958`.OneAsymmetricKey.Version = .v1

        public var privateKeyAlgorithm: IETF.RFC.`5280`.AlgorithmIdentifier

        public var privateKey: [UInt8]

        public var attributes: [IETF.RFC.`5280`.Attribute]?

        public var publicKey: ISO.`8824`.`1`.BitString?
    }
}
