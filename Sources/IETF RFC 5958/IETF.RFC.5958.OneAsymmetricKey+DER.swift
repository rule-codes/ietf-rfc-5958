public import IETF_RFC_5280
public import ISO_8824_1
public import ISO_8825_1

extension IETF.RFC.`5958`.OneAsymmetricKey {
    static let attributesIdentifier = ISO.`8824`.`1`.Identifier(tagWithNumber: 0, tagClass: .contextSpecific)

    static let publicKeyIdentifier = ISO.`8824`.`1`.Identifier(tagWithNumber: 1, tagClass: .contextSpecific)
}

extension IETF.RFC.`5958`.OneAsymmetricKey: ISO.`8825`.`1`.DER.ImplicitlyTaggable {
    public static var defaultIdentifier: ISO.`8824`.`1`.Identifier {
        .sequence
    }

    public init(derEncoded node: ISO.`8825`.`1`.Node, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        self = try ISO.`8825`.`1`.DER.sequence(node, identifier: identifier) { (nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator) throws(ISO.`8824`.`1`.Error) -> Self in
            let version = try IETF.RFC.`5958`.OneAsymmetricKey.Version(Int(derEncoded: &nodes))
            let privateKeyAlgorithm = try IETF.RFC.`5280`.AlgorithmIdentifier(derEncoded: &nodes)
            let privateKey = try ISO.`8824`.`1`.OctetString(derEncoded: &nodes)
            let attributes = try ISO.`8825`.`1`.DER.optionalImplicitlyTagged(&nodes, tagNumber: 0, tagClass: .contextSpecific) { node throws(ISO.`8824`.`1`.Error) in
                try ISO.`8825`.`1`.DER.set(of: IETF.RFC.`5280`.Attribute.self, identifier: Self.attributesIdentifier, rootNode: node)
            }
            let publicKey: ISO.`8824`.`1`.BitString? = try ISO.`8825`.`1`.DER.optionalImplicitlyTagged(&nodes, tag: Self.publicKeyIdentifier)
            if publicKey != nil, version == .v1 {
                throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "A OneAsymmetricKey with a publicKey has version v2")
            }
            return Self(
                version: version,
                privateKeyAlgorithm: privateKeyAlgorithm,
                privateKey: Array(privateKey.bytes),
                attributes: attributes,
                publicKey: publicKey
            )
        }
    }

    public func serialize(into coder: inout ISO.`8825`.`1`.DER.Serializer, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        if self.publicKey != nil, self.version == .v1 {
            throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "A OneAsymmetricKey with a publicKey has version v2")
        }
        try coder.appendConstructedNode(identifier: identifier) { (coder: inout ISO.`8825`.`1`.DER.Serializer) throws(ISO.`8824`.`1`.Error) in
            try coder.serialize(self.version.number)
            try coder.serialize(self.privateKeyAlgorithm)
            try coder.serialize(ISO.`8824`.`1`.OctetString(contentBytes: ArraySlice(self.privateKey)))
            if let attributes = self.attributes {
                try coder.serializeSetOf(attributes, identifier: Self.attributesIdentifier)
            }
            try coder.serializeOptionalImplicitlyTagged(self.publicKey, withIdentifier: Self.publicKeyIdentifier)
        }
    }
}
