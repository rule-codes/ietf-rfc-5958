import IETF_RFC_5280
import ISO_8824_1
import ISO_8825_1
import Testing

@testable import IETF_RFC_5958

enum `IETF.RFC.5958 Tests` {}

extension `IETF.RFC.5958 Tests` {
    @Suite struct `OneAsymmetricKey` {}
    @Suite struct `Version` {}
}

func octets(_ hex: String) -> [UInt8] {
    var result: [UInt8] = []
    var index = hex.startIndex
    while index < hex.endIndex {
        let next = hex.index(index, offsetBy: 2)
        if let octet = UInt8(hex[index..<next], radix: 16) { result.append(octet) }
        index = next
    }
    return result
}

func der<Value: ISO.`8825`.`1`.DER.Serializable>(_ value: Value) throws(Value.ASN1Failure) -> [UInt8] {
    var serializer = ISO.`8825`.`1`.DER.Serializer()
    try serializer.serialize(value)
    return serializer.serializedBytes
}

let ecPublicKey: ISO.`8824`.`1`.ObjectIdentifier = [1, 2, 840, 10_045, 2, 1]
let secp256r1: ISO.`8824`.`1`.ObjectIdentifier = [1, 2, 840, 10_045, 3, 1, 7]
let secp384r1: ISO.`8824`.`1`.ObjectIdentifier = [1, 3, 132, 0, 34]
let ed25519: ISO.`8824`.`1`.ObjectIdentifier = [1, 3, 101, 112]

let p256ECPrivateKey = octets(
    "306b0201010420c9668d91e9bf6f86bb9555650a363027773a4529cb35a66202a3c4ca6ce2f2fe"
        + "a1440342000450330ecefc12fad675c705bdfe5ad074d03e63f63169576afbd6c3fdf9d0c5de"
        + "1356f82244427b10939b735af3f223e90876cc8eb19e8ff3876127040c9e0d2c"
)

let p256 = octets("308187020100301306072a8648ce3d020106082a8648ce3d030107046d") + p256ECPrivateKey

let p384ECPrivateKey = octets(
    "30819b020101043030e9e60f7b22a121523a29e41bc8feb58c05a04a82c8e1032e04f787c291830e787946bbdc72f3acd06479d611c5fca4"
        + "a164036200043c509157708b697294e46f294eff7699a8290b2b3f315a34921f2353bfdab9c1aebb711924030b352229586045e3947"
        + "35fcbe1ad9e1123c9c20d70505d82b75172dbbafad6a20cb62044f6c170db6bcb2cde25c9a0bd406277931dfa203445cc"
)

let p384 = octets("3081b6020100301006072a8648ce3d020106052b8104002204819e") + p384ECPrivateKey

let ed25519V1 = octets("302e020100300506032b657004220420292c84e2699cc45610d834971c11cc2568f9497ee191eb1d3f375c0cc1160b15")

let ed25519V2 = octets(
    "3072020101300506032b657004220420d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842"
        + "a01f301d060a2a864886f70d01090914310f0c0d437572646c6520436861697273"
        + "81210019bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1"
)

extension `IETF.RFC.5958 Tests`.`OneAsymmetricKey` {
    @Test
    func `An OpenSSL P-256 key reads as version 1 with its ECPrivateKey octets`() throws {
        let key = try IETF.RFC.`5958`.OneAsymmetricKey(derEncoded: p256)
        #expect(key.version == .v1)
        #expect(key.privateKeyAlgorithm.algorithm == ecPublicKey)
        #expect(try key.privateKeyAlgorithm.parameters == ISO.`8825`.`1`.`Any`(erasing: secp256r1))
        #expect(key.privateKey == p256ECPrivateKey)
        #expect(key.attributes == nil)
        #expect(key.publicKey == nil)
        #expect(try der(key) == p256)
    }

    @Test
    func `An OpenSSL P-384 key reads with its curve`() throws {
        let key = try IETF.RFC.`5958`.OneAsymmetricKey(derEncoded: p384)
        #expect(try key.privateKeyAlgorithm.parameters == ISO.`8825`.`1`.`Any`(erasing: secp384r1))
        #expect(key.privateKey == p384ECPrivateKey)
        #expect(try der(key) == p384)
    }

    @Test
    func `An OpenSSL Ed25519 key reads without parameters`() throws {
        let key = try IETF.RFC.`5958`.OneAsymmetricKey(derEncoded: ed25519V1)
        #expect(key.privateKeyAlgorithm == IETF.RFC.`5280`.AlgorithmIdentifier(algorithm: ed25519))
        #expect(key.privateKey.count == 34)
        #expect(try der(key) == ed25519V1)
    }

    @Test
    func `The version 2 key of RFC 8410 reads with its attribute and public key`() throws {
        let key = try IETF.RFC.`5958`.OneAsymmetricKey(derEncoded: ed25519V2)
        #expect(key.version == .v2)
        #expect(key.attributes?.count == 1)
        #expect(key.attributes?.first?.type == [1, 2, 840, 113_549, 1, 9, 9, 20])
        #expect(key.publicKey?.bytes == octets("19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1")[...])
        #expect(try der(key) == ed25519V2)
    }

    @Test
    func `An empty set of attributes is kept apart from none`() throws {
        let key = IETF.RFC.`5958`.OneAsymmetricKey(
            privateKeyAlgorithm: IETF.RFC.`5280`.AlgorithmIdentifier(algorithm: ed25519),
            privateKey: [0x04, 0x00],
            attributes: []
        )
        let encoded = try der(key)
        #expect(encoded == octets("3010020100300506032b6570040204") + [0x00, 0xa0, 0x00])
        #expect(try IETF.RFC.`5958`.OneAsymmetricKey(derEncoded: encoded) == key)
    }

    @Test
    func `A version 1 key with a public key is refused`() throws {
        var encoded = ed25519V2
        encoded[4] = 0x00
        #expect(throws: ISO.`8824`.`1`.Error.self) { try IETF.RFC.`5958`.OneAsymmetricKey(derEncoded: encoded) }
        let key = IETF.RFC.`5958`.OneAsymmetricKey(
            privateKeyAlgorithm: IETF.RFC.`5280`.AlgorithmIdentifier(algorithm: ed25519),
            privateKey: [0x04, 0x00],
            publicKey: try ISO.`8824`.`1`.BitString(bytes: [0x01][...])
        )
        #expect(throws: ISO.`8824`.`1`.Error.self) { try der(key) }
    }

    @Test
    func `Version 3 is refused`() {
        var encoded = ed25519V1
        encoded[4] = 0x02
        #expect(throws: ISO.`8824`.`1`.Error.self) { try IETF.RFC.`5958`.OneAsymmetricKey(derEncoded: encoded) }
    }
}

extension `IETF.RFC.5958 Tests`.`Version` {
    @Test
    func `v1 is 0 and v2 is 1`() throws {
        #expect(IETF.RFC.`5958`.OneAsymmetricKey.Version.v1.number == 0)
        #expect(IETF.RFC.`5958`.OneAsymmetricKey.Version.v2.number == 1)
        #expect(try IETF.RFC.`5958`.OneAsymmetricKey.Version(1) == .v2)
    }
}
