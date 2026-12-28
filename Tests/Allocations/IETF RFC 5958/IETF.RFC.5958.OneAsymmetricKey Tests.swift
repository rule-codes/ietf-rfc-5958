#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import IETF_RFC_5280
    import IETF_RFC_5958
    import ISO_8824_1
    import ISO_8825_1
    import Testing

    extension Allocations {
        static let key = IETF.RFC.`5958`.OneAsymmetricKey(
            privateKeyAlgorithm: IETF.RFC.`5280`.AlgorithmIdentifier(algorithm: [1, 3, 101, 112]),
            privateKey: [UInt8](repeating: 1, count: 34)
        )

        static let keyNode: ISO.`8825`.`1`.Node = {
            do throws(ISO.`8824`.`1`.Error) {
                var serializer = ISO.`8825`.`1`.DER.Serializer()
                try serializer.serialize(Self.key)
                return try ISO.`8825`.`1`.DER.parse(serializer.serializedBytes)
            } catch { fatalError("\(error)") }
        }()

        @Test
        func `OneAsymmetricKey.init(derEncoded:withIdentifier:) reads a key`() {
            Self.record("IETF.RFC.`5958`.OneAsymmetricKey.init(derEncoded:withIdentifier:)", expected: 1) {
                do throws(ISO.`8824`.`1`.Error) { Benchmark.consume(try IETF.RFC.`5958`.OneAsymmetricKey(derEncoded: Self.keyNode, withIdentifier: .sequence)) } catch {}
            }
        }

        @Test
        func `OneAsymmetricKey.serialize(into:withIdentifier:) writes a key`() {
            Self.record("IETF.RFC.`5958`.OneAsymmetricKey.serialize(into:withIdentifier:)", expected: 3) {
                var serializer = ISO.`8825`.`1`.DER.Serializer()
                do throws(ISO.`8824`.`1`.Error) { try Self.key.serialize(into: &serializer, withIdentifier: .sequence) } catch {}
                Benchmark.consume(serializer.serializedBytes)
            }
        }
    }
#endif
