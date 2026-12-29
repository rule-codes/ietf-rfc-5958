# ietf-rfc-5958

An independent implementation of IETF RFC 5958. Not affiliated with, endorsed by or certified by the IETF.

Use this package when you need an asymmetric private key with its algorithm, as RFC 5958 defines it: OneAsymmetricKey, the PrivateKeyInfo of PKCS #8 and its PEM label.

Class: standard.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €2,000 a year.

## Install

- `.package(url: "https://github.com/rule-codes/ietf-rfc-5958", branch: "main")`
- `.product(name: "IETF RFC 5958", package: "ietf-rfc-5958")`

Module `Either` here has the same name as the one of pointfreeco/swift-prelude; to use both, write:

`.product(name: "Either", package: "swift-prelude", moduleAliases: ["Either": "PointFreeEither"])`

Module `Tagged` here has the same name as the one of pointfreeco/swift-tagged; to use both, write:

`.product(name: "Tagged", package: "swift-tagged", moduleAliases: ["Tagged": "PointFreeTagged"])`

## Products

- `IETF RFC 5958` (library)

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Interface

### IETF_RFC_5958

- `IETF.RFC.5958` (enum)
- `IETF.RFC.5958.OneAsymmetricKey` (struct)
- `IETF.RFC.5958.OneAsymmetricKey.Version` (enum)
