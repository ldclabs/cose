// (c) 2022-present, LDC Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package iana

// IANA-registered COSE header parameters.
//
// From IANA registry https://www.iana.org/assignments/cose/cose.xhtml#header-parameters
// as of 2022-12-19.
const (
	// Reserved
	HeaderParameterReserved = 0
	// Cryptographic algorithm to use
	//
	// Associated value of type int / tstr
	//
	// It is a protected header parameter https://datatracker.ietf.org/doc/html/rfc9052#name-common-cose-header-paramete
	HeaderParameterAlg = 1
	// Critical headers to be understood
	//
	// Associated value of type [+ label]
	//
	// It is a protected header parameter
	HeaderParameterCrit = 2
	// Content type of the payload
	//
	// Associated value of type tstr / uint
	HeaderParameterContentType = 3
	// Key identifier
	//
	// Associated value of type bstr
	HeaderParameterKid = 4
	// Full Initialization Vector
	//
	// Associated value of type bstr
	HeaderParameterIV = 5
	// Partial Initialization Vector
	//
	// Associated value of type bstr
	HeaderParameterPartialIV = 6
	// CBOR-encoded signature structure
	//
	// Associated value of type COSE_Signature / [+ COSE_Signature ]
	HeaderParameterCounterSignature = 7
	// Counter signature with implied signer and headers
	//
	// Associated value of type bstr
	HeaderParameterCounterSignature0 = 9
	// Identifies the context for the key identifier
	//
	// Associated value of type bstr
	HeaderParameterKidContext = 10
	// V2 countersignature attribute
	//
	// Associated value of type COSE_Countersignature / [+ COSE_Countersignature]
	HeaderParameterCountersignatureV2 = 11
	// V2 Abbreviated Countersignature
	//
	// Associated value of type COSE_Countersignature0
	HeaderParameterCountersignature0V2 = 12
	// A CWT containing a COSE_Key in a cnf claim (RFC 9528)
	HeaderParameterKcwt = 13
	// A CWT Claims Set containing a COSE_Key in a cnf claim (RFC 9528)
	HeaderParameterKccs = 14
	// Location for CWT Claims in COSE Header Parameters (RFC 9597)
	HeaderParameterCwtClaims = 15
	// Content type of the complete COSE object (typ, uint / tstr, RFC 9596)
	HeaderParameterTyp = 16
	// Selectively disclosed claims (sd_claims, [+ bstr]). Temporary registration
	// for draft-ietf-spice-sd-cwt.
	HeaderParameterSdClaims = 17
	// Hash of a C509Certificate (c5t, COSE_CertHash)
	HeaderParameterC5t = 22
	// URI pointing to a C509 certificate (c5u, uri)
	HeaderParameterC5u = 23
	// An unordered bag of C509 certificates (c5b, COSE_C509)
	HeaderParameterC5b = 24
	// An ordered chain of C509 certificates (c5c, COSE_C509)
	HeaderParameterC5c = 25
	// An unordered bag of X.509 certificates
	//
	// Associated value of type COSE_X509
	HeaderParameterX5Bag = 32
	// An ordered chain of X.509 certificates
	//
	// Associated value of type COSE_X509
	HeaderParameterX5Chain = 33
	// Hash of an X.509 certificate
	//
	// Associated value of type COSE_CertHash
	HeaderParameterX5T = 34
	// URI pointing to an X.509 certificate
	//
	// Associated value of type uri
	HeaderParameterX5U = 35
	// Hash algorithm used for redacting disclosures (sd_alg, int). Temporary
	// registration for draft-ietf-spice-sd-cwt.
	HeaderParameterSdAlg = 170
	// AEAD-encrypted selectively disclosed claims (sd_aead_encrypted_claims).
	// Temporary registration for draft-ietf-spice-sd-cwt.
	HeaderParameterSdAeadEncryptedClaims = 171
	// AEAD algorithm used for encrypting disclosures (sd_aead, uint). Temporary
	// registration for draft-ietf-spice-sd-cwt.
	HeaderParameterSdAead = 172
	// Challenge Nonce
	//
	// Associated value of type bstr
	HeaderParameterCuphNonce = 256
	// Public Key
	//
	// Associated value of type array
	HeaderParameterCuphOwnerPubKey = 257
	// Hash algorithm used to produce a Hash Envelope payload (int, RFC 9995)
	HeaderParameterPayloadHashAlg = 258
	// Content-format number or media-type name of the hashed preimage (uint / tstr, RFC 9995)
	HeaderParameterPreimageContentType = 259
	// String or URI hint for locating the hashed preimage (tstr, RFC 9995)
	HeaderParameterPayloadLocation = 260
	// Array of COSE_CertHash values (x5ts, ETSI CB-AdES)
	HeaderParameterX5Ts = 261
	// Signer commitments and optional qualifiers (srCms, ETSI CB-AdES)
	HeaderParameterSrCms = 262
	// Location where the signature was generated (sigPl, map, ETSI CB-AdES)
	HeaderParameterSigPl = 263
	// Attributes claimed or certified for the signer (srAts, map, ETSI CB-AdES)
	HeaderParameterSrAts = 264
	// Electronic time-stamps over the signed data (adoTst, map, ETSI CB-AdES)
	HeaderParameterAdoTst = 265
	// Signature policy identifier (sigPId, map, ETSI CB-AdES)
	HeaderParameterSigPId = 266
	// References to detached signed data objects (sigD, map, ETSI CB-AdES)
	HeaderParameterSigD = 267
	// Additional CBOR elements placed with the signature (uHeaders, [+ bstr], ETSI CB-AdES)
	HeaderParameterUHeaders = 268
	// RFC 3161 Time-Stamp Token of the COSE target (3161-ttc, RFC 9921)
	HeaderParameter3161Ttc = 269
	// RFC 3161 Time-Stamp Token of the COSE countersignature target (3161-ctt, RFC 9921)
	HeaderParameter3161Ctt = 270
	// SCITT / COSE transparency receipts (RFC 9942)
	HeaderParameterReceipts = 394
	// Verifiable Data Structure algorithm identifier (vds, RFC 9942)
	HeaderParameterVds = 395
	// Verifiable Data Structure proofs (vdp, RFC 9942)
	HeaderParameterVdp = 396
)

// IANA-registered COSE header algorithm parameters.
//
// From IANA registry https://www.iana.org/assignments/cose/cose.xhtml#header-algorithm-parameters.
const (
	// URI for the sender's C509 certificate (c5u-sender, uri)
	HeaderAlgorithmParameterC5uSender = -32
	// Thumbprint for the sender's C509 certificate (c5t-sender, COSE_CertHash)
	HeaderAlgorithmParameterC5tSender = -31
	// Static key C509 certificate chain (c5c-sender, COSE_C509)
	HeaderAlgorithmParameterC5cSender = -30
	// static key X.509 certificate chain
	//
	// Associated value of type COSE_X509
	HeaderAlgorithmParameterX5ChainSender = -29
	// URI for the sender's X.509 certificate
	//
	// Associated value of type uri
	HeaderAlgorithmParameterX5USender = -28
	// Thumbprint for the sender's X.509 certificate
	//
	// Associated value of type COSE_CertHash
	HeaderAlgorithmParameterX5TSender = -27
	// Party V other provided information
	//
	// Associated value of type bstr
	HeaderAlgorithmParameterPartyVOther = -26
	// Party V provided nonce
	//
	// Associated value of type bstr / int
	HeaderAlgorithmParameterPartyVNonce = -25
	// Party V identity information
	//
	// Associated value of type bstr
	HeaderAlgorithmParameterPartyVIdentity = -24
	// Party U other provided information
	//
	// Associated value of type bstr
	HeaderAlgorithmParameterPartyUOther = -23
	// Party U provided nonce
	//
	// Associated value of type bstr / int
	HeaderAlgorithmParameterPartyUNonce = -22
	// Party U identity information
	//
	// Associated value of type bstr
	HeaderAlgorithmParameterPartyUIdentity = -21
	// Random salt
	//
	// Associated value of type bstr
	HeaderAlgorithmParameterSalt = -20
	// Static public key identifier for the sender
	//
	// Associated value of type bstr
	HeaderAlgorithmParameterStaticKeyId = -3
	// Static public key for the sender
	//
	// Associated value of type COSE_Key
	HeaderAlgorithmParameterStaticKey = -2
	// Ephemeral public key for the sender
	//
	// Associated value of type COSE_Key
	HeaderAlgorithmParameterEphemeralKey = -1
)
