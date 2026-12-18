# frozen_string_literal: true

module DigitalId
  # The parts of COSE (RFC 9052) an mdoc uses: a signature by one signer over a
  # payload that is either carried or supplied by the verifier, and elliptic
  # curve public keys.
  module Cose
    ALGORITHMS = {
      -7 => ['SHA256', 32],
      -35 => ['SHA384', 48],
      -36 => ['SHA512', 66],
    }.freeze
    CURVES = { 1 => ['prime256v1', 32], 2 => ['secp384r1', 48], 3 => ['secp521r1', 66] }.freeze
    X5CHAIN = 33

    module_function

    # @param [Array] sign1 A decoded COSE_Sign1: protected, unprotected, payload, signature
    # @param [OpenSSL::PKey::EC] key
    # @param [String, nil] payload The payload, when the structure does not carry it
    def verify_sign1(sign1, key, payload: nil)
      return false if !sign1.is_a?(Array) || sign1.size != 4
      protected_bytes, _unprotected, carried, signature = sign1
      payload ||= carried
      return false if !protected_bytes.is_a?(String) || !payload.is_a?(String)

      digest, size = ALGORITHMS[algorithm(sign1)]
      return false if digest.nil? || signature.to_s.bytesize != size * 2
      to_sign = CBOR.encode(['Signature1', protected_bytes.b, ''.b, payload.b])
      key.verify(digest, Jose.der_signature(signature.b), to_sign)
    rescue OpenSSL::OpenSSLError
      false
    end

    def sign1(key, payload:, algorithm: -7, unprotected: {}, detached: false)
      protected_bytes = CBOR.encode({ 1 => algorithm })
      digest, size = ALGORITHMS.fetch(algorithm)
      to_sign = CBOR.encode(['Signature1', protected_bytes, ''.b, payload.b])
      signature = Jose.raw_signature(key.sign(digest, to_sign), size)
      [protected_bytes, unprotected, detached ? nil : payload.b, signature]
    end

    def algorithm(sign1)
      header = sign1[0].empty? ? {} : CBOR.decode(sign1[0])
      header.is_a?(Hash) ? header[1] : nil
    end

    # @return [Array<OpenSSL::X509::Certificate>] The certificates in the x5chain header
    def certificates(sign1)
      protected_header = sign1[0].to_s.empty? ? {} : CBOR.decode(sign1[0])
      chain = sign1[1].to_h[X5CHAIN] || protected_header.to_h[X5CHAIN]
      Array(chain).map { |der| OpenSSL::X509::Certificate.new(der) }
    rescue OpenSSL::OpenSSLError
      []
    end

    # @param [Hash] cose_key A decoded COSE_Key
    # @return [OpenSSL::PKey::EC]
    def public_key(cose_key)
      curve, size = CURVES[cose_key.to_h[-1]]
      x = cose_key.to_h[-2]
      y = cose_key.to_h[-3]
      valid = cose_key.to_h[1] == 2 && curve && [x, y].all? do |part|
        part.is_a?(String) && part.bytesize == size
      end
      raise Error.new(:device_key) if !valid

      point = "\x04".b + x.b + y.b
      OpenSSL::PKey::EC.new(
        OpenSSL::ASN1::Sequence.new(
          [
            OpenSSL::ASN1::Sequence.new(
              [OpenSSL::ASN1::ObjectId.new('id-ecPublicKey'), OpenSSL::ASN1::ObjectId.new(curve)],
            ),
            OpenSSL::ASN1::BitString.new(point),
          ],
        ).to_der,
      )
    rescue OpenSSL::OpenSSLError
      raise Error.new(:device_key)
    end

    def key(key)
      point = key.public_key.to_octet_string(:uncompressed)
      size = (point.bytesize - 1) / 2
      curve = CURVES.find { |_id, (name, _size)| name == key.group.curve_name }&.first
      { 1 => 2, -1 => curve, -2 => point.byteslice(1, size), -3 => point.byteslice(1 + size, size) }
    end
  end
end
