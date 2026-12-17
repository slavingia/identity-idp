# frozen_string_literal: true

module PassportChip
  # The document security object of an electronic passport (EF.SOD, ICAO Doc
  # 9303 part 10): a CMS SignedData made by the issuing country's document
  # signer over the hashes of the data groups on the chip.
  #
  # Ruby's OpenSSL binding exposes PKCS#7 but not CMS, and its PKCS#7 verify
  # handles neither RSASSA-PSS nor signers identified by key identifier, so the
  # structure is read with OpenSSL::ASN1 and each signature is verified directly.
  class SecurityObject
    WRAPPER_TAG = 0x77
    SIGNED_DATA_OID = '1.2.840.113549.1.7.2'
    LDS_SECURITY_OBJECT_OIDS = ['2.23.136.1.1.1', '1.2.528.1.1006.1.20.1'].freeze
    CONTENT_TYPE_OID = '1.2.840.113549.1.9.3'
    MESSAGE_DIGEST_OID = '1.2.840.113549.1.9.4'
    RSA_PSS_OID = '1.2.840.113549.1.1.10'
    DIGESTS = {
      '1.3.14.3.2.26' => 'SHA1',
      '2.16.840.1.101.3.4.2.4' => 'SHA224',
      '2.16.840.1.101.3.4.2.1' => 'SHA256',
      '2.16.840.1.101.3.4.2.2' => 'SHA384',
      '2.16.840.1.101.3.4.2.3' => 'SHA512',
    }.freeze
    SIGNATURE_DIGESTS = {
      '1.2.840.113549.1.1.5' => 'SHA1',
      '1.2.840.113549.1.1.14' => 'SHA224',
      '1.2.840.113549.1.1.11' => 'SHA256',
      '1.2.840.113549.1.1.12' => 'SHA384',
      '1.2.840.113549.1.1.13' => 'SHA512',
      '1.2.840.10045.4.1' => 'SHA1',
      '1.2.840.10045.4.3.1' => 'SHA224',
      '1.2.840.10045.4.3.2' => 'SHA256',
      '1.2.840.10045.4.3.3' => 'SHA384',
      '1.2.840.10045.4.3.4' => 'SHA512',
    }.freeze
    DIGEST_SELECTED_BY_SIGNER = ['1.2.840.113549.1.1.1', '1.2.840.10045.2.1'].freeze
    MAX_BYTES = 32 * 1024
    MAX_CERTIFICATES = 8

    attr_reader :document_signer_certificate, :signature_scheme

    def initialize(encoded)
      raise Error.new(:malformed) if encoded.to_s.bytesize > max_bytes

      signed_data = unwrap(encoded.to_s)
      _version, _digest_algorithms, content_info, *rest = signed_data.value
      @content_type = content_info.value[0].oid
      raise Error.new(:malformed) if !content_types.include?(@content_type)

      @content = octets(content_info.value[1].value.first)
      certificates = rest.find { |node| node.tag_class == :CONTEXT_SPECIFIC && node.tag == 0 }
      signer_infos = rest.last.value
      raise Error.new(:malformed) if signer_infos.size != 1
      raise Error.new(:malformed) if certificates.value.size > max_certificates
      @signer_info = signer_infos.first
      @document_signer_certificate = signer_among(
        certificates.value.map { |node| OpenSSL::X509::Certificate.new(node.to_der) },
      )
      raise Error.new(:malformed) if @document_signer_certificate.nil?
      parse_content
    rescue OpenSSL::OpenSSLError, NoMethodError, TypeError, ArgumentError, SystemStackError
      raise Error.new(:malformed)
    end

    # @param [Hash{Integer=>String}] data_groups Data group contents by number
    def verify_data_groups(data_groups)
      data_groups.each do |number, contents|
        expected = @data_group_hashes[number]
        actual = OpenSSL::Digest.digest(@hash_algorithm, contents)
        if expected.nil? || !ActiveSupport::SecurityUtils.secure_compare(expected, actual)
          raise Error.new(:data_group_hash)
        end
      end
    end

    def verify_signature
      _version, _signer_id, digest_algorithm, *rest = @signer_info.value
      digest = DIGESTS.fetch(digest_algorithm.value.first.oid) { raise Error.new(:unsupported) }
      signed_attributes = rest.find { |n| n.tag_class == :CONTEXT_SPECIFIC && n.tag == 0 }
      signature_algorithm, signature = rest.last(2)
      signed = signed_attributes ? verify_signed_attributes(signed_attributes, digest) : @content
      key = PublicKey.from_certificate(document_signer_certificate)

      valid = verify_with(key, signature_algorithm, digest, signature.value, signed)
      raise Error.new(:signature) if !valid
    rescue OpenSSL::OpenSSLError, NoMethodError, TypeError, ArgumentError
      raise Error.new(:signature)
    end

    def data_group_numbers
      @data_group_hashes.keys
    end

    private

    def content_types
      LDS_SECURITY_OBJECT_OIDS
    end

    def max_bytes
      MAX_BYTES
    end

    def max_certificates
      MAX_CERTIFICATES
    end

    # The certificate the signer information names, by issuer and serial
    # number or by key identifier.
    def signer_among(certificates)
      signer_id = @signer_info.value[1]
      certificates.find do |certificate|
        if signer_id.is_a?(OpenSSL::ASN1::Sequence)
          certificate.issuer.to_der == signer_id.value[0].to_der &&
            certificate.serial == signer_id.value[1].value
        else
          certificate.subject_key_identifier == signer_id.value
        end
      end
    end

    # The contents of an octet string, which a long one may carry in parts.
    def octets(node)
      node.value.is_a?(Array) ? node.value.map { |part| octets(part) }.join : node.value
    end

    def unwrap(encoded)
      bytes = encoded.b
      node = OpenSSL::ASN1.decode(bytes)
      if bytes.getbyte(0) == WRAPPER_TAG
        node = node.value.is_a?(Array) ? node.value.first : OpenSSL::ASN1.decode(node.value)
      end
      raise Error.new(:malformed) if node.value[0].oid != SIGNED_DATA_OID
      node.value[1].value.first
    end

    def parse_content
      _version, hash_algorithm, hashes = OpenSSL::ASN1.decode(@content).value
      @hash_algorithm = DIGESTS.fetch(hash_algorithm.value.first.oid) do
        raise Error.new(:unsupported)
      end
      @data_group_hashes = hashes.value.to_h do |entry|
        [entry.value[0].value.to_i, entry.value[1].value]
      end
      raise Error.new(:malformed) if @data_group_hashes.size != hashes.value.size
    end

    def verify_signed_attributes(signed_attributes, digest)
      attributes = signed_attributes.value.to_h do |attribute|
        [attribute.value[0].oid, attribute.value[1].value.first]
      end
      message_digest = attributes[MESSAGE_DIGEST_OID]&.value.to_s
      expected = OpenSSL::Digest.digest(digest, @content)
      if !ActiveSupport::SecurityUtils.secure_compare(message_digest, expected)
        raise Error.new(:signature)
      end
      raise Error.new(:signature) if attributes[CONTENT_TYPE_OID]&.oid != @content_type

      der = signed_attributes.to_der.b
      der.setbyte(0, 0x31)
      der
    end

    def verify_with(key, signature_algorithm, digest, signature, signed)
      oid = signature_algorithm.value.first.oid
      family = key.is_a?(OpenSSL::PKey::EC) ? 'ecdsa' : 'rsa'
      if oid == RSA_PSS_OID
        verify_pss(key, signature_algorithm.value[1], signature, signed)
      elsif DIGEST_SELECTED_BY_SIGNER.include?(oid)
        @signature_scheme = "#{family}_#{digest.downcase}"
        key.verify(digest, signature, signed)
      else
        signature_digest = SIGNATURE_DIGESTS.fetch(oid) { raise Error.new(:unsupported) }
        @signature_scheme = "#{family}_#{signature_digest.downcase}"
        key.verify(signature_digest, signature, signed)
      end
    end

    def verify_pss(key, parameters, signature, signed)
      hash = 'SHA1'
      mgf1_hash = 'SHA1'
      salt_length = 20
      Array(parameters&.value).each do |parameter|
        inner = parameter.value.first
        case parameter.tag
        when 0 then hash = DIGESTS.fetch(inner.value.first.oid)
        when 1 then mgf1_hash = DIGESTS.fetch(inner.value[1].value.first.oid)
        when 2 then salt_length = inner.value.to_i
        end
      end

      @signature_scheme = "rsa_pss_#{hash.downcase}"
      key.verify_pss(hash, signature, signed, salt_length:, mgf1_hash:)
    rescue KeyError
      raise Error.new(:unsupported)
    end
  end
end
