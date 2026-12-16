# frozen_string_literal: true

module PassportChip
  # Active Authentication (ICAO Doc 9303 part 11, section 6.1). The chip holds
  # a private key it never gives up and publishes the public half in data group
  # 15, which the issuing country signed. It signs eight bytes the reader
  # sends. Here those bytes are derived from the nonce this server issued, so
  # the signature shows that the chip itself answered this request, and a copy
  # of the chip's files could not have.
  class ActiveAuthentication
    CHALLENGE_PREFIX = 'login-passport-chip-active-authentication-v1:'
    CHALLENGE_LENGTH = 8
    KEY_DATA_GROUP = 15
    SECURITY_INFOS_DATA_GROUP = 14
    ACTIVE_AUTHENTICATION_INFO_OID = '2.23.136.1.1.5'
    ECDSA_PLAIN_DIGESTS = {
      '0.4.0.127.0.7.1.1.4.1.1' => 'SHA1',
      '0.4.0.127.0.7.1.1.4.1.2' => 'SHA224',
      '0.4.0.127.0.7.1.1.4.1.3' => 'SHA256',
      '0.4.0.127.0.7.1.1.4.1.4' => 'SHA384',
      '0.4.0.127.0.7.1.1.4.1.5' => 'SHA512',
    }.freeze
    DIGESTS_BY_ORDER_BITS = [
      [160, 'SHA1'], [224, 'SHA224'], [256, 'SHA256'], [384, 'SHA384'], [10_000, 'SHA512']
    ].freeze
    TRAILER_DIGESTS = {
      0x33 => 'SHA1', 0x34 => 'SHA256', 0x35 => 'SHA512', 0x36 => 'SHA384', 0x38 => 'SHA224'
    }.freeze

    def self.challenge(nonce)
      OpenSSL::Digest::SHA256.digest(CHALLENGE_PREFIX + nonce.to_s)[0, CHALLENGE_LENGTH]
    end

    # @param [Hash{Integer=>String}] data_groups Data groups whose hashes were already checked
    # @param [String] nonce The nonce the server issued for this read
    # @param [String, nil] signature The chip's answer to INTERNAL AUTHENTICATE
    def initialize(data_groups:, nonce:, signature:)
      @data_groups = data_groups
      @challenge = self.class.challenge(nonce)
      @signature = signature.to_s.b
    end

    def required?
      data_groups[KEY_DATA_GROUP].present?
    end

    def valid?
      return false if signature.empty?
      key = public_key
      case key
      when OpenSSL::PKey::EC then valid_ecdsa?(key)
      when OpenSSL::PKey::RSA then valid_rsa?(key)
      else false
      end
    rescue Error, OpenSSL::OpenSSLError, ArgumentError, NoMethodError, TypeError
      false
    end

    private

    attr_reader :data_groups, :challenge, :signature

    def public_key
      PublicKey.from_spki(OpenSSL::ASN1.decode(data_groups[KEY_DATA_GROUP]).value.first.to_der)
    end

    # A plain signature is r followed by s, each as long as the curve's order
    # (BSI TR-03111).
    def valid_ecdsa?(key)
      half = signature.bytesize / 2
      return false if half.zero? || signature.bytesize.odd?
      encoded = OpenSSL::ASN1::Sequence.new(
        [signature[0, half], signature[half, half]].map do |part|
          OpenSSL::ASN1::Integer.new(OpenSSL::BN.new(part, 2))
        end,
      ).to_der
      ecdsa_digests(key).any? do |name|
        key.dsa_verify_asn1(OpenSSL::Digest.digest(name, challenge), encoded)
      end
    end

    def ecdsa_digests(key)
      return [declared_ecdsa_digest] if declared_ecdsa_digest
      fits = DIGESTS_BY_ORDER_BITS.find { |bits, _name| key.group.order.num_bits <= bits }.last
      [fits] + (ECDSA_PLAIN_DIGESTS.values - [fits])
    end

    def declared_ecdsa_digest
      return @declared_ecdsa_digest if defined?(@declared_ecdsa_digest)
      @declared_ecdsa_digest = begin
        infos = OpenSSL::ASN1.decode(data_groups[SECURITY_INFOS_DATA_GROUP].to_s).value.first
        info = infos.value.find { |one| one.value.first.oid == ACTIVE_AUTHENTICATION_INFO_OID }
        info && ECDSA_PLAIN_DIGESTS[info.value[2].oid]
      rescue OpenSSL::OpenSSLError, NoMethodError, TypeError
        nil
      end
    end

    # ISO/IEC 9796-2 digital signature scheme 1 with partial message recovery.
    # The standard lets the signer send the smaller of the result and the
    # modulus less the result, so both are tried.
    def valid_rsa?(key)
      value = OpenSSL::BN.new(signature, 2)
      return false if value >= key.n
      opened = value.mod_exp(key.e, key.n)
      size = (key.n.num_bits + 7) / 8
      [opened, key.n - opened].any? do |candidate|
        recovered?(candidate.to_s(2).rjust(size, "\x00".b))
      end
    end

    # Header 6A, the chip's own random part M1, the hash of M1 followed by the
    # challenge, and a trailer naming the hash.
    def recovered?(representative)
      bytes = representative.bytes
      trailer, name = trailer_of(bytes)
      return false if name.nil? || bytes.first != 0x6A
      length = OpenSSL::Digest.new(name).digest_length
      m1 = representative[1...(-trailer - length)]
      digest = representative[(-trailer - length)...-trailer]
      return false if m1.nil? || digest.nil?
      ActiveSupport::SecurityUtils.secure_compare(
        OpenSSL::Digest.digest(name, m1 + challenge), digest,
      )
    end

    def trailer_of(bytes)
      if bytes.last == 0xBC
        [1, 'SHA1']
      elsif bytes.last == 0xCC
        [2, TRAILER_DIGESTS[bytes[-2]]]
      end
    end
  end
end
