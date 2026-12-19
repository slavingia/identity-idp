# frozen_string_literal: true

module SealedFacts
  # Signs seals that an agency's app made on a person's own phone.
  #
  # A seal is a Pedersen commitment on P-256. It hides a figure, and it cannot
  # be opened to a different one. This class is given seals and never the
  # figure, and nothing it is given could reveal the figure. What it vouches
  # for is who asked: a verified person, through an app that is listed for the
  # fact. docs/sealed-facts.md describes the contract.
  class Signer
    class InvalidRequest < StandardError; end

    ALGORITHM = 'ES256'
    TYPE = 'sealed-fact+jwt'
    CURVE = 'prime256v1'
    # Each fact and the statuses it may be signed with. Every fact is a whole
    # number to this class's callers: an amount, a percentage, or 1 for yes.
    FACTS = {
      'agi' => %w[single joint],
      'ssa_earnings' => %w[current],
      'va_rating' => %w[current],
      'medicare_b' => %w[current],
      'medicaid_ut' => %w[current],
    }.freeze
    SEAL_PATTERN = /\A[A-Za-z0-9_-]{44}\z/
    SEAL_BYTES = 33
    COMPRESSED_PREFIXES = [2, 3].freeze
    YEARS_BACK = 7
    SECONDS_PER_DAY = 86_400

    # @param [OpenSSL::PKey::EC] private_key A P-256 key kept for seals alone
    # @param [String] issuer What a checker will expect in `iss`
    def initialize(private_key:, issuer:, lifetime_days:, max_seals:, now: Time.zone.now)
      @private_key = private_key
      @issuer = issuer
      @lifetime_days = lifetime_days
      @max_seals = max_seals
      @now = now
    end

    # @param [String] fact
    # @param [Integer] year The tax or earnings year, or the current year
    # @param [String] status One of the statuses FACTS lists for the fact
    # @param [Array<String>] seals Compressed P-256 points, base64url without padding
    # @return [Hash] `tokens`, one compact JWS for each seal in the order given, and `expires_at`
    # @raise [InvalidRequest]
    def sign(fact:, year:, status:, seals:)
      validate(fact:, year:, status:, seals:)

      tokens = seals.map do |seal|
        claims = { iss: issuer, fact:, year:, status:, seal:, iat: issued_at, exp: expires_at }
        input = "#{encoded_header}.#{encode(JSON.generate(claims))}"
        "#{input}.#{encode(signature(input))}"
      end

      { tokens:, expires_at: }
    end

    # @return [Hash] The public key a checker verifies a seal's signature with
    def jwk
      point = private_key.public_key.to_octet_string(:uncompressed)
      {
        kty: 'EC',
        crv: 'P-256',
        x: encode(point.byteslice(1, 32)),
        y: encode(point.byteslice(33, 32)),
        kid: key_id,
        use: 'sig',
        alg: ALGORITHM,
      }
    end

    # Short enough for the code a wallet shows, and fixed by the key alone.
    def key_id
      @key_id ||= encode(OpenSSL::Digest::SHA256.digest(private_key.public_to_der).byteslice(0, 15))
    end

    private

    attr_reader :private_key, :issuer, :lifetime_days, :max_seals, :now

    def validate(fact:, year:, status:, seals:)
      raise InvalidRequest, 'fact' if !fact.is_a?(String) || !FACTS.key?(fact)
      raise InvalidRequest, 'year' if !year.is_a?(Integer) || !year.between?(
        now.utc.year - YEARS_BACK, now.utc.year
      )
      raise InvalidRequest, 'status' if !FACTS.fetch(fact).include?(status)
      raise InvalidRequest, 'seals' if !seals.is_a?(Array) || seals.empty? || seals.size > max_seals
      raise InvalidRequest, 'seals' if seals.uniq.size != seals.size || !seals.all? { |s| seal?(s) }
    end

    # A seal dated to the second would tell two people's seals apart, and two
    # of one person's. Every seal signed on one day carries the same date.
    def issued_at
      now.to_i - (now.to_i % SECONDS_PER_DAY)
    end

    def expires_at
      issued_at + (lifetime_days * SECONDS_PER_DAY)
    end

    def seal?(value)
      return false if !value.is_a?(String) || !SEAL_PATTERN.match?(value)

      bytes = Base64.urlsafe_decode64(value)
      return false if encode(bytes) != value || bytes.bytesize != SEAL_BYTES
      return false if !COMPRESSED_PREFIXES.include?(bytes.getbyte(0))

      point = OpenSSL::PKey::EC::Point.new(group, OpenSSL::BN.new(bytes, 2))
      point.on_curve? && !point.infinity?
    rescue ArgumentError, OpenSSL::PKey::EC::Point::Error, OpenSSL::BNError
      false
    end

    def group
      @group ||= OpenSSL::PKey::EC::Group.new(CURVE)
    end

    def encoded_header
      @encoded_header ||= encode(JSON.generate(alg: ALGORITHM, typ: TYPE, kid: key_id))
    end

    # ES256 as a JWS wants it: r and s, 32 bytes each, and not the DER OpenSSL returns.
    def signature(input)
      der = private_key.sign(OpenSSL::Digest.new('SHA256'), input)
      OpenSSL::ASN1.decode(der).value.map do |number|
        number.value.to_s(2).rjust(32, "\x00".b)
      end.join
    end

    def encode(bytes)
      Base64.urlsafe_encode64(bytes, padding: false)
    end
  end
end
