# frozen_string_literal: true

module AppAttestation
  # Checks the X-Login-App-Attestation header of one request: that it was made
  # for this request and this session's challenge, and that it was signed by a
  # hardware key that an attested copy of a configured app holds.
  class RequestVerifier
    VERSION = 'v1'
    CHALLENGE_TTL = 5.minutes.freeze
    CLOCK_SKEW = 5.minutes.freeze

    Result = Struct.new(:status, :platform, :enrolled, :error, keyword_init: true) do
      def verified?
        status == :verified
      end

      def to_h
        { success: verified?, platform:, enrolled:, error: }
      end
    end

    # @param [String, nil] header Value of the request header
    # @param [Hash, nil] challenge The challenge issued to this session, with
    #   'value' and 'issued_at' keys
    # @param [Hash, nil] apps The only apps that may make this request, as
    #   'ios_app_ids' and 'android_apps' in the shape of the configuration.
    #   Without it the request may come from any configured Login.gov app.
    def initialize(header:, challenge:, method:, path:, body:, now: Time.zone.now, apps: nil)
      @header = header
      @challenge = challenge
      @method = method
      @path = path
      @body = body
      @now = now
      @apps = apps
    end

    def call
      return Result.new(status: :unverified) if header.blank?

      @payload = parse_header
      verify_client_data
      enrolled = stored_key.nil?
      key = stored_key || enroll_key
      verify_app(key)
      verify_assertion(key)

      Result.new(status: :verified, platform: payload['platform'], enrolled:)
    rescue Error => err
      Result.new(status: :rejected, platform: payload&.dig('platform'), error: err.reason)
    end

    private

    attr_reader :header, :challenge, :method, :path, :body, :now, :payload, :apps

    def parse_header
      version, encoded = header.to_s.split('.', 2)
      raise Error.new(:malformed) if version != VERSION || encoded.blank?

      parsed = JSON.parse(Base64.urlsafe_decode64(encoded))
      raise Error.new(:malformed) if !parsed.is_a?(Hash)
      raise Error.new(:platform) if !AppAttestationKey::PLATFORMS.include?(parsed['platform'])
      raise Error.new(:malformed) if parsed['key_id'].blank? || parsed['assertion'].blank?
      parsed
    rescue JSON::ParserError, ArgumentError
      raise Error.new(:malformed)
    end

    def client_data
      @client_data ||= Base64.urlsafe_decode64(payload['client_data'].to_s)
    rescue ArgumentError
      raise Error.new(:malformed)
    end

    def verify_client_data
      claims = JSON.parse(client_data)
      raise Error.new(:malformed) if !claims.is_a?(Hash)
      raise Error.new(:challenge) if !current_challenge?(claims['challenge'])
      raise Error.new(:request) if claims['method'] != method || claims['path'] != path
      if claims['body_sha256'] != OpenSSL::Digest::SHA256.hexdigest(body.to_s)
        raise Error.new(:request)
      end
      raise Error.new(:expired) if (now.to_i - claims['iat'].to_i).abs > CLOCK_SKEW
    rescue JSON::ParserError
      raise Error.new(:malformed)
    end

    def current_challenge?(value)
      return false if challenge.blank? || value.blank?
      return false if now.to_i - challenge['issued_at'].to_i > CHALLENGE_TTL
      ActiveSupport::SecurityUtils.secure_compare(challenge['value'].to_s, value.to_s)
    end

    def stored_key
      return @stored_key if defined?(@stored_key)
      @stored_key = AppAttestationKey.find_by(
        platform: payload['platform'],
        key_id: payload['key_id'],
      )
    end

    def enroll_key
      raise Error.new(:attestation_missing) if payload['attestation'].blank?

      attested = platform_verifier.verify_attestation(
        attestation: payload['attestation'],
        key_id: payload['key_id'],
        client_data:,
      )
      AppAttestationKey.create!(
        platform: attested.platform,
        key_id: attested.key_id,
        public_key: Base64.strict_encode64(attested.public_key),
        app_id: attested.app_id,
      )
    rescue ActiveRecord::RecordNotUnique
      AppAttestationKey.find_by!(platform: payload['platform'], key_id: payload['key_id'])
    end

    # A key is stored once and found again by its id alone. When a request is
    # for named apps only, a key another app enrolled must not vouch for it.
    def verify_app(key)
      return if apps.nil?

      allowed = ios? ? ios_app_ids : android_apps.map { |app| app['package_name'] }
      raise Error.new(:app_id) if !allowed.include?(key.app_id)
    end

    def ios_app_ids
      apps.nil? ? IdentityConfig.store.native_app_ios_app_ids : Array(apps['ios_app_ids'])
    end

    def android_apps
      apps.nil? ? IdentityConfig.store.native_app_android_apps : Array(apps['android_apps'])
    end

    def verify_assertion(key)
      if ios?
        sign_count = platform_verifier.verify_assertion(
          assertion: payload['assertion'],
          client_data:,
          public_key: key.public_key_der,
          app_id: key.app_id,
          stored_counter: key.sign_count,
        )
        key.update!(sign_count:, last_verified_at: now)
      else
        platform_verifier.verify_assertion(
          assertion: payload['assertion'],
          client_data:,
          public_key: key.public_key_der,
        )
        key.update!(last_verified_at: now)
      end
    end

    def platform_verifier
      @platform_verifier ||= ios? ? apple_verifier : android_verifier
    end

    def ios?
      payload['platform'] == AppleVerifier::PLATFORM
    end

    def apple_verifier
      AppleVerifier.new(
        app_ids: ios_app_ids,
        allow_development: IdentityConfig.store.native_app_attestation_allow_development,
        time: now,
      )
    end

    def android_verifier
      AndroidVerifier.new(
        apps: android_apps,
        root_certificates: android_root_certificates,
        time: now,
      )
    end

    def android_root_certificates
      IdentityConfig.store.native_app_attestation_android_root_certificates.map do |pem|
        OpenSSL::X509::Certificate.new(pem)
      end
    end
  end
end
