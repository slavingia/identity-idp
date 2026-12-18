# frozen_string_literal: true

module SealedFacts
  # A challenge for app attestation, for an app that calls with an access
  # token and so has no session to keep one in. Nothing is stored. The
  # challenge carries the time it was issued and a MAC over that time and the
  # access token it was issued to, so it cannot be made up, moved to another
  # token or used after AppAttestation::RequestVerifier::CHALLENGE_TTL.
  class Challenge
    SALT = 'sealed facts app attestation challenge'
    FORMAT = /\A(\d{1,12})\.([A-Za-z0-9_-]{43})\z/

    def self.issue(access_token:, now: Time.zone.now)
      issued_at = now.to_i
      "#{issued_at}.#{mac(issued_at, access_token)}"
    end

    # @return [Hash, nil] The challenge in the shape AppAttestation::RequestVerifier
    #   takes, or nil if this server did not issue it to this access token.
    #   The verifier decides whether it is still current.
    def self.read(value, access_token:)
      match = FORMAT.match(value.to_s)
      return if match.nil? || access_token.blank?

      issued_at = match[1].to_i
      return if !ActiveSupport::SecurityUtils.secure_compare(mac(issued_at, access_token), match[2])

      { 'value' => value, 'issued_at' => issued_at }
    end

    def self.mac(issued_at, access_token)
      key = Rails.application.key_generator.generate_key(SALT, 32)
      message = "#{issued_at}.#{OpenSSL::Digest::SHA256.hexdigest(access_token.to_s)}"
      Base64.urlsafe_encode64(OpenSSL::HMAC.digest('SHA256', key, message), padding: false)
    end
    private_class_method :mac
  end
end
