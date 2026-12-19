# frozen_string_literal: true

module SealedFacts
  # Whether a request to sign seals came from an attested copy of an app that
  # is listed for the calling service provider.
  #
  # This is the check the signature on a seal rests on. Login.gov never sees
  # the figure in a seal, so it cannot tell a true seal from a false one. What
  # it can know is that the request came from the agency's own unmodified app
  # on a real device, and that app is what reads the figure and seals it.
  class AppCheck
    # @param [String, nil] header Value of the X-Login-App-Attestation header
    # @param [String] access_token The token the request was authorized with
    # @param [Hash] apps The sealer's `ios_app_ids` and `android_apps`
    def initialize(header:, access_token:, apps:, method:, path:, body:, now: Time.zone.now)
      @header = header
      @access_token = access_token
      @apps = apps
      @method = method
      @path = path
      @body = body
      @now = now
    end

    # @return [AppAttestation::RequestVerifier::Result]
    def call
      AppAttestation::RequestVerifier.new(
        header:,
        challenge: Challenge.read(claimed_challenge, access_token:),
        method:,
        path:,
        body:,
        now:,
        apps: {
          'ios_app_ids' => Array(apps['ios_app_ids']),
          'android_apps' => Array(apps['android_apps']),
        },
      ).call
    end

    private

    attr_reader :header, :access_token, :apps, :method, :path, :body, :now

    # The app repeats the challenge it was given inside what it signs. The
    # verifier compares the two, so reading it here proves nothing by itself.
    def claimed_challenge
      _version, encoded = header.to_s.split('.', 2)
      payload = JSON.parse(Base64.urlsafe_decode64(encoded.to_s))
      JSON.parse(Base64.urlsafe_decode64(payload['client_data'].to_s))['challenge']
    rescue JSON::ParserError, ArgumentError, TypeError, NoMethodError
      nil
    end
  end
end
