# frozen_string_literal: true

module Idv
  # What every endpoint the native app calls during a passport chip read
  # checks before anything else: that the path is switched on, that the app is
  # new enough, and that the capture session belongs to the client asking.
  module PassportChipApiConcern
    extend ActiveSupport::Concern

    CLAIM_SESSION_KEY = :passport_chip_claims
    MAX_CLAIMS_HELD = 8
    VERSION_HEADER = 'X-Login-App-Version'
    VERSION_FORMAT = /\A\d{1,5}(\.\d{1,5}){0,3}\z/

    private

    def passport_chip_api_available?
      FeatureManagement.passport_chip_in_app_enabled?
    end

    # Whether a request for a nonce may claim a capture session nobody has
    # claimed. Only the chip read, which comes first, does.
    def passport_chip_claim_allowed?
      request.get?
    end

    # The switch the app can act on: with the feature off the endpoints say so
    # instead of looking like a wrong address.
    def confirm_available
      return if passport_chip_api_available?
      render json: { error: 'unavailable' }, status: :service_unavailable
    end

    def confirm_app_version
      minimum = minimum_app_version
      return if minimum.nil?
      return if app_version && Gem::Version.new(app_version) >= Gem::Version.new(minimum)
      render json: {
        error: 'upgrade_required',
        minimum_version: minimum,
        store_url: IdentityConfig.store.passport_chip_app_store_url.presence,
      }.compact, status: :upgrade_required
    end

    def minimum_app_version
      IdentityConfig.store.passport_chip_minimum_app_version.presence
    end

    def app_version
      value = request.headers[VERSION_HEADER].to_s
      value if value.match?(VERSION_FORMAT)
    end

    # The first client to ask for a nonce for a capture session claims it, so
    # a link that was forwarded or opened a second time cannot be used by
    # another client. The claim is kept beside the rate limits, and the
    # client's session names the token for each capture session it claimed,
    # so that a client with more than one keeps them all.
    def confirm_claim
      uuid = document_capture_session.uuid
      held = session[CLAIM_SESSION_KEY]
      held = {} if !held.is_a?(Hash)
      token = held[uuid]
      if token.nil? && passport_chip_claim_allowed?
        token = SecureRandom.hex(16)
        if claim(uuid, token)
          session[CLAIM_SESSION_KEY] = held.to_a.last(MAX_CLAIMS_HELD - 1).to_h.merge(uuid => token)
          return
        end
      end
      return if token && ActiveSupport::SecurityUtils.secure_compare(claimed_by(uuid).to_s, token)
      analytics.idv_passport_chip_read_refused_claimed
      render json: { error: 'claimed' }, status: :conflict
    end

    def claim(uuid, token)
      seconds = IdentityConfig.store.doc_capture_request_valid_for_minutes.minutes.to_i
      REDIS_THROTTLE_POOL.with do |client|
        client.set(claim_key(uuid), token, nx: true, ex: seconds)
      end
    end

    def claimed_by(uuid)
      REDIS_THROTTLE_POOL.with { |client| client.get(claim_key(uuid)) }
    end

    def claim_key(uuid)
      "passport_chip_claim:#{uuid}"
    end
  end
end
