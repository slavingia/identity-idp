# frozen_string_literal: true

module Api
  module SealedFacts
    # Signs seals an agency's app made on a person's phone.
    #
    # The request holds the name of a fact, a tax year, a return type and the
    # seals. It never holds the figure that is sealed, and a request with any
    # other field is refused, so an app that sent the figure by mistake finds
    # out at once. Nothing here stores or logs a seal.
    class SealsController < ApplicationController
      include SealedFactsApiConcern

      FIELDS = %w[fact seals status year].freeze

      before_action :require_fact_listed_for_sealer
      before_action :require_verified_identity
      before_action :require_attested_app
      before_action :require_room_in_rate_limit

      def create
        signed = ::SealedFacts::SigningKey.signer.sign(
          fact: seal_request['fact'],
          year: seal_request['year'],
          status: seal_request['status'],
          seals: seal_request['seals'],
        )
        rate_limiter.increment!
        track(success: true, count: signed[:tokens].size)

        render json: signed
      rescue ::SealedFacts::Signer::InvalidRequest
        refuse(:seal_invalid, :unprocessable_entity)
      end

      private

      def require_fact_listed_for_sealer
        return refuse(:seal_invalid, :unprocessable_entity) if seal_request.keys.sort != FIELDS
        return if Array(sealer['facts']).include?(seal_request['fact'])
        refuse(:fact_not_allowed, :forbidden)
      end

      # The person verified their identity, and this session with the app was
      # started as a verified one. A seal says nothing about a person, so this
      # is the only place that connection is ever checked.
      def require_verified_identity
        return if current_identity.ial == Idp::Constants::IAL2 &&
                  current_identity.user&.active_profile.present?
        refuse(:identity_not_verified, :forbidden)
      end

      def require_attested_app
        return if !IdentityConfig.store.sealed_facts_require_app_attestation

        result = ::SealedFacts::AppCheck.new(
          header: request.headers[AppAttestationConcern::REQUEST_HEADER],
          access_token:,
          apps: sealer,
          method: request.request_method,
          path: request.path,
          body: request.raw_post,
        ).call
        response.set_header(AppAttestationConcern::RESULT_HEADER, result.status.to_s)
        analytics.app_attestation_verified(**result.to_h)

        refuse(:app_not_attested, :forbidden) if !result.verified?
      end

      def require_room_in_rate_limit
        return if !rate_limiter.limited?

        expires_at = rate_limiter.expires_at
        wait = expires_at ? (expires_at - Time.zone.now).ceil : 1
        response.set_header('Retry-After', [wait, 1].max.to_s)
        refuse(:rate_limited, :too_many_requests)
      end

      def rate_limiter
        @rate_limiter ||= RateLimiter.new(
          rate_limit_type: :sealed_facts,
          user: current_identity.user,
        )
      end

      # Read from the body as it was sent, so a field that does not belong is
      # seen and a number is never taken for a string.
      def seal_request
        return @seal_request if defined?(@seal_request)
        parsed = JSON.parse(request.raw_post)
        @seal_request = parsed.is_a?(Hash) ? parsed : {}
      rescue JSON::ParserError
        @seal_request = {}
      end

      def refuse(error, status)
        track(success: false, error:)
        render_refusal(error, status)
      end

      def track(success:, error: nil, count: nil)
        analytics.sealed_facts_seals_signed(
          success:,
          client_id: current_identity.service_provider,
          fact: seal_request['fact'].is_a?(String) ? seal_request['fact'] : nil,
          year: seal_request['year'].is_a?(Integer) ? seal_request['year'] : nil,
          count:,
          error:,
        )
      end
    end
  end
end
