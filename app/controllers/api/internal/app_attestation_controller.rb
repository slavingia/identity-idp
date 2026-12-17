# frozen_string_literal: true

module Api
  module Internal
    class AppAttestationController < ApplicationController
      include CsrfTokenConcern
      include RenderConditionConcern

      prepend_before_action :skip_session_expiration

      check_or_render_not_found -> { IdentityConfig.store.native_app_attestation_enabled }

      after_action :add_csrf_token_header_to_response

      respond_to :json

      def challenge
        value = SecureRandom.urlsafe_base64(32)
        session[AppAttestationConcern::CHALLENGE_SESSION_KEY] = {
          'value' => value,
          'issued_at' => Time.zone.now.to_i,
        }

        render json: {
          challenge: value,
          expires_in: AppAttestation::RequestVerifier::CHALLENGE_TTL.to_i,
        }
      end
    end
  end
end
