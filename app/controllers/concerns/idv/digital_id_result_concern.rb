# frozen_string_literal: true

module Idv
  # Verifies a wallet's answer for a document capture session and stores the
  # outcome on it, whether a browser or the native app asked the wallet.
  module DigitalIdResultConcern
    extend ActiveSupport::Concern

    VENDOR = 'DigitalId'

    # @return [String, nil] Why the presentation was refused, as the code the client is given
    def verify_and_store_digital_id(wallet_request:, origins:, format:, response:, source:)
      result = nil
      failure = :request if wallet_request.nil?
      failure ||= begin
        result = DigitalId::Presentation.new(request: wallet_request, origins:)
          .verify(format:, response:)
        result.error
      end
      data = DigitalId::ProofingData.new(result) if failure.nil?
      failure ||= data.error

      digital_id_rate_limiter.increment!
      store_digital_id_result(data, failure, format:, result:)
      analytics.idv_digital_id_submitted(
        success: failure.nil?,
        error: failure,
        source:,
        format: format.to_s.presence,
        doc_type: result&.doc_type,
        issuer: result&.issuer,
        attested: source == 'app' ? app_attested? : nil,
        satisfies_facial_match: failure.nil? &&
          IdentityConfig.store.digital_id_satisfies_facial_match,
        submit_attempts: digital_id_rate_limiter.attempts,
      )
      failure && "digital_id_#{failure}"
    end

    private

    def digital_id_rate_limiter
      @digital_id_rate_limiter ||= RateLimiter.new(
        user: document_capture_session.user,
        rate_limit_type: :idv_doc_auth,
      )
    end

    def store_digital_id_result(data, failure, format:, result:)
      response = DocAuth::Response.new(
        success: failure.nil?,
        errors: failure ? { digital_id: [failure.to_s] } : {},
        extra: { vendor: VENDOR },
        pii_from_doc: failure ? nil : data.pii,
      )
      document_capture_session.request_wallet_id!
      document_capture_session.store_result_from_response(
        response,
        attempt: digital_id_rate_limiter.attempts,
        digital_id: failure ? nil : {
          format: format.to_s,
          doc_type: result.doc_type,
          issuer: result.issuer,
          valid_until: result.valid_until&.iso8601,
        },
      )
    end
  end
end
