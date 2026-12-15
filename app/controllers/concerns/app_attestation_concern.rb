# frozen_string_literal: true

module AppAttestationConcern
  extend ActiveSupport::Concern

  REQUEST_HEADER = 'X-Login-App-Attestation'
  RESULT_HEADER = 'X-Login-App-Attestation-Result'
  CHALLENGE_SESSION_KEY = :app_attestation_challenge

  included do
    before_action :verify_app_attestation, if: :app_attestation_header_expected?
  end

  def app_attested?
    !!@app_attestation_result&.verified?
  end

  private

  def app_attestation_header_expected?
    IdentityConfig.store.native_app_attestation_enabled &&
      request.headers[REQUEST_HEADER].present?
  end

  def verify_app_attestation
    @app_attestation_result = AppAttestation::RequestVerifier.new(
      header: request.headers[REQUEST_HEADER],
      challenge: session.delete(CHALLENGE_SESSION_KEY),
      method: request.request_method,
      path: request.path,
      body: request.raw_post,
    ).call

    response.set_header(RESULT_HEADER, @app_attestation_result.status.to_s)
    analytics.app_attestation_verified(**@app_attestation_result.to_h)
  end
end
