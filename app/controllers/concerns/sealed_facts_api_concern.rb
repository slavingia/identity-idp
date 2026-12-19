# frozen_string_literal: true

# What the routes an agency's app calls to have seals signed share: they are
# off unless configured, they take an access token and no session, and the
# token's service provider has to be listed as one that seals something.
module SealedFactsApiConcern
  extend ActiveSupport::Concern

  included do
    include RenderConditionConcern

    prepend_before_action :skip_session_load
    prepend_before_action :skip_session_expiration
    skip_before_action :verify_authenticity_token
    # That check reads its challenge from a session. These routes have none
    # and check the app themselves, against the apps listed for the sealer.
    skip_before_action :verify_app_attestation

    check_or_render_not_found -> { ::SealedFacts::SigningKey.configured? }
    before_action :authenticate_identity_via_bearer_token
    before_action :require_listed_sealer

    attr_reader :current_identity
  end

  private

  def authenticate_identity_via_bearer_token
    verifier = AccessTokenVerifier.new(
      request.env['HTTP_AUTHORIZATION'],
      dpop_proof: request.headers['DPoP'].presence,
      http_method: request.method,
      http_url: request.original_url,
    )
    result, identity = verifier.submit
    analytics.openid_connect_bearer_token(**result.to_h.except(:integration_errors))

    if result.success?
      @current_identity = identity
    else
      headers['WWW-Authenticate'] = verifier.www_authenticate if verifier.www_authenticate
      render_refusal(:invalid_token, :unauthorized)
    end
  end

  def require_listed_sealer
    render_refusal(:fact_not_allowed, :forbidden) if sealer.nil?
  end

  # @return [Hash, nil] The facts this service provider's app may seal, and the apps it ships
  def sealer
    return @sealer if defined?(@sealer)
    @sealer = IdentityConfig.store.sealed_facts_sealers[current_identity.service_provider]
  end

  def access_token
    request.env['HTTP_AUTHORIZATION'].to_s.split(' ', 2).last
  end

  def render_refusal(error, status)
    render json: { error: }, status:
  end
end
