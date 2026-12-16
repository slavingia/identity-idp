# frozen_string_literal: true

module Idv
  # What the endpoints a native app calls for a document capture session have
  # in common: the session is found by the reference in the hand-off link, and
  # each submission answers a single-use nonce that is also the challenge of
  # the app attestation over the request.
  module NativeAppCaptureConcern
    extend ActiveSupport::Concern

    included do
      prepend_before_action :skip_session_expiration
      # rubocop:disable Rails/LexicallyScopedActionFilter
      skip_before_action :verify_authenticity_token, only: :create
      # rubocop:enable Rails/LexicallyScopedActionFilter
      before_action :confirm_document_capture_session
      respond_to :json
    end

    # Recorded against the person the capture session belongs to, as the
    # passport chip endpoint's events are.
    def analytics_user
      document_capture_session&.user || AnonymousUser.new
    end

    private

    def confirm_document_capture_session
      if document_capture_session.nil? || document_capture_session.expired?
        render json: { error: 'not_found' }, status: :not_found
      elsif document_capture_session.cancelled_at
        render json: { error: 'cancelled' }, status: :gone
      elsif rate_limiter.limited?
        render json: { error: 'rate_limited' }, status: :too_many_requests
      end
    end

    def document_capture_session
      return @document_capture_session if defined?(@document_capture_session)
      uuid = params['document-capture-session'].presence ||
             params[:document_capture_session_uuid].presence
      @document_capture_session = uuid && DocumentCaptureSession.find_by(uuid: uuid.to_s)
    end

    def rate_limiter
      @rate_limiter ||= RateLimiter.new(
        user: document_capture_session.user,
        rate_limit_type: :idv_doc_auth,
      )
    end

    def issue_nonce(key, extra = {})
      nonce = SecureRandom.urlsafe_base64(32)
      session[AppAttestationConcern::CHALLENGE_SESSION_KEY] = {
        'value' => nonce,
        'issued_at' => Time.zone.now.to_i,
      }
      session[key] = extra.merge('value' => nonce, 'uuid' => document_capture_session.uuid)
      nonce
    end

    # @return [Hash, nil] What was kept with the nonce, when it is the one issued
    def consume_nonce(key)
      issued = session.delete(key)
      matches = issued.present? &&
                issued['uuid'] == document_capture_session.uuid &&
                ActiveSupport::SecurityUtils.secure_compare(
                  issued['value'].to_s, params[:nonce].to_s
                )
      issued if matches
    end

    def refuse(error)
      render json: { verified: false, error: }, status: :unprocessable_content
    end
  end
end
