# frozen_string_literal: true

module Idv
  # Receives an ID from a phone's wallet through the native app, for a
  # document capture session that a person started in the browser. The request
  # is authorized by the capture session reference, a single-use nonce and a
  # verified app attestation over the request, so it does not use the CSRF
  # token: there is no signed-in cookie for a forged request to ride on, and a
  # forged request cannot carry the attestation header.
  class DigitalIdPresentationsController < ApplicationController
    include RenderConditionConcern
    include Idv::DigitalIdResultConcern

    REQUEST_SESSION_KEY = :digital_id_app_request

    prepend_before_action :skip_session_expiration
    skip_before_action :verify_authenticity_token, only: :create

    check_or_render_not_found -> { FeatureManagement.digital_id_in_app_enabled? }
    before_action :confirm_document_capture_session

    respond_to :json

    def show
      wallet_request = DigitalId::Request.generate
      session[AppAttestationConcern::CHALLENGE_SESSION_KEY] = {
        'value' => wallet_request.nonce,
        'issued_at' => Time.zone.now.to_i,
      }
      session[REQUEST_SESSION_KEY] = wallet_request.to_session.merge(
        'uuid' => document_capture_session.uuid,
        'issued_at' => Time.zone.now.to_i,
      )
      formats = DigitalId::Config.app_formats
      analytics.idv_digital_id_requested(source: 'app', formats:)

      render json: {
        nonce: wallet_request.nonce,
        expires_in: DigitalId::Request::VALID_FOR.to_i,
        account: account_hint,
        digital_id: offers(wallet_request, formats),
      }.compact
    end

    def create
      failure = :attestation if !app_attested?
      stored = session.delete(REQUEST_SESSION_KEY)
      failure ||= :nonce if !nonce_matches?(stored)
      digital_id = params[:digital_id].respond_to?(:permit) ? params[:digital_id] : {}
      failure ||= verify_and_store_digital_id(
        wallet_request: DigitalId::Request.from_session(stored),
        origins: android_origins,
        format: digital_id[:format].to_s,
        response: digital_id[:response].to_s,
        source: 'app',
      )

      if failure
        render json: { verified: false, error: failure }, status: :unprocessable_content
      else
        render json: { verified: true }
      end
    end

    # Recorded against the person the capture session belongs to, as the
    # passport chip endpoint's events are.
    def analytics_user
      document_capture_session&.user || AnonymousUser.new
    end

    private

    # A hint of whose account the ID is for, so that a person sent a link by
    # someone else can see that it is not theirs before presenting their ID.
    def account_hint
      return if !IdentityConfig.store.passport_chip_account_hint_enabled
      email = document_capture_session.user.last_sign_in_email_address&.email
      EmailMasker.mask(email) if email.present?
    end

    def offers(wallet_request, formats)
      formats.index_with do |format|
        next true if format != 'openid4vp_dc_api'
        requests = wallet_request.digital_credential_requests(
          formats: [format], origin: nil, expected_origins: android_origins,
        )
        { request: JSON.generate(requests:) }
      end
    end

    # Android names the calling app by the hash of its signing certificate.
    # Google's guide writes that hash in standard base64 and the passkey
    # origin of the same app is written in base64url, so both are expected.
    def android_origins
      IdentityConfig.store.native_app_android_apps.flat_map do |app|
        Array(app['sha256_cert_fingerprints']).flat_map do |fingerprint|
          digest = [fingerprint.delete(':')].pack('H*')
          [
            "android:apk-key-hash:#{Base64.strict_encode64(digest).delete('=')}",
            "android:apk-key-hash:#{Base64.urlsafe_encode64(digest, padding: false)}",
          ]
        end
      end.uniq
    end

    def nonce_matches?(stored)
      stored.present? &&
        stored['uuid'] == document_capture_session.uuid &&
        stored['issued_at'].to_i >= DigitalId::Request::VALID_FOR.ago.to_i &&
        ActiveSupport::SecurityUtils.secure_compare(stored['nonce'].to_s, params[:nonce].to_s)
    end

    def confirm_document_capture_session
      if document_capture_session.nil? || document_capture_session.expired?
        render json: { error: 'not_found' }, status: :not_found
      elsif document_capture_session.cancelled_at
        render json: { error: 'cancelled' }, status: :gone
      elsif digital_id_rate_limiter.limited?
        render json: { error: 'rate_limited' }, status: :too_many_requests
      end
    end

    def document_capture_session
      return @document_capture_session if defined?(@document_capture_session)
      uuid = params['document-capture-session'].presence ||
             params[:document_capture_session_uuid].presence
      @document_capture_session = uuid && DocumentCaptureSession.find_by(uuid: uuid.to_s)
    end
  end
end
