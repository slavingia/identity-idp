# frozen_string_literal: true

module Idv
  # Receives a passport chip read from the native app for a document capture
  # session that a person started in the browser. The request is authorized by
  # the capture session reference, a single-use nonce and a verified app
  # attestation over the request, so it does not use the CSRF token: there is
  # no signed-in cookie for a forged request to ride on, and a forged request
  # cannot carry the attestation header.
  class PassportChipReadsController < ApplicationController
    include RenderConditionConcern

    NONCE_SESSION_KEY = :passport_chip_nonce
    VENDOR = 'PassportChip'

    prepend_before_action :skip_session_expiration
    skip_before_action :verify_authenticity_token, only: :create

    check_or_render_not_found -> { IdentityConfig.store.passport_chip_in_app_enabled }
    before_action :confirm_document_capture_session

    respond_to :json

    def show
      nonce = SecureRandom.urlsafe_base64(32)
      session[AppAttestationConcern::CHALLENGE_SESSION_KEY] = {
        'value' => nonce,
        'issued_at' => Time.zone.now.to_i,
      }
      session[NONCE_SESSION_KEY] = { 'value' => nonce, 'uuid' => document_capture_session.uuid }
      analytics.idv_passport_chip_read_requested

      render json: {
        nonce:,
        expires_in: AppAttestation::RequestVerifier::CHALLENGE_TTL.to_i,
      }
    end

    def create
      failure = request_failure
      result = failure ? nil : verifier.call
      failure ||= result.error
      rate_limiter.increment! if result
      store_result(result) if result

      analytics.idv_passport_chip_read_submitted(
        success: failure.nil?,
        error: failure,
        attested: app_attested?,
        access: params.dig(:device, :access).to_s.presence,
        issuing_country_code: result&.mrz&.issuing_country_code,
        holder_binding: result&.success? ? holder_binding(result) : nil,
        submit_attempts: rate_limiter.attempts,
      )

      if failure
        render json: { verified: false, error: failure }, status: :unprocessable_entity
      else
        render json: { verified: true }
      end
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

    def request_failure
      return :attestation if !app_attested?
      return :nonce if !nonce_matches?
      return :clone_check if !clone_checks_passed?
      nil
    end

    def nonce_matches?
      issued = session.delete(NONCE_SESSION_KEY)
      issued.present? &&
        issued['uuid'] == document_capture_session.uuid &&
        ActiveSupport::SecurityUtils.secure_compare(issued['value'].to_s, params[:nonce].to_s)
    end

    # Whether the chip is a copy is settled between the phone and the chip and
    # cannot be repeated here, so it is accepted from the attested app.
    def clone_checks_passed?
      checks = Array(params.dig(:device, :clone_checks))
      checks.present? && checks.all? { |check| check[:ok] == true }
    end

    def verifier
      PassportChip::Verifier.new(
        sod: Base64.decode64(params[:sod].to_s),
        data_groups: params[:data_groups]&.to_unsafe_h.to_h do |number, contents|
          [number.to_i, Base64.decode64(contents.to_s)]
        end,
      )
    end

    def store_result(result)
      response = DocAuth::Response.new(
        success: result.success?,
        errors: result.success? ? {} : { passport_chip: [result.error.to_s] },
        extra: {
          vendor: VENDOR,
          document_signer_issuer: result.issuer,
          holder_binding: result.success? ? holder_binding(result) : nil,
        },
        pii_from_doc: result.success? ? pii_from_chip(result.mrz) : nil,
      )
      document_capture_session.request_passport_book!
      document_capture_session.store_result_from_response(
        response,
        attempt: rate_limiter.attempts,
        mrz_response: result.success? ? issuing_source_response(result.mrz) : nil,
      )
    end

    # A chip read says the document is genuine, not who is holding it. When the
    # app also sends a digital ID presentation made for this nonce, and it
    # verifies and names the same person, that is recorded. It does not yet
    # stand in for the selfie check; see DigitalIdVerifier.
    def holder_binding(result)
      return @holder_binding if defined?(@holder_binding)
      @holder_binding = digital_id_matches?(result) ? 'digital_id' : 'none'
    end

    def digital_id_matches?(result)
      return false if !IdentityConfig.store.passport_chip_digital_id_enabled
      return false if params[:digital_id].blank?

      presentation = PassportChip::DigitalIdVerifier.new(
        presentation: params[:digital_id].to_s,
        nonce: params[:nonce].to_s,
      ).call
      presentation.success? &&
        PassportChip::DigitalIdMatch.new(elements: presentation.elements, mrz: result.mrz).match?
    end

    def pii_from_chip(mrz)
      Pii::Passport.new(
        first_name: mrz.first_name,
        last_name: mrz.last_name,
        middle_name: mrz.middle_name,
        name_suffix: nil,
        dob: mrz.birth_date.iso8601,
        sex: mrz.sex,
        birth_place: nil,
        passport_expiration: mrz.expiration_date.iso8601,
        issuing_country_code: mrz.issuing_country_code,
        mrz: mrz.text,
        passport_issued: nil,
        nationality_code: mrz.nationality_code,
        document_number: mrz.document_number,
        document_type_received: Idp::Constants::DocumentTypes::PASSPORT,
      )
    end

    # The same check with the issuing source that a photographed passport gets.
    def issuing_source_response(mrz)
      client = if Rails.env.development?
                 DocAuth::Mock::DosPassportApiClient.new
               else
                 DocAuth::Dos::Requests::MrzRequest.new(
                   mrz: mrz.text,
                   id_type: Idp::Constants::DocumentTypes::PASSPORT,
                 )
               end
      client.fetch
    end
  end
end
