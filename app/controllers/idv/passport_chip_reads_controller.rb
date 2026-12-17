# frozen_string_literal: true

module Idv
  # Receives a passport chip read from the native app for a document capture
  # session that a person started in the browser. The request is authorized by
  # the capture session reference, a single-use nonce and a verified app
  # attestation over the request, so it does not use the CSRF token: there is
  # no signed-in cookie for a forged request to ride on, and a forged request
  # cannot carry the attestation header.
  class PassportChipReadsController < ApplicationController
    PORTRAIT_DATA_GROUP = '2'
    NONCE_SESSION_KEY = :passport_chip_nonce
    CLAIM_SESSION_KEY = :passport_chip_claim
    VERSION_HEADER = 'X-Login-App-Version'
    VERSION_FORMAT = /\A\d{1,5}(\.\d{1,5}){0,3}\z/
    ACCESS_METHODS = %w[PACE BAC].freeze
    VENDOR = 'PassportChip'

    prepend_before_action :skip_session_expiration
    skip_before_action :verify_authenticity_token, only: :create

    before_action :confirm_available
    before_action :confirm_app_version
    before_action :confirm_document_capture_session
    before_action :confirm_claim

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
        app: { available: true, minimum_version: minimum_app_version }.compact,
        portrait: IdentityConfig.store.passport_chip_portrait_requested.presence,
        account: account_hint,
        digital_id: digital_id_formats.index_with { true }.presence,
      }.compact
    end

    def create
      return create_from_digital_id if params[:digital_id].present? && params[:sod].blank?

      failure = request_failure
      result = failure ? nil : verified_read
      failure ||= result.error
      rate_limiter.increment! if result
      store_result(result) if result
      keep_portrait if result&.success?
      record_digital_id(digital_id_failure(result.mrz)) if result&.success? && digital_id_sent?

      analytics.idv_passport_chip_read_submitted(
        success: failure.nil?,
        error: failure,
        attested: app_attested?,
        access: ACCESS_METHODS.find { |method| method == params.dig(:device, :access).to_s },
        submit_attempts: rate_limiter.attempts,
        copy_check: result&.copy_checks&.then { |checks| checks.join('+').presence || 'none' },
        revocation_checked: result&.revocation_checked,
        signature_scheme: result&.signature_scheme,
        trust_bundle_age_days: PassportChip::TrustStore.bundle_age_days,
        app_version:,
      )

      if failure
        render json: { verified: false, error: failure }, status: :unprocessable_content
      else
        render json: { verified: true, next: next_step }.compact
      end
    end

    # A digital ID sent on its own, after a chip read was accepted for the same
    # capture session, as another way to tie the person to the passport.
    def create_from_digital_id
      failure = request_failure(clone_checks: false) || digital_id_failure(stored_mrz)
      record_digital_id(failure)

      if failure
        render json: { verified: false, error: failure }, status: :unprocessable_content
      else
        render json: { verified: true }
      end
    end

    # The app's requests carry no sign-in. Events are recorded against the
    # person the capture session belongs to, as the hybrid flow's are, so that
    # they carry that person's A/B test buckets.
    def analytics_user
      document_capture_session&.user || AnonymousUser.new
    end

    private

    # The switch the app can act on: with the feature off the endpoints say so
    # instead of looking like a wrong address.
    def confirm_available
      return if FeatureManagement.passport_chip_in_app_enabled?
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
    # another client. The claim is kept beside the rate limits and named in
    # the claiming client's session.
    def confirm_claim
      uuid = document_capture_session.uuid
      held = session[CLAIM_SESSION_KEY]
      token = held['value'] if held.is_a?(Hash) && held['uuid'] == uuid
      if token.nil? && request.get?
        token = SecureRandom.hex(16)
        if claim(uuid, token)
          session[CLAIM_SESSION_KEY] = { 'uuid' => uuid, 'value' => token }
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

    def request_failure(clone_checks: true)
      return :attestation if !app_attested?
      return :nonce if !nonce_matches?
      return :clone_check if clone_checks && reported_checks.any? { |check| check[:ok] != true }
      return :portrait_missing if clone_checks && portrait_missing?
      nil
    end

    def digital_id_formats
      PassportChip::DigitalIdVerifier.accepted_formats
    end

    # The photo is kept only when the server asked for it, and its hash has
    # already been checked against the security object with the other groups.
    def keep_portrait
      return if !IdentityConfig.store.passport_chip_portrait_requested
      portrait = PassportChip::Portrait.from_data_group(data_groups[PORTRAIT_DATA_GROUP.to_i])
      PassportChip::StoredPortrait.keep(document_capture_session.uuid, portrait) if portrait
    end

    def portrait_missing?
      IdentityConfig.store.passport_chip_portrait_requested &&
        params.dig(:data_groups, PORTRAIT_DATA_GROUP).blank?
    end

    # The browser asks for a selfie next when the server asked for the chip's
    # photo, which it only does in order to compare a selfie with it.
    def next_step
      'selfie' if IdentityConfig.store.passport_chip_portrait_requested
    end

    def nonce_matches?
      issued = session.delete(NONCE_SESSION_KEY)
      issued.present? &&
        issued['uuid'] == document_capture_session.uuid &&
        ActiveSupport::SecurityUtils.secure_compare(issued['value'].to_s, params[:nonce].to_s)
    end

    def reported_checks
      Array(params.dig(:device, :clone_checks))
    end

    def data_groups
      @data_groups ||= params[:data_groups]&.to_unsafe_h.to_h do |number, contents|
        [number.to_s.match?(/\A\d{1,2}\z/) ? number.to_i : 0, Base64.decode64(contents.to_s)]
      end
    end

    # A read that passed passive authentication is still refused when the chip
    # cannot be told from a copy. Which checks the chip has comes from the
    # signed security object, never from the app's description of it.
    def verified_read
      result = PassportChip::Verifier.new(
        sod: Base64.decode64(params[:sod].to_s),
        data_groups: data_groups.to_h,
      ).call
      error = result.success? ? copy_check_failure(result.copy_checks) : nil
      return result if error.nil?
      PassportChip::Verifier::Result.new(
        success: false, error:, copy_checks: result.copy_checks,
        revocation_checked: result.revocation_checked, signature_scheme: result.signature_scheme
      )
    end

    # Active Authentication is the one copy check the server repeats itself.
    # Chip Authentication happens between the phone and the chip, so the
    # attested app's report is taken for it. A chip with neither is refused
    # unless configuration accepts it.
    def copy_check_failure(offered)
      if offered.include?(:active_authentication) && !active_authentication_passed?
        :active_authentication
      elsif offered.include?(:chip_authentication) && reported_checks.empty?
        :clone_check
      elsif offered.empty? && !IdentityConfig.store.passport_chip_without_copy_check_accepted
        :copy_check_unavailable
      end
    end

    def active_authentication_passed?
      PassportChip::ActiveAuthentication.new(
        data_groups:,
        nonce: params[:nonce].to_s,
        signature: Base64.decode64(params.dig(:active_authentication, :signature).to_s),
      ).valid?
    end

    # A hint of whose account the read is for, so that a person sent a link by
    # someone else can see that it is not theirs before reading their passport.
    def account_hint
      return if !IdentityConfig.store.passport_chip_account_hint_enabled
      email = document_capture_session.user.last_sign_in_email_address&.email
      EmailMasker.mask(email) if email.present?
    end

    def store_result(result)
      response = DocAuth::Response.new(
        success: result.success?,
        errors: result.success? ? {} : { passport_chip: [result.error.to_s] },
        extra: { vendor: VENDOR, document_signer_issuer: result.issuer },
        pii_from_doc: result.success? ? pii_from_chip(result.mrz) : nil,
      )
      document_capture_session.request_passport_book!
      document_capture_session.store_result_from_response(
        response,
        attempt: rate_limiter.attempts,
        mrz_response: result.success? ? issuing_source_response(result.mrz) : nil,
      )
    end

    def digital_id_sent?
      params[:digital_id].respond_to?(:permit)
    end

    # A digital ID is only recorded. It does not stand in for the selfie.
    def record_digital_id(failure)
      analytics.idv_passport_chip_digital_id_submitted(
        success: failure.nil?,
        error: failure,
        format: params.dig(:digital_id, :format).to_s.presence,
      )
    end

    def stored_mrz
      stored = document_capture_session.load_result
      text = stored.pii_from_doc.to_h[:mrz] if stored&.success?
      PassportChip::Mrz.from_text(text) if text.present?
    end

    def digital_id_failure(mrz)
      return :digital_id_unsupported if !IdentityConfig.store.passport_chip_digital_id_enabled
      return :digital_id_format if !digital_id_sent?

      digital_id = params.require(:digital_id).permit(:format, :response)
      format = digital_id[:format].to_s
      verifier_class = PassportChip::DigitalIdVerifier.for(format)
      return :digital_id_format if verifier_class.nil?

      presentation = verifier_class.new(
        response: digital_id[:response].to_s,
        nonce: params[:nonce].to_s,
        trusted_issuers: PassportChip::DigitalIdVerifier.trusted_issuers(format),
      ).call
      return presentation.error if !presentation.success?
      return :chip_read_missing if mrz.nil?

      matches = PassportChip::DigitalIdMatch.new(
        elements: presentation.elements,
        mrz:,
        names: PassportChip::DigitalIdVerifier.element_names(
          format:, doc_type: presentation.doc_type,
        ),
      ).match?
      matches ? nil : :digital_id_mismatch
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
