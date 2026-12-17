# frozen_string_literal: true

module Idv
  # Lets the native app make a passkey on the phone while it has the person's
  # attention, for the account whose document capture session it was handed.
  # The passkey is verified and then only held: it is added to the account
  # when the person confirms it in the browser where they are signed in
  # (Idv::PassportChipPasskeyConfirmationsController). Holding the hand-off
  # link must not be enough to add a way to sign in.
  class PassportChipPasskeysController < ApplicationController
    include RenderConditionConcern
    include NativeAppCaptureConcern
    include PassportChipApiConcern

    NONCE_SESSION_KEY = :passport_chip_passkey_nonce
    CHALLENGE_BYTES = 32
    ALGORITHMS = [-7, -257].freeze

    prepend_before_action :confirm_app_version
    prepend_before_action :confirm_available
    check_or_render_not_found -> { IdentityConfig.store.passport_chip_passkey_enabled }
    before_action :confirm_claim

    def show
      challenge = SecureRandom.random_bytes(CHALLENGE_BYTES)
      nonce = issue_nonce(NONCE_SESSION_KEY, 'challenge' => Base64.strict_encode64(challenge))

      render json: {
        nonce:,
        expires_in: AppAttestation::RequestVerifier::CHALLENGE_TTL.to_i,
        public_key: creation_options(challenge),
      }
    end

    def create
      failure = request_failure
      analytics.idv_passport_chip_passkey_submitted(
        success: failure.nil?, error: failure, attested: app_attested?,
      )

      if failure
        refuse(failure)
      else
        render json: { verified: true, pending: 'browser_confirmation' }
      end
    end

    private

    # The chip read comes first and claims the capture session. This step is
    # only for the client that made that claim.
    def passport_chip_claim_allowed?
      false
    end

    def request_failure
      return :attestation if !app_attested?
      issued = consume_nonce(NONCE_SESSION_KEY)
      return :nonce if !issued
      response = attestation_response(issued)
      return :passkey if response.nil?
      return :passkey_user_verification if !flags(response)[:uv]

      PassportChip::PendingPasskey.keep(pending(response))
      nil
    end

    def attestation_response(issued)
      origins = WebauthnExpectedOrigins.new(request.base_url)
      response = ::WebAuthn::AuthenticatorAttestationResponse.new(
        attestation_object: Base64.urlsafe_decode64(params[:attestation_object].to_s),
        client_data_json: Base64.urlsafe_decode64(params[:client_data_json].to_s),
      )
      valid = response.valid?(
        Base64.strict_decode64(issued['challenge']),
        origins.origins,
        **origins.verification_options,
      )
      response if valid
    rescue StandardError
      nil
    end

    def flags(response)
      data = response.authenticator_data
      {
        up: data.user_present?,
        uv: data.user_verified?,
        be: data.credential_backup_eligible?,
        bs: data.credential_backed_up?,
        at: data.attested_credential_data_included?,
        ed: data.extension_data_included?,
      }
    end

    def pending(response)
      transports = params[:transports].to_s.split(',')
        .select { |transport| WebauthnConfiguration::VALID_TRANSPORTS.include?(transport) }
      PassportChip::PendingPasskey.new(
        id: document_capture_session.uuid,
        credential_id: Base64.strict_encode64(response.credential.id),
        credential_public_key: Base64.strict_encode64(response.credential.public_key),
        transports: transports.presence || ['internal'],
        authenticator_data_flags: flags(response),
        aaguid: response.authenticator_data.aaguid,
        name: params[:device_name].to_s.first(80).presence,
      )
    end

    # The account is named by its masked email address, never the address
    # itself, because this is answered to whoever holds the link.
    def creation_options(challenge)
      user = document_capture_session.user
      hint = EmailMasker.mask(user.last_sign_in_email_address.email)
      {
        challenge: Base64.urlsafe_encode64(challenge, padding: false),
        rp: { id: URI.parse(request.base_url).host, name: APP_NAME },
        user: {
          id: Base64.urlsafe_encode64(user.uuid, padding: false),
          name: hint,
          display_name: hint,
        },
        pub_key_cred_params: ALGORITHMS.map { |alg| { type: 'public-key', alg: } },
        exclude_credentials: user.webauthn_configurations.map(&:credential_id),
        authenticator_selection: {
          authenticator_attachment: 'platform',
          resident_key: 'required',
          user_verification: 'required',
        },
        attestation: 'none',
      }
    end
  end
end
